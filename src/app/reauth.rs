//! Re-authentication over an already-open Astation socket.
//!
//! When Astation alone reconnects to the relay, or a manager re-checks the
//! host, Astation challenges this open socket again with `auth_required`.
//! Until the proof is accepted the socket is alive but not authenticated:
//! Atem shows `Astation ✗` and ignores Astation's requests. The link's r9
//! channels go on throughout: their authority is `atem-ch1`'s and the
//! device list's, never Astation's (session-v1 R9.7a item 6, Atem's
//! amendment at Astation's request, #120 7669966860). They end only when
//! the re-authentication fails, which closes the socket (denied, expired,
//! unanswered in 15 s, another Astation, a pairing changed meanwhile), or
//! comes with another host identity (`HostBridge::sync_identity`).
use super::App;
use crate::websocket_client::{
    AstationClient, AstationMessage, AuthResponse, GrantSave, is_auth_required,
};
use std::time::{Duration, Instant};

/// How long Astation has to accept the proof before the socket is dropped.
pub(super) const REAUTH_TIMEOUT: Duration = Duration::from_secs(15);
/// How long Astation has to accept the proof on a link routed for r9
/// (§R9.7b): the connect path's completion bound. The r9 carrier runs on
/// meanwhile, so a slow Astation costs nothing.
pub(super) const ROUTED_AUTH_TIMEOUT: Duration = Duration::from_secs(300);

impl App {
    /// Handles `auth_required` and, while re-authentication is pending, every
    /// other message but the channel envelopes (demultiplexed before it,
    /// §R9.7a item 7). Returns true when the message was consumed.
    pub(super) async fn intercept_astation_reauth(&mut self, message: &AstationMessage) -> bool {
        if is_auth_required(message) {
            // Only a connection that authenticated before is challenged again;
            // anything else here is a socket the TUI already gave up on.
            // A link routed for r9 only (§R9.7b) is authenticated the same
            // way, which makes it Astation's.
            if self.astation_connected || self.astation_routed || self.astation_reauth.is_some() {
                self.answer_astation_challenge(message).await;
            }
            return true;
        }
        if self.astation_reauth.is_none() {
            return false;
        }
        // A Station's message through Astation's proxy while Astation
        // authenticates the local link again: ignored, with the route's
        // runtime.log line (design I.5.8).
        if let AstationMessage::LocalRoute(text, _) = message {
            self.astation_client.local_route_ignored(text);
            return true;
        }
        // A routed link (§R9.7b) is authenticated with the connect path's
        // semantics; meanwhile its r9 traffic goes on (not consumed here).
        if self.astation_routed {
            match self.astation_client.routed_auth_response(message) {
                Ok(None) => return false,
                Ok(Some(())) => self.finish_astation_reauth().await,
                Err(error) => self.fail_routed_auth(error),
            }
            return true;
        }
        let astation_id = self
            .astation_client
            .pinned_astation_id()
            .unwrap_or_default()
            .to_string();
        match self
            .astation_client
            .auth_response(message, &astation_id, GrantSave::Never)
        {
            // Not an auth response: nothing else is acted on until Astation
            // accepts the proof (no input, terminal, voice, task or launch).
            Ok(None) => {}
            Ok(Some(AuthResponse::Authenticated)) => self.finish_astation_reauth().await,
            Ok(Some(AuthResponse::Denied(reason))) => self.fail_astation_reauth(format!(
                "Astation refused to re-authenticate this device ({reason}). {}",
                reauth_advice(self.astation_client.profile_paired())
            )),
            Ok(Some(AuthResponse::SessionExpired)) => self.fail_astation_reauth(format!(
                "Astation session expired. {}",
                reauth_advice(self.astation_client.profile_paired())
            )),
            Err(error) => {
                self.fail_astation_reauth(format!("Astation re-authentication failed: {error}"))
            }
        }
        true
    }

    /// Fails a re-authentication Astation did not answer in time, or whose
    /// socket closed (the ordinary disconnect check only covers online links).
    pub(super) fn check_astation_reauth_deadline(&mut self) {
        let Some(deadline) = self.astation_reauth else {
            return;
        };
        if self.astation_client.is_ws_closed() {
            // A routed link's socket closed too: dropped and retried below.
            self.fail_astation_reauth(
                "Astation closed the connection during re-authentication; reconnecting".to_string(),
            );
        } else if Instant::now() >= deadline && self.astation_routed {
            self.fail_routed_auth(anyhow::anyhow!(
                "Astation did not finish authenticating within {}s",
                ROUTED_AUTH_TIMEOUT.as_secs()
            ));
        } else if Instant::now() >= deadline {
            self.fail_astation_reauth(format!(
                "Astation did not answer re-authentication within {}s; reconnecting",
                REAUTH_TIMEOUT.as_secs()
            ));
        }
    }

    async fn answer_astation_challenge(&mut self, message: &AstationMessage) {
        // A repeat of the challenge already answered on this socket (at
        // connect or re-auth) by the same Astation is spent; another
        // astation_id goes on to the pin check and fails closed.
        if self.astation_client.is_answered_challenge(message) {
            return;
        }
        if self.astation_reauth.is_none() {
            self.suspend_astation();
        }
        match self.astation_client.answer_auth_required(message).await {
            Ok(()) => {
                let timeout = if self.astation_routed {
                    ROUTED_AUTH_TIMEOUT
                } else {
                    REAUTH_TIMEOUT
                };
                self.astation_reauth = Some(Instant::now() + timeout);
                self.status_message = Some("Astation re-authenticating…".to_string());
            }
            Err(error) if self.astation_routed => self.fail_routed_auth(error),
            Err(error) => {
                self.fail_astation_reauth(format!("Astation re-authentication failed: {error}"))
            }
        }
    }

    /// The socket is open but no longer authenticated: offline for
    /// Astation's own traffic. The link's r9 channels stay, and so does
    /// their generation (`App::r9_channel_gen`; `App::r9_channels_up`):
    /// their attachments, leases, streams and conversations go on. The
    /// local agent PTY and anything typed into it are left alone.
    pub(super) fn suspend_astation(&mut self) {
        self.astation_connected = false;
        self.rebuild_menu();
    }

    /// Stay offline, say why, and close this socket so the normal reconnect
    /// schedule (saved session only, never pairing) takes over.
    fn fail_astation_reauth(&mut self, reason: String) {
        self.astation_reauth = None;
        let routed = std::mem::take(&mut self.astation_routed);
        self.suspend_astation();
        self.status_message = Some(reason);
        if !routed {
            self.on_astation_disconnect();
        }
        // Dropping the client aborts its transport, closing the socket.
        self.astation_client = AstationClient::new();
        self.astation_reconnect_at = Some(if routed {
            self.routed_retry_at()
        } else {
            Instant::now()
        });
    }

    /// Astation's authentication of a routed link failed (denied, expired,
    /// timed out, no saved session): the link stays routed for r9 (an
    /// Astation-only reason never drops the r9 carrier), the session advice
    /// goes to runtime.log, the notices and a waiting command, and nothing
    /// is retried until Astation sends another `auth_required`.
    pub(super) fn fail_routed_auth(&mut self, error: anyhow::Error) {
        self.astation_reauth = None;
        self.astation_routed_at = Some(Instant::now());
        let advice = format!("{:#}", crate::runtime::ops::session_advice(error));
        eprintln!(
            "atem runtime: r9: Astation didn't authenticate the routed relay link: {advice}; the link stays routed for r9"
        );
        self.astation_connect_error = Some(advice.clone());
        self.status_message = Some(advice);
    }

    /// Back online, as a new link generation: the session host re-reads the
    /// link's pairing for the host's identity (it gives the link no
    /// attachment), and the Station link starts afresh. The channel layer's
    /// generation stays (a routed link's too, which Astation's
    /// authentication makes Astation's): the link's r9 channels go on,
    /// unless the identity read now is another than the host runs under,
    /// which ends them (`HostBridge::sync_identity`).
    async fn finish_astation_reauth(&mut self) {
        // A routed link (§R9.7b) is Astation's from now on.
        self.astation_client.upgrade_routed();
        // A success for a pairing or session replaced meanwhile (atem unpair,
        // atem pair) is dropped: nothing is refreshed and the link stays down.
        if let Err(error) = self.astation_client.refresh_session() {
            self.fail_astation_reauth(format!("Astation re-authentication ignored: {error:#}"));
            return;
        }
        self.astation_reauth = None;
        let upgraded = std::mem::take(&mut self.astation_routed);
        self.astation_connected = true;
        self.astation_connected_at = Some(Instant::now());
        let previous = self.astation_link_gen;
        self.astation_link_gen += 1;
        // A relay-only drop of this link (scheduled before or during the
        // re-authentication) still applies to it.
        self.carry_relay_only_drop(previous);
        if upgraded {
            self.astation_connect_error = None;
            eprintln!("atem runtime: r9: Astation authenticated the routed relay link");
            let _ = self.astation_client.report_credential_projects().await;
        }
        self.rebuild_menu();
        self.status_message = Some("Astation reconnected".to_string());
        // A local link stays local only while the record allows it.
        self.drop_local_link_if_relay_only();
    }
}

/// What to do after Astation refused or expired the session: `atem unpair`
/// first on a `paired` profile (`atem pair` alone only shows the status).
fn reauth_advice(paired: bool) -> String {
    crate::status::pairing_advice(paired, "Run `atem pair`.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::terminal_share::Message;
    use crate::websocket_client::device_auth_proof;
    use futures_util::{SinkExt, StreamExt};
    use std::collections::HashMap;
    use tokio::sync::mpsc;
    use tokio_tungstenite::tungstenite::Message as WsMessage;

    const ASTATION: &str = "astation-pinned";
    const ATEM_ID: &str = "atem-test-reauth";
    const SESSION_ID: &str = "session-reauth";
    const TOKEN: &str = "token-reauth";

    /// The Astation end of the socket: what it sends, and what Atem sent it
    /// (`None` once Atem closed the socket).
    struct Peer {
        send: mpsc::UnboundedSender<AstationMessage>,
        /// Text sent as it is (the Station's messages Astation's proxy
        /// forwards).
        raw: mpsc::UnboundedSender<String>,
        recv: mpsc::UnboundedReceiver<Option<AstationMessage>>,
        /// The temp profile stands in for the user's (src/test_profile.rs).
        _profile: crate::test_profile::Scope,
        _state: tempfile::TempDir,
    }

    fn status(status: &str, data: &[(&str, &str)]) -> AstationMessage {
        AstationMessage::StatusUpdate {
            status: status.into(),
            data: data
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn auth_required(astation_id: &str, challenge: &str) -> AstationMessage {
        status(
            "auth_required",
            &[
                ("astation_id", astation_id),
                ("challenge", challenge),
                ("transport", "relay"),
                ("protocol", "2"),
            ],
        )
    }

    /// An App whose socket authenticated with `ASTATION` (a saved session in a
    /// temp dir; never the user's config) and a scripted Astation peer.
    async fn connected_app() -> (App, Peer) {
        connected_app_with(None).await
    }

    /// [`connected_app`]; with `local`, the link is a local link with the
    /// host route `local` (the control feeds on: it answers the Station's
    /// challenge Astation's proxy forwards, design I.5.8), authenticated as
    /// the connect path does.
    async fn connected_app_with(
        local: Option<crate::session_protocol::r9::route::RouteHandle>,
    ) -> (App, Peer) {
        let state = tempfile::tempdir().unwrap();
        crate::pairing::tests::write_bound(
            state.path(),
            ASTATION,
            1,
            "binding-1",
            (SESSION_ID, TOKEN),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (send, mut outgoing) = mpsc::unbounded_channel::<AstationMessage>();
        let (raw, mut outgoing_raw) = mpsc::unbounded_channel::<String>();
        let (incoming, recv) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(stream).await.unwrap();
            loop {
                tokio::select! {
                    message = outgoing.recv() => {
                        let Some(message) = message else { break };
                        let json = serde_json::to_string(&message).unwrap();
                        if socket.send(WsMessage::Text(json)).await.is_err() {
                            let _ = incoming.send(None);
                            break;
                        }
                    }
                    text = outgoing_raw.recv() => {
                        let Some(text) = text else { break };
                        if socket.send(WsMessage::Text(text)).await.is_err() {
                            let _ = incoming.send(None);
                            break;
                        }
                    }
                    frame = socket.next() => match frame {
                        Some(Ok(WsMessage::Text(text))) => {
                            let message = serde_json::from_str(&text)
                                .unwrap_or(AstationMessage::SessionWire(text));
                            let _ = incoming.send(Some(message));
                        }
                        Some(Ok(WsMessage::Close(_))) | Some(Err(_)) | None => {
                            let _ = incoming.send(None);
                            break;
                        }
                        Some(Ok(_)) => {}
                    }
                }
            }
        });

        let profile = crate::test_profile::use_dir(state.path());
        let mut app = App::new();
        // Keep process_astation_messages away from the user's profile.
        app.last_session_refresh = Some(Instant::now());
        app.astation_client = AstationClient::new_with_test_state(ATEM_ID, state.path());
        if let Some(route) = local {
            let paths = crate::paths::ProfilePaths::in_dir(state.path()).cred;
            app.astation_client = AstationClient::new_with_test_state(ATEM_ID, state.path())
                .with_agent(std::sync::Arc::new(crate::memory::cred_agent::test_agent(
                    &paths,
                )))
                .with_local_host_route(route, ASTATION);
            // Astation authenticates the link as on any connect.
            send.send(auth_required(ASTATION, &"a".repeat(64))).unwrap();
            send.send(status("authenticated", &[("method", "session_proof")]))
                .unwrap();
            app.astation_client
                .connect_without_pairing(&format!("ws://{address}"))
                .await
                .unwrap();
            app.astation_connected = true;
            app.astation_link_gen += 1;
        } else {
            app.astation_client
                .connect_raw(&format!("ws://{address}"))
                .await
                .unwrap();
            // The connect-time authentication is covered by websocket_client tests.
            app.astation_client.pin_astation_for_test(ASTATION);
            app.astation_connected = true;
        }
        let mut peer = Peer {
            send,
            raw,
            recv,
            _profile: profile,
            _state: state,
        };
        // The connect path's own `auth`: not a re-authentication's.
        while peer.recv.try_recv().is_ok() {}
        (app, peer)
    }

    /// Runs the TUI's Astation step until the peer receives an `auth` message
    /// (skipping anything else Atem sends). Panics if the socket closes.
    async fn next_auth(app: &mut App, peer: &mut Peer) -> HashMap<String, String> {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                app.process_astation_messages().await;
                while let Ok(frame) = peer.recv.try_recv() {
                    match frame {
                        Some(AstationMessage::StatusUpdate { status, data })
                            if status == "auth" =>
                        {
                            return data;
                        }
                        Some(_) => {}
                        None => panic!("Atem closed the socket instead of answering"),
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("no auth message reached Astation")
    }

    /// Runs the TUI's Astation step for a while; returns what Atem sent.
    async fn pump(app: &mut App, peer: &mut Peer) -> Vec<Option<AstationMessage>> {
        let mut frames = Vec::new();
        for _ in 0..30 {
            app.process_astation_messages().await;
            tokio::time::sleep(Duration::from_millis(5)).await;
            while let Ok(frame) = peer.recv.try_recv() {
                frames.push(frame);
            }
        }
        frames
    }

    /// Runs the TUI's Astation step until Atem closed the socket; returns what
    /// it sent before.
    async fn until_closed(app: &mut App, peer: &mut Peer) -> Vec<AstationMessage> {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut frames = Vec::new();
            loop {
                app.process_astation_messages().await;
                while let Ok(frame) = peer.recv.try_recv() {
                    match frame {
                        Some(message) => frames.push(message),
                        None => return frames,
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("Atem kept the unauthenticated socket open")
    }

    fn is_auth(message: &AstationMessage) -> bool {
        matches!(message, AstationMessage::StatusUpdate { status, .. } if status == "auth")
    }

    fn expected_session_proof(challenge: &str) -> String {
        device_auth_proof(TOKEN, challenge, ASTATION, ATEM_ID, SESSION_ID).unwrap()
    }

    #[tokio::test]
    async fn auth_required_goes_offline_and_answers_with_the_session_proof() {
        let (mut app, mut peer) = connected_app().await;
        let link = app.astation_link_gen;
        let challenge = "b".repeat(64);
        peer.send.send(auth_required(ASTATION, &challenge)).unwrap();

        let proof = next_auth(&mut app, &mut peer).await;
        // Offline for Astation's own traffic; the link's r9 channels stay.
        assert!(!app.astation_connected, "status bar must show Astation ✗");
        assert!(app.r9_channels_up());
        assert_eq!(app.astation_link_gen, link);
        assert_eq!(proof["session_id"], SESSION_ID);
        assert_eq!(proof["atem_id"], ATEM_ID);
        assert_eq!(proof["proof"], expected_session_proof(&challenge));
        assert!(!proof.contains_key("pairing_code"));

        // Still unauthenticated while Astation hasn't answered; socket open.
        let frames = pump(&mut app, &mut peer).await;
        assert!(frames.iter().all(Option::is_some));
        assert!(!app.astation_connected);
        assert!(app.astation_reconnect_at.is_none());
    }

    #[tokio::test]
    async fn authenticated_reply_restores_online_as_a_new_link() {
        let (mut app, mut peer) = connected_app().await;
        let (link, channels) = (app.astation_link_gen, app.r9_channel_gen);
        // The pairing's session was last used long ago.
        crate::pairing::tests::edit(peer._state.path(), |record| {
            record.session.as_mut().unwrap().last_activity -= 3600;
        });
        let dir = peer._state.path().to_path_buf();
        let last_activity = || {
            let paths = crate::paths::ProfilePaths::in_dir(&dir).pairing;
            let record = crate::records::PairingRecord::load(&paths)
                .unwrap()
                .unwrap();
            record.session.unwrap().last_activity
        };
        let before = last_activity();
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;

        peer.send
            .send(status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        pump(&mut app, &mut peer).await;
        assert!(app.astation_connected);
        assert!(app.astation_reauth.is_none());
        assert_eq!(app.status_message.as_deref(), Some("Astation reconnected"));
        // A new link generation: the session host re-reads the pairing's
        // identity (the link gets no attachment). The channel layer's
        // generation stays: the link's channels go on.
        assert_eq!(app.astation_link_gen, link + 1);
        assert_eq!(app.r9_channel_gen, channels);
        // The existing pairing's session is refreshed.
        assert!(last_activity() > before);
        assert_eq!(
            crate::pairing::tests::session_id(&dir).as_deref(),
            Some(SESSION_ID)
        );
    }

    /// A local link that re-authenticates while the host policy says relay
    /// only is dropped and reconnects; one
    /// that may stay local stays, also with a config.toml that doesn't parse
    /// (never taken for a damaged record).
    #[tokio::test]
    async fn a_local_link_re_authenticated_under_relay_only_is_dropped() {
        for relay_only in [true, false] {
            let (mut app, mut peer) = connected_app().await;
            app.astation_client
                .set_via_for_test(crate::websocket_client::LinkVia::Local);
            crate::session_protocol::r9::host_policy::write_for_test(
                &crate::paths::ProfilePaths::in_dir(peer._state.path()).pairing,
                relay_only,
            );
            peer.send
                .send(auth_required(ASTATION, &"c".repeat(64)))
                .unwrap();
            next_auth(&mut app, &mut peer).await;
            peer.send
                .send(status("authenticated", &[("method", "session_proof")]))
                .unwrap();
            if relay_only {
                until_closed(&mut app, &mut peer).await;
                assert!(!app.astation_connected);
                assert!(app.relay_only_drop.is_none());
                assert!(app.astation_reconnect_at.is_some(), "the normal reconnect");
            } else {
                pump(&mut app, &mut peer).await;
                assert!(app.astation_connected, "local allowed: kept");
                assert!(app.relay_only_drop.is_none());
            }
        }
    }

    async fn assert_fails_closed(app: &mut App, peer: &mut Peer, notice: &str) {
        until_closed(app, peer).await;
        assert!(!app.astation_connected);
        assert!(app.astation_reauth.is_none());
        // The link's r9 channels end with the socket (link loss, §R9.7a 6).
        assert!(!app.r9_channels_up());
        assert!(
            app.astation_reconnect_at.is_some(),
            "normal reconnect not scheduled"
        );
        assert!(
            app.status_message
                .as_deref()
                .is_some_and(|m| m.contains(notice)),
            "no notice containing {notice:?}: {:?}",
            app.status_message
        );
        // Nothing afterwards marks it online.
        app.process_astation_messages().await;
        assert!(!app.astation_connected);
    }

    #[tokio::test]
    async fn denied_reply_stays_offline_and_closes_for_reconnect() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        peer.send
            .send(status(
                "auth",
                &[("status", "denied"), ("message", "revoked")],
            ))
            .unwrap();
        assert_fails_closed(&mut app, &mut peer, "atem pair").await;
    }

    #[tokio::test]
    async fn expired_session_stays_offline_and_closes_for_reconnect() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        peer.send
            .send(status("error", &[("message", "Session expired")]))
            .unwrap();
        assert_fails_closed(&mut app, &mut peer, "atem pair").await;
    }

    #[tokio::test]
    async fn a_paired_profile_is_told_to_unpair_then_pair() {
        // The client's profile (a temp dir) holds a saved session: paired.
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        peer.send
            .send(status(
                "auth",
                &[("status", "denied"), ("message", "revoked")],
            ))
            .unwrap();
        assert_fails_closed(&mut app, &mut peer, crate::status::SESSION_GONE).await;
        assert_eq!(reauth_advice(false), "Run `atem pair`.");
    }

    #[tokio::test]
    async fn unanswered_proof_times_out_and_closes_for_reconnect() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        let deadline = app.astation_reauth.as_mut().expect("re-auth pending");
        assert!(*deadline > Instant::now() + REAUTH_TIMEOUT - Duration::from_secs(2));
        *deadline = Instant::now();
        assert_fails_closed(&mut app, &mut peer, "did not answer").await;
    }

    #[tokio::test]
    async fn socket_closing_during_reauthentication_reconnects_at_once() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        let (closed, _) = mpsc::unbounded_channel();
        drop(std::mem::replace(&mut peer.send, closed)); // the peer hangs up
        tokio::time::timeout(Duration::from_secs(3), async {
            while app.astation_reauth.is_some() {
                app.process_astation_messages().await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("waited for the deadline after the socket closed");
        assert!(!app.astation_connected);
        assert!(app.astation_reconnect_at.is_some());
    }

    #[tokio::test]
    async fn a_repeat_of_the_connect_time_challenge_is_ignored() {
        let (mut app, mut peer) = connected_app().await;
        // Authenticate this socket the way connect does, with challenge "a…".
        app.astation_connected = false;
        let connect_challenge = "a".repeat(64);
        peer.send
            .send(auth_required(ASTATION, &connect_challenge))
            .unwrap();
        peer.send
            .send(status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        app.astation_client.authenticate_for_test().await.unwrap();
        app.astation_connected = true;
        let connect_proof = next_auth(&mut app, &mut peer).await;
        assert_eq!(
            connect_proof["proof"],
            expected_session_proof(&connect_challenge)
        );

        // Astation re-sends that pending challenge (a hello raced it).
        peer.send
            .send(auth_required(ASTATION, &connect_challenge))
            .unwrap();
        let frames = pump(&mut app, &mut peer).await;
        assert!(
            !frames.iter().flatten().any(is_auth),
            "answered a spent challenge"
        );
        assert!(app.astation_connected, "went offline for a spent challenge");
        assert!(app.astation_reauth.is_none());
    }

    #[tokio::test]
    async fn the_pending_challenge_from_another_astation_fails_closed() {
        let (mut app, mut peer) = connected_app().await;
        let challenge = "b".repeat(64);
        peer.send.send(auth_required(ASTATION, &challenge)).unwrap();
        next_auth(&mut app, &mut peer).await;

        peer.send
            .send(auth_required("astation-impostor", &challenge))
            .unwrap();
        let frames = until_closed(&mut app, &mut peer).await;
        assert!(!frames.iter().any(is_auth), "answered a foreign Astation");
        assert!(!app.astation_connected);
        assert!(app.astation_reauth.is_none());
        assert!(!app.r9_channels_up());
        assert!(app.astation_reconnect_at.is_some());
    }

    #[tokio::test]
    async fn a_grant_during_reauthentication_never_replaces_the_saved_session() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        peer.send
            .send(status(
                "auth",
                &[
                    ("status", "granted"),
                    ("session_id", "session-other"),
                    ("token", "token-other"),
                ],
            ))
            .unwrap();
        pump(&mut app, &mut peer).await;
        assert!(app.astation_connected);
        let paths = crate::paths::ProfilePaths::in_dir(peer._state.path()).pairing;
        let record = crate::records::PairingRecord::load(&paths)
            .unwrap()
            .unwrap();
        let session = record.session_for(ASTATION).expect("saved session kept");
        assert_eq!(session.session_id, SESSION_ID);
        assert_eq!(session.token, TOKEN);
    }

    /// A re-authentication success that arrives after `atem unpair` (and
    /// `atem pair` again, with a new session) belongs to the old pairing: it
    /// is dropped, the link stays down, and nothing is refreshed or written.
    #[tokio::test]
    async fn a_delayed_reauth_success_after_unpair_or_re_pair_is_ignored() {
        let replies = [
            status("authenticated", &[("method", "session_proof")]),
            status("auth", &[("status", "granted")]),
        ];
        for re_pair in [false, true] {
            for reply in replies.clone() {
                let (mut app, mut peer) = connected_app().await;
                peer.send
                    .send(auth_required(ASTATION, &"b".repeat(64)))
                    .unwrap();
                next_auth(&mut app, &mut peer).await;
                let dir = peer._state.path().to_path_buf();
                let src = crate::profile::Sources::in_dir(&dir);
                crate::pairing::unpair(&src).unwrap();
                if re_pair {
                    let before = crate::pairing::capture(&src).unwrap();
                    crate::pairing::bind_new(&src, &before, ASTATION).unwrap();
                    crate::pairing::tests::edit(&dir, |record| {
                        record.session = Some(crate::records::SavedSession::new(
                            "new-session".into(),
                            "new-token".into(),
                            "test-machine".into(),
                        ));
                    });
                }
                let before = crate::status::tests::snapshot(&dir);
                let link = app.astation_link_gen;
                peer.send.send(reply).unwrap();
                until_closed(&mut app, &mut peer).await;
                assert!(!app.astation_connected);
                assert!(app.astation_reauth.is_none());
                // The pairing changed: the channels end with the socket.
                assert!(!app.r9_channels_up());
                assert_eq!(app.astation_link_gen, link);
                assert_eq!(
                    crate::status::tests::snapshot(&dir),
                    before,
                    "re_pair {re_pair}"
                );
                assert!(
                    app.status_message
                        .as_deref()
                        .is_some_and(|m| m.contains(crate::pairing::CHANGED)),
                    "{:?}",
                    app.status_message
                );
            }
        }
    }

    /// Credentials Astation sends for a pairing removed meanwhile are
    /// dropped: they never re-create it.
    #[tokio::test]
    async fn credentials_for_a_pairing_removed_meanwhile_are_dropped() {
        let (mut app, peer) = connected_app().await;
        let dir = peer._state.path().to_path_buf();
        crate::pairing::unpair(&crate::profile::Sources::in_dir(&dir)).unwrap();
        let before = crate::status::tests::snapshot(&dir);
        app.handle_astation_message(AstationMessage::CredentialSync {
            access_token: "access".into(),
            refresh_token: "refresh".into(),
            expires_at: 1,
            login_id: None,
            astation_id: ASTATION.into(),
            save_credentials: true,
        })
        .await;
        let shown = app.status_message.clone().unwrap_or_default();
        assert!(shown.contains(crate::pairing::CHANGED), "{shown}");
        assert_eq!(crate::status::tests::snapshot(&dir), before);
    }

    #[tokio::test]
    async fn auth_required_from_another_astation_is_not_answered() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required("astation-impostor", &"b".repeat(64)))
            .unwrap();
        let frames = until_closed(&mut app, &mut peer).await;
        assert!(!frames.iter().any(is_auth), "answered a foreign Astation");
        assert!(!app.astation_connected);
        // Another Astation: the channels end with the socket.
        assert!(!app.r9_channels_up());
        assert!(app.astation_reconnect_at.is_some());
        assert!(
            app.status_message
                .as_deref()
                .is_some_and(|m| m.contains("astation-impostor"))
        );
    }

    #[tokio::test]
    async fn duplicate_challenge_is_answered_once_and_a_new_one_resets_the_deadline() {
        let (mut app, mut peer) = connected_app().await;
        let first = "b".repeat(64);
        peer.send.send(auth_required(ASTATION, &first)).unwrap();
        next_auth(&mut app, &mut peer).await;
        let first_deadline = app.astation_reauth.unwrap();

        peer.send.send(auth_required(ASTATION, &first)).unwrap();
        let frames = pump(&mut app, &mut peer).await;
        assert!(
            !frames.iter().flatten().any(is_auth),
            "answered a duplicate challenge"
        );
        assert_eq!(app.astation_reauth.unwrap(), first_deadline);

        let second = "c".repeat(64);
        peer.send.send(auth_required(ASTATION, &second)).unwrap();
        let proof = next_auth(&mut app, &mut peer).await;
        assert_eq!(proof["proof"], expected_session_proof(&second));
        assert!(app.astation_reauth.unwrap() > first_deadline);
        assert!(!app.astation_connected);
    }

    #[tokio::test]
    async fn requests_are_ignored_while_reauthentication_is_pending() {
        let (mut app, mut peer) = connected_app().await;
        app.hosted = Some(crate::app::hosted::Hosted::default());
        let subscribe = Message::Subscribe {
            terminal_id: "ses-aaaaaaaaaaaa".into(),
            generation: uuid::Uuid::new_v4().to_string(),
        };
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;

        peer.send
            .send(AstationMessage::Terminal(subscribe.into()))
            .unwrap();
        let frames = pump(&mut app, &mut peer).await;
        assert!(app.hosted.as_ref().unwrap().inbox.is_empty());
        assert!(
            !frames
                .iter()
                .any(|frame| matches!(frame, Some(AstationMessage::SessionWire(_)))),
            "answered a request while unauthenticated"
        );
        assert!(!app.astation_connected);
    }

    /// A channel envelope (session-v1 R9.7a: `type` `channel`).
    fn envelope(handle: &str) -> String {
        serde_json::json!({"type": "channel", "event": "frame", "channel": handle,
            "frame": {"ch": "atem-ch1", "op": "rec", "ct": "AAAAAAAAAAAAAAAAAAAAAA"}})
        .to_string()
    }

    /// Runs the App's Astation step until the broker's inbox holds `n`
    /// channel envelopes (at most 3 s); their channel generations.
    async fn channel_gens(app: &mut App, n: usize) -> Vec<u64> {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                app.process_astation_messages().await;
                let channels = &app.hosted.as_ref().unwrap().channels;
                if channels.len() >= n {
                    return channels.iter().map(|(g, _)| *g).collect();
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the channel envelopes reached the broker")
    }

    /// Session-v1 R9.7a item 6 as amended (Atem's amendment at Astation's
    /// request, #120 7669966860): an unchanged re-authentication keeps the
    /// link's r9 channels. Their envelopes, demultiplexed before anything
    /// else (item 7), reach the broker before, during and after it, all on
    /// one channel generation, which the re-authentication doesn't move
    /// (the link generation moves, as before, for Astation's traffic and the
    /// Station link).
    #[tokio::test]
    async fn an_unchanged_re_authentication_keeps_the_channel_generation() {
        let (mut app, mut peer) = connected_app().await;
        app.hosted = Some(crate::app::hosted::Hosted::default());
        let (link, channels) = (app.astation_link_gen, app.r9_channel_gen);
        peer.raw.send(envelope("ph-1")).unwrap();
        assert_eq!(channel_gens(&mut app, 1).await, [channels]);
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        // The window: served.
        assert!(app.r9_channels_up() && !app.astation_connected);
        peer.raw.send(envelope("ph-1")).unwrap();
        assert_eq!(channel_gens(&mut app, 2).await, [channels; 2]);
        peer.send
            .send(status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        pump(&mut app, &mut peer).await;
        assert!(app.astation_connected);
        assert_eq!(app.astation_link_gen, link + 1);
        assert_eq!(app.r9_channel_gen, channels);
        peer.raw.send(envelope("ph-1")).unwrap();
        assert_eq!(channel_gens(&mut app, 3).await, [channels; 3]);
    }

    /// While Astation authenticates the link again it is still the live
    /// link: a `reload` (`atem logout`, say) keeps it and starts no
    /// parallel connect over it, nor does a reconnect already due; the
    /// window then ends as usual, the channels' generation kept.
    #[tokio::test]
    async fn a_reload_in_the_window_keeps_the_link_and_starts_no_connect() {
        let (mut app, mut peer) = connected_app().await;
        let channels = app.r9_channel_gen;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        app.reload_link();
        assert!(app.astation_reconnect_at.is_none(), "no reconnect over it");
        app.astation_reconnect_at = Some(Instant::now());
        app.check_astation_reconnect();
        assert!(app.astation_connect_rx.is_none(), "no parallel connect");
        assert!(app.astation_reconnect_at.is_none());
        assert!(app.astation_reauth.is_some() && app.r9_channels_up());
        peer.send
            .send(status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        pump(&mut app, &mut peer).await;
        assert!(app.astation_connected);
        assert_eq!(app.r9_channel_gen, channels);
    }

    /// An unpair while Astation authenticates the link again: its `reload`
    /// (or the 5 s pairing check) drops the link, and the window with it:
    /// no deadline is left to act on a later link.
    #[tokio::test]
    async fn an_unpair_in_the_window_drops_the_link_and_ends_the_window() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        crate::pairing::unpair(&crate::profile::Sources::in_dir(peer._state.path())).unwrap();
        app.reload_link();
        until_closed(&mut app, &mut peer).await;
        assert!(app.astation_reauth.is_none(), "the window ended with it");
        assert!(!app.r9_channels_up());
        assert!(app.astation_reconnect_at.is_some(), "the normal reconnect");
    }

    /// A link dropped in the window (relay only, a pairing change) takes
    /// the window with it: a later client starts with none.
    #[tokio::test]
    async fn a_link_dropped_in_the_window_ends_it() {
        let (mut app, mut peer) = connected_app().await;
        peer.send
            .send(auth_required(ASTATION, &"b".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        app.drop_astation_link("dropped".into());
        assert!(app.astation_reauth.is_none());
        assert!(!app.r9_channels_up() && !app.astation_link_live());
        until_closed(&mut app, &mut peer).await;
    }

    /// A new socket's link is a new channel generation (R9.7a, "Scope of a
    /// handle"): an old handle never binds to a channel of the new link.
    #[tokio::test]
    async fn a_new_link_is_a_new_channel_generation() {
        let (mut app, peer) = connected_app().await;
        let channels = app.r9_channel_gen;
        let client = AstationClient::new_with_test_state(ATEM_ID, peer._state.path());
        app.install_astation_link(client);
        assert_eq!(app.r9_channel_gen, channels + 1);
    }

    #[tokio::test]
    async fn session_messages_go_to_the_runtime_host_with_their_link() {
        let (mut app, mut peer) = connected_app().await;
        let subscribe = Message::Subscribe {
            terminal_id: "ses-aaaaaaaaaaaa".to_string(),
            generation: "g".to_string(),
        };
        // Bare `atem` never links; were it to get one, nothing is answered.
        app.handle_astation_message(AstationMessage::SessionWire(
            serde_json::to_string(&AstationMessage::Terminal(subscribe.clone().into())).unwrap(),
        ))
        .await;
        assert!(session_errors(&pump(&mut app, &mut peer).await).is_empty());

        // Inside the runtime they go to the session host, with their link.
        app.hosted = Some(crate::app::hosted::Hosted::default());
        peer.send
            .send(AstationMessage::Terminal(subscribe.into()))
            .unwrap();
        pump(&mut app, &mut peer).await;
        let inbox = &app.hosted.as_ref().unwrap().inbox;
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].0, app.astation_link_gen);
        assert!(inbox[0].1.contains("subscribe"));
    }

    fn session_errors(frames: &[Option<AstationMessage>]) -> Vec<serde_json::Value> {
        frames
            .iter()
            .flatten()
            .filter_map(|frame| match frame {
                AstationMessage::SessionWire(text) => serde_json::from_str(text).ok(),
                _ => None,
            })
            .filter(|v: &serde_json::Value| v["type"] == "session" && v["data"]["op"] == "error")
            .collect()
    }

    #[tokio::test]
    async fn a_full_session_inbox_refuses_with_busy() {
        let (mut app, mut peer) = connected_app().await;
        let mut hosted = crate::app::hosted::Hosted::default();
        for _ in 0..crate::app::hosted::INBOX_LIMIT {
            hosted
                .inbox
                .push_back((app.astation_link_gen, String::new()));
        }
        app.hosted = Some(hosted);
        let list = r#"{"type":"session","data":{"v":1,"op":"list","id":"11111111-1111-4111-8111-111111111111"}}"#;
        app.handle_astation_message(AstationMessage::SessionWire(list.into()))
            .await;
        let errors = session_errors(&pump(&mut app, &mut peer).await);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0]["data"]["code"], "busy");
        assert_eq!(
            errors[0]["data"]["re"],
            "11111111-1111-4111-8111-111111111111"
        );
    }

    #[tokio::test]
    async fn an_oversize_session_message_is_answered_with_an_error() {
        let (mut app, mut peer) = connected_app().await;
        app.hosted = Some(crate::app::hosted::Hosted::default());
        let subscribe = Message::Subscribe {
            terminal_id: "ses-aaaaaaaaaaaa".into(),
            generation: "x".repeat(40 * 1024),
        };
        peer.send
            .send(AstationMessage::Terminal(subscribe.into()))
            .unwrap();
        let errors = session_errors(&pump(&mut app, &mut peer).await);
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0]["data"]["code"], "unsupported_version");
        assert!(app.hosted.as_ref().unwrap().inbox.is_empty());
    }

    /// A host route state at `log`'s head for `host-1`.
    fn route_ready(
        log: &crate::session_protocol::membership::r9log::TestLog,
    ) -> crate::session_protocol::r9::route::RouteHandle {
        use crate::session_protocol::membership::r9log::secret;
        use crate::session_protocol::r9::route::{self, RouteIdentity, RouteState};
        let handle = route::new_handle();
        route::set(
            &handle,
            RouteState::Ready {
                id: RouteIdentity {
                    account_id: "acct-1".into(),
                    genesis_hash: log.log.genesis_hash(),
                    host_id: "host-1".into(),
                    head: log.log.head(),
                    chain: std::sync::Arc::new(
                        log.log.entries().iter().map(|e| e.hash()).collect(),
                    ),
                },
                key: std::sync::Arc::new(crate::session_protocol::r9::HostKey::new(&secret(
                    "reauth host",
                ))),
            },
        );
        handle
    }

    /// Runs the App's Astation step until Atem sent a `host_route` (at most
    /// 3 s, as [`next_auth`]), skipping anything else; its text. Panics if
    /// the socket closes.
    async fn next_route(app: &mut App, peer: &mut Peer) -> String {
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                app.process_astation_messages().await;
                while let Ok(frame) = peer.recv.try_recv() {
                    match frame {
                        Some(frame) => {
                            if let Some(route) = routes(&[Some(frame)]).pop() {
                                return route;
                            }
                        }
                        None => panic!("Atem closed the socket"),
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("no host_route reached Astation")
    }

    /// The `host_route` texts among what Atem sent.
    fn routes(frames: &[Option<AstationMessage>]) -> Vec<String> {
        frames
            .iter()
            .flatten()
            .filter_map(|m| match m {
                AstationMessage::SessionWire(text) if text.contains(r#""op":"host_route""#) => {
                    Some(text.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// Design I.5.8 through Astation's `:8080` proxy (the control feeds on;
    /// session-v1 R9.7b, Atem's reading for a local link): the App answers
    /// the Station's challenge on its authenticated local link with the
    /// relay link's proof (for the pairing's Astation id and this host's
    /// `atem_id`), at once in each authentication (a fresh one in the same
    /// authentication only 30 s after its proof's verdict: `route.rs`);
    /// none while Astation re-authenticates the link, a fresh one after it.
    /// The Station's verdict never makes the link routed, and a refusal
    /// keeps it: it is owner-present Astation's (the refusal's runtime.log
    /// line is the route's), with no reconnect.
    #[tokio::test]
    async fn a_local_link_answers_the_stations_challenge_per_authentication_and_keeps_a_refusal() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use atem_client::host_route::{
            HostChallenge, HostRouteRefusal, RelayReply, RouteKind, verify_host_route_message,
            verify_host_route_message_as,
        };
        let mut log = TestLog::genesis("acct-1", &secret("reauth astation"));
        log.add_host("host-1", 1, &secret("reauth host"));
        let (mut app, mut peer) = connected_app_with(Some(route_ready(&log))).await;
        let link = app.astation_link_gen;
        // A proxy proof, which the relay's verifier refuses.
        let verified = |route: &str, challenge: &HostChallenge| {
            assert_eq!(
                verify_host_route_message(
                    &log.log,
                    route.as_bytes(),
                    &challenge.nonce,
                    ASTATION,
                    ATEM_ID,
                ),
                Err(HostRouteRefusal::Malformed("type")),
                "never a relay route"
            );
            verify_host_route_message_as(
                RouteKind::Proxy,
                &log.log,
                route.as_bytes(),
                &challenge.nonce,
                ASTATION,
                ATEM_ID,
            )
            .map(|r| r.host_id)
        };
        let first = HostChallenge::new(ASTATION);
        peer.raw.send(first.to_json().to_string()).unwrap();
        let sent = next_route(&mut app, &mut peer).await;
        assert_eq!(verified(&sent, &first).as_deref(), Ok("host-1"));
        // A second one in this authentication: ignored.
        peer.raw
            .send(HostChallenge::new(ASTATION).to_json().to_string())
            .unwrap();
        assert!(routes(&pump(&mut app, &mut peer).await).is_empty());
        // Astation re-authenticates the link: none meanwhile.
        peer.send
            .send(auth_required(ASTATION, &"c".repeat(64)))
            .unwrap();
        next_auth(&mut app, &mut peer).await;
        let lines = app.astation_client.local_route_lines_for_test();
        peer.raw
            .send(HostChallenge::new(ASTATION).to_json().to_string())
            .unwrap();
        assert!(
            routes(&pump(&mut app, &mut peer).await).is_empty(),
            "re-authenticating"
        );
        assert_eq!(
            app.astation_client.local_route_lines_for_test(),
            lines + 1,
            "ignored with a runtime.log line"
        );
        peer.send
            .send(status("authenticated", &[("method", "session_proof")]))
            .unwrap();
        // (`send` and `raw` are two channels: one after the other.)
        tokio::time::timeout(Duration::from_secs(3), async {
            while !app.astation_connected {
                app.process_astation_messages().await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("re-authenticated");
        assert_eq!(app.astation_link_gen, link + 1);
        let fresh = HostChallenge::new(ASTATION);
        peer.raw.send(fresh.to_json().to_string()).unwrap();
        let sent = next_route(&mut app, &mut peer).await;
        assert_eq!(
            verified(&sent, &fresh).as_deref(),
            Ok("host-1"),
            "a fresh one after the re-authentication"
        );
        assert!(routes(&pump(&mut app, &mut peer).await).is_empty(), "one");
        // The Station refuses the proof: the link stays, not routed, no
        // reconnect.
        peer.raw
            .send(
                RelayReply::refused(&HostRouteRefusal::StaleLog)
                    .to_json()
                    .to_string(),
            )
            .unwrap();
        let frames = pump(&mut app, &mut peer).await;
        assert!(frames.iter().all(Option::is_some), "the socket stays open");
        assert!(app.astation_connected && !app.astation_routed);
        assert_eq!(app.astation_link_gen, link + 1);
        assert!(app.astation_reconnect_at.is_none());
        assert!(!app.astation_client.is_ws_closed());
    }
}
