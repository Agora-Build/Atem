//! The App inside `atem runtime`: it holds the Astation connection, but the
//! sessions are the broker's (each in an `atem worker`) and the session
//! host is the broker's (src/runtime/host_bridge.rs). The broker takes the
//! session-family messages the App received (`inbox`). Executable messages,
//! including Chisel/mark, use the broker's durable work scheduler.
//!
//! The TUI without a runtime (bare `atem`) opens no Astation connection at
//! all, so it never sees a session-family message.
use super::App;
use crate::runtime::refusal_log;
use crate::session_protocol::wire::{self, Envelope, ErrorCode, Op, SessionMessage};
use std::collections::VecDeque;
use std::time::Instant;

/// Messages kept for the session host per pass, at most.
pub const INBOX_LIMIT: usize = 1024;
/// A relay message larger than this is dropped and counted in runtime.log
/// (§R9.9: a relay message to Atem is at most 256 KiB, the `push_hint`
/// bound; the relay splits a larger `push_ack`, about 337 bytes an
/// identity).
pub const RELAY_MESSAGE_BYTES: usize = 256 * 1024;
/// The bound of the relay message `text` (bytes): [`RELAY_MESSAGE_BYTES`],
/// or, while a mailbox of the host's own runs (`mailboxes`:
/// `HostFeatures::mailboxes`, host senders' with `host.senders` or the
/// native mailbox with `host.native_mail`), 512 KiB for a mailbox message
/// (host-work-v1 §11.5 rule 9; designs/offline-tasks.md §2.4), told by its
/// top-level `type` and `op` (a scan that builds no tree). With neither,
/// as on main.
pub fn relay_bound_with(text: &str, mailboxes: bool) -> usize {
    use atem_client::host_mail::mailbox::{MAX_MAILBOX_MESSAGE_BYTES, is_mailbox_op};
    if mailboxes && crate::session_protocol::r9::peek::relay_op(text, is_mailbox_op) {
        MAX_MAILBOX_MESSAGE_BYTES
    } else {
        RELAY_MESSAGE_BYTES
    }
}

/// Relay messages kept for the broker per pass, at most (the rest are
/// dropped: what they acknowledged is resent and acknowledged again).
pub const RELAY_LIMIT: usize = 64;
/// r9 channel envelopes kept for the broker per pass, at most (bytes; each
/// is at most 2 MiB, §R9.7a). Beyond it the envelope's channel is closed
/// (`busy`), never silently short of a frame.
pub const CHANNEL_INBOX_BYTES: usize = 32 << 20;
/// The route reconnect (§R9.7b) waits this long at most for the link's
/// unwritten channel envelopes to go out.
pub const ROUTE_RECONNECT_FLUSH: std::time::Duration = std::time::Duration::from_secs(5);
/// The route reconnect (§R9.7b) waits this long at most for r9 channels
/// mid-admission (a client that keeps opening channels can't hold it off).
pub const ROUTE_RECONNECT_ADMISSION: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(Debug, Default)]
pub struct Hosted {
    /// Session-family messages from the authenticated link, with the link
    /// generation they arrived on (raw JSON, decoded strictly by the host).
    pub inbox: VecDeque<(u64, String)>,
    /// Refusals answered here (oversize, a full inbox): (link generation,
    /// runtime.log line), written by the broker under its rate limit.
    pub refused: Vec<(u64, String)>,
    /// r9 channel envelopes from the link (§R9.7a), with the channel
    /// layer's generation they arrived on (`App::r9_channel_gen`), in
    /// order.
    pub channels: VecDeque<(u64, String)>,
    /// Their bytes.
    pub channel_bytes: usize,
    /// Channels whose envelope was refused unread: (the channel layer's
    /// generation, handle, close reason): `busy` when it didn't fit the
    /// inbox, `too_large` over the envelope bound.
    pub channel_overflow: Vec<(u64, String, &'static str)>,
    /// Relay messages from the link (§R9.9: `push_ack`), with the link
    /// generation they arrived on and the route counts on its socket when
    /// they were read (designs/offline-tasks.md §3.7), in order (at most
    /// `RELAY_LIMIT`).
    pub relay: VecDeque<(
        u64,
        String,
        crate::session_protocol::r9::route::RouteContact,
    )>,
    /// Relay messages dropped (over a bound), for runtime.log.
    pub relay_dropped: u64,
}

impl App {
    /// A `session`, `terminal` or `agentChat` message from Astation: for the
    /// broker's session host while the link is authenticated, else refused.
    pub(super) fn session_wire(&mut self, text: String) {
        // Only on an authenticated, open link (cleared while re-authenticating).
        if !self.astation_connected || self.astation_client.is_ws_closed() {
            return;
        }
        let link = self.astation_link_gen;
        // Only `atem runtime` has a link (bare `atem` opens none).
        let Some(hosted) = self.hosted.as_mut() else {
            return;
        };
        if hosted.inbox.len() < INBOX_LIMIT {
            hosted.inbox.push_back((link, text));
            return;
        }
        let decoded = wire::decode(text.as_bytes());
        let request = refusal_log::Request::of(&decoded, &text);
        let line = refusal_log::line(&request, "busy", Some("inbox full"));
        if hosted.refused.len() < INBOX_LIMIT {
            hosted.refused.push((link, line));
        }
        let re = match decoded {
            Ok(Envelope::Session(m)) => Some(m.id),
            Ok(Envelope::Family(_)) => None,
            Err(e) => e.id,
        };
        // The host's inbox is full: `busy` (the client may retry).
        self.session_refusal(re, ErrorCode::Busy, None);
    }

    /// An r9 channel envelope for the broker's r9 host (§R9.7a), while the
    /// link carries channels ([`App::r9_channels_up`]: Astation
    /// re-authenticating it included).
    pub(super) fn channel_envelope(&mut self, text: String) {
        if !self.r9_channels_up() {
            return;
        }
        let link = self.r9_channel_gen;
        let Some(hosted) = self.hosted.as_mut() else {
            return;
        };
        if hosted.channel_bytes + text.len() <= CHANNEL_INBOX_BYTES {
            hosted.channel_bytes += text.len();
            hosted.channels.push_back((link, text));
            return;
        }
        #[derive(serde::Deserialize)]
        struct Peek {
            channel: Option<String>,
        }
        if let Some(handle) = serde_json::from_str::<Peek>(&text)
            .ok()
            .and_then(|p| p.channel)
            .filter(|h| crate::session_protocol::r9::envelope::is_handle(h))
            && hosted.channel_overflow.len() < INBOX_LIMIT
        {
            hosted.channel_overflow.push((
                link,
                handle,
                crate::session_protocol::r9::envelope::reason::BUSY,
            ));
        }
    }

    /// A relay message (`push_ack`) for the broker's r9 push, while the
    /// link is authenticated; beyond the bound it is dropped (what it
    /// acknowledged is resent and acknowledged again).
    pub(super) fn relay_message(
        &mut self,
        text: String,
        stamp: Option<crate::session_protocol::r9::route::RouteContact>,
    ) {
        if !self.r9_link_up() {
            return;
        }
        // The route counts on the socket when the message was read: the
        // relay reader's stamp, else (Astation's local link, whose route
        // moves in this drain) the route's counts now, in order with the
        // route events this drain handled (designs/offline-tasks.md §3.7).
        let stamp = stamp.unwrap_or_else(|| self.astation_client.route_contact());
        let link = self.astation_link_gen;
        let Some(hosted) = self.hosted.as_mut() else {
            return;
        };
        if hosted.relay.len() < RELAY_LIMIT
            && (text.len() <= RELAY_MESSAGE_BYTES
                || text.len() <= relay_bound_with(&text, self.host_features.mailboxes()))
        {
            hosted.relay.push_back((link, text, stamp));
            return;
        }
        self.relay_dropped(text.len());
    }

    /// A `host_challenge` or a verdict the Station sent through Astation's
    /// local link (the control feeds on; design I.5.8, "Which host is
    /// calling"): answered or checked by the link's route, in order with
    /// Astation's messages, only while Astation has authenticated the link
    /// (otherwise ignored, with the route's runtime.log line). A verdict is
    /// informational on the host: it changes nothing but that line. An ok
    /// is the Station's association for the link's calls (the link stays
    /// Astation's, never routed); a refusal keeps the link, which is
    /// owner-present Astation's, and the Station refuses the link's calls
    /// as it does today, so its gate stays closed.
    pub(super) fn local_route_message(&mut self, text: &str, read_at: Instant) {
        if !self.astation_connected || self.astation_reauth.is_some() {
            // Not authenticated now: ignored, with the route's line.
            self.astation_client.local_route_ignored(text);
            return;
        }
        let verdict = self.astation_client.local_route_message(text, read_at);
        self.local_route_verdict(verdict);
    }

    /// The local route's verdict on its proof, if one counted: the
    /// Station's `service_suspended` refusal (III.5) records its text, the
    /// link kept; an ok lifts one read on the local link.
    pub(super) fn local_route_verdict(
        &mut self,
        verdict: Option<crate::session_protocol::r9::route::RouteResult>,
    ) {
        use crate::session_protocol::r9::route::RouteResult;
        match verdict {
            Some(RouteResult::Suspended(text)) => self.local_route_suspended(text),
            Some(RouteResult::Routed { .. }) => self.local_route_ok(),
            _ => {}
        }
    }

    /// A relay message dropped unread (over its bound, or past this pass's
    /// count), `bytes` long: counted while the link carries r9 (as
    /// `relay_message` takes them), never its content; logged at powers of
    /// two.
    pub(super) fn relay_dropped(&mut self, bytes: usize) {
        if !self.r9_link_up() {
            return;
        }
        let Some(hosted) = self.hosted.as_mut() else {
            return;
        };
        hosted.relay_dropped += 1;
        if hosted.relay_dropped.is_power_of_two() {
            eprintln!(
                "atem runtime: r9: {} relay message(s) dropped (over {} KiB or {} a pass; the last {} bytes)",
                hosted.relay_dropped,
                RELAY_MESSAGE_BYTES / 1024,
                RELAY_LIMIT,
                bytes
            );
        }
    }

    /// An r9 channel envelope refused unread (over its bound): its channel
    /// is closed with `why` by the broker.
    pub(super) fn channel_refused(&mut self, handle: String, why: &'static str) {
        if !self.r9_channels_up() {
            return;
        }
        let link = self.r9_channel_gen;
        if let Some(hosted) = self.hosted.as_mut()
            && hosted.channel_overflow.len() < INBOX_LIMIT
        {
            hosted.channel_overflow.push((link, handle, why));
        }
    }

    /// A session-family message over the size bound: dropped unread and
    /// refused (`unsupported_version`), with a runtime.log line.
    pub(super) fn session_oversize(&mut self, id: Option<String>, family: &str) {
        if self.astation_connected && !self.astation_client.is_ws_closed() {
            let link = self.astation_link_gen;
            if let Some(hosted) = self.hosted.as_mut()
                && hosted.refused.len() < INBOX_LIMIT
            {
                let request = refusal_log::Request::family_only(family);
                let line = refusal_log::line(&request, "unsupported_version", Some("oversize"));
                hosted.refused.push((link, line));
            }
        }
        self.session_refusal(id, ErrorCode::UnsupportedVersion, None);
    }

    /// A session `error` with `code` (answering `re`) on an authenticated link.
    pub(super) fn session_refusal(
        &mut self,
        re: Option<String>,
        code: ErrorCode,
        detail: Option<&str>,
    ) {
        if !self.astation_connected || self.astation_client.is_ws_closed() {
            return;
        }
        let _ = self
            .astation_client
            .try_send_wire(error_detail_text(re, code, detail), false);
    }

    /// The link carries r9 traffic: authenticated by Astation, or routed
    /// for r9 only on a host route proof (§R9.7b); open either way.
    pub(crate) fn r9_link_up(&self) -> bool {
        (self.astation_connected || self.astation_routed) && !self.astation_client.is_ws_closed()
    }

    /// The link carries r9 channels (§R9.7a): as [`App::r9_link_up`], and
    /// also while Astation authenticates an authenticated link again over
    /// the open socket (`app/reauth.rs`). A channel's authority is
    /// `atem-ch1`'s and the device list's (R9.6, R9.7), never Astation's
    /// authentication of the link: an unchanged re-authentication keeps the
    /// link's channels, served throughout (Atem's amendment of R9.7a item
    /// 6 at Astation's request, #120 7669966860). A failed one closes the
    /// socket, and the channels end with it.
    pub(crate) fn r9_channels_up(&self) -> bool {
        self.astation_link_live() && !self.astation_client.is_ws_closed()
    }

    /// The App holds a link: Astation's authenticated link, a routed one
    /// (§R9.7b), or one Astation authenticates again over its open socket
    /// (`app/reauth.rs`), which is still the live link: no reconnect is
    /// started over it, and a pairing change drops it as it drops any.
    pub fn astation_link_live(&self) -> bool {
        self.astation_connected || self.astation_routed || self.astation_reauth.is_some()
    }

    /// The link authenticated under a pairing since replaced (`atem
    /// unpair`, a new pairing): dropped with its attachments, Astation
    /// re-authenticating it included (the device list's removal has
    /// ended its channels by then, or does at the next pass). True when
    /// it was.
    pub fn drop_link_if_pairing_changed(&mut self) -> bool {
        let stale = self.astation_link_live()
            && self
                .astation_client
                .capture()
                .is_some_and(|capture| capture.check().is_err());
        if stale {
            self.drop_astation_link("The Astation pairing changed; the link was dropped".into());
        }
        stale
    }

    /// The runtime's `reload` (`atem unpair`, `atem logout`): a link whose
    /// pairing changed is dropped; with no link at all, a connect is tried
    /// now (credentials or the pairing may have changed). A live link, the
    /// one Astation authenticates again included, is kept: no parallel
    /// connect replaces it.
    pub fn reload_link(&mut self) {
        self.drop_link_if_pairing_changed();
        if !self.astation_link_live() {
            self.astation_reconnect_at = Some(Instant::now());
        }
    }

    /// §R9.7b, after a device list was pinned or a held one reconciled
    /// (`route_reconnect`): once nothing is in flight (no Astation
    /// operation (`op_running`), no connect or re-authentication, no
    /// session-family message waiting for admission, for up to
    /// [`ROUTE_RECONNECT_ADMISSION`] no r9 channel mid-admission
    /// (`admitting`), and for up to [`ROUTE_RECONNECT_FLUSH`] no channel
    /// envelope still unwritten, e.g. the welcome of the channel that
    /// reconciled the list), a relay link that proved no route (it answered
    /// no challenge then, or it is an operation's link, which never does)
    /// is dropped and reconnected at once, so the new link answers the
    /// relay's challenge and is routed. For unlock custody (#234, plan row
    /// 7(a); in every build since the cutover), so is a local link opened
    /// without the route
    /// its proxied proof needs (no list was pinned then), or with it but
    /// never proved on its socket (the Station's challenge came while the
    /// list was held or frozen, and Astation's proxy sends no fresh one
    /// unprompted; row 7's review, M5), once `local_route_proof` says the
    /// host answers that proof now: the new link answers the Station's
    /// challenge Astation's proxy forwards. Only
    /// while the host can still answer one (else the event is dropped,
    /// logged). Once per event: any other local link, a link that already
    /// proved, or no link at all (the next connect proves) ends it too, and
    /// so does a local link relay only is about to drop (a paired host's
    /// since the owner's decision of 2026-12-20: that drop reconnects
    /// through the relay, where the new link proves at connect; the local
    /// branch stays for the local route proof's follow-up).
    pub fn route_reconnect_due(&mut self, op_running: bool, admitting: bool) -> bool {
        let Some(since) = self.route_reconnect else {
            return false;
        };
        // A paired host's local link is dropped by relay only (the owner's
        // decision of 2026-12-20), which reconnects through the relay, where
        // the new link proves its route at connect: no reconnect of its own.
        if self.drop_waits() {
            self.route_reconnect = None;
            return false;
        }
        if self.reconnect_waits(since, op_running, admitting) {
            return false;
        }
        self.route_reconnect = None;
        let local = self.local_route_proof
            && (self.astation_client.local_route_missing()
                || self.astation_client.local_route_unproved());
        if !self.r9_link_up() || !(self.astation_client.route_unproved() || local) {
            return false;
        }
        let ready = matches!(
            *self.host_route.lock().unwrap_or_else(|e| e.into_inner()),
            crate::session_protocol::r9::route::RouteState::Ready { .. }
        );
        if !ready {
            eprintln!(
                "atem runtime: r9: relay link not reconnected: the host can't answer a challenge now"
            );
            return false;
        }
        if admitting {
            eprintln!("atem runtime: r9: channels still opening after 30 s; reconnecting anyway");
        }
        if local {
            eprintln!(
                "atem runtime: r9: local link reconnecting to prove its route through Astation's proxy (unlock custody)"
            );
            self.drop_astation_link("The local link reconnects to prove its route".into());
            return true;
        }
        eprintln!("atem runtime: r9: relay link reconnecting to prove its route");
        self.drop_astation_link("The relay link reconnects to prove its route".into());
        true
    }

    /// Whether a reconnect for an event at `since` waits: an Astation
    /// operation runs (`op_running`, or its route is open), a connect or a
    /// re-authentication is under way, a session-family message waits for
    /// admission, for up to [`ROUTE_RECONNECT_FLUSH`] a channel envelope is
    /// still unwritten, or for up to [`ROUTE_RECONNECT_ADMISSION`] an r9
    /// channel is mid-admission (`admitting`).
    fn reconnect_waits(&self, since: Instant, op_running: bool, admitting: bool) -> bool {
        let waiting = self.hosted.as_ref().is_some_and(|h| {
            !h.inbox.is_empty() || !h.channels.is_empty() || !h.channel_overflow.is_empty()
        });
        let unwritten =
            self.astation_client.channel_unwritten() > 0 && since.elapsed() < ROUTE_RECONNECT_FLUSH;
        let admitting_now = admitting && since.elapsed() < ROUTE_RECONNECT_ADMISSION;
        op_running
            || self.op_route.is_some()
            || self.astation_connect_rx.is_some()
            || self.astation_reauth.is_some()
            || waiting
            || unwritten
            || admitting_now
    }

    /// host-work-v1 §11.4 "An identity change" (Astation's item 15 on
    /// #120; the broker asks with the control feeds on, and in every build
    /// when a relay link's route found another route identity at a fresh
    /// challenge, §R9.7b: `identity_reconnect`): the host's identity moved
    /// while its link was up, or while Astation authenticated it again (the
    /// same socket), so that socket's association (Astation's
    /// authentication of it, and on the relay the route proof its challenge
    /// got) is the old identity's, and the host never relabels it the new
    /// one's. Once nothing is in
    /// flight (the waits of the route reconnect, above: the re-verify's own
    /// operation first, and a re-authentication until Astation answered,
    /// then the link is up again), the link is dropped and the normal
    /// reconnect opens a new socket, which Astation authenticates and whose
    /// challenge the host answers under the new identity; its Station link
    /// then reads the feed from 0. Once per event: no link, or a link on
    /// another socket already (a reconnect came first), ends it unused. Any
    /// link kind: a local link's (`:8080`) authentication is the socket's
    /// too, and so is the route proof it gave the Station through
    /// Astation's proxy (design I.5.8), which answers nothing more on that
    /// socket meanwhile.
    pub fn identity_reconnect_due(&mut self, op_running: bool, admitting: bool) -> bool {
        let Some((since, socket)) = self.identity_reconnect else {
            return false;
        };
        if self.reconnect_waits(since, op_running, admitting) {
            return false;
        }
        self.identity_reconnect = None;
        if !self.r9_link_up() || self.astation_client.socket_id() != socket {
            return false;
        }
        eprintln!(
            "atem runtime: this host's identity changed on its Astation link; reconnecting, so the link is authenticated, and proves its route, under the new identity"
        );
        self.drop_astation_link(
            "This host's identity changed; the Astation link reconnects under it".into(),
        );
        true
    }

    /// Drops the Astation link (closing its socket) and schedules the
    /// normal reconnect, which authenticates it again.
    pub fn drop_astation_link(&mut self, reason: String) {
        // A link Astation was authenticating again was Astation's: its
        // window ends with it, and nothing of it outlives the client.
        let reauth = self.astation_reauth.take().is_some();
        let was_routed = self.astation_routed;
        let was_connected = self.astation_connected || (reauth && !was_routed);
        self.astation_connected = false;
        self.astation_routed = false;
        // A routed link was never Astation's: its drop starts no grace.
        if was_connected {
            self.on_astation_disconnect();
        }
        self.astation_client = crate::websocket_client::AstationClient::new();
        self.rebuild_menu();
        self.status_message = Some(reason);
        self.astation_reconnect_at = Some(if was_routed && !was_connected {
            self.routed_retry_at()
        } else {
            Instant::now()
        });
    }
}

/// The answer to a session-family message when no session host serves it
/// (the runtime's journal could not be opened).
pub fn refusal(re: Option<String>) -> String {
    error_text(re, ErrorCode::UnsupportedVersion)
}

/// The detail of the refusal of an op removed in atem-session r6.
pub const REMOVED_OP: &str = "removed in atem-session r6";

/// The detail of the refusal of a plaintext relay-only message (§R9.8a).
pub const REMOVED_POLICY_OP: &str =
    "removed: relay only is set inside an r9 channel (host_policy_set)";

/// A session `error{code}` answering `re`.
pub fn error_text(re: Option<String>, code: ErrorCode) -> String {
    error_detail_text(re, code, None)
}

/// A session `error{code, detail}` answering `re`.
pub fn error_detail_text(re: Option<String>, code: ErrorCode, detail: Option<&str>) -> String {
    let message = Envelope::Session(SessionMessage {
        id: uuid::Uuid::new_v4().to_string(),
        re,
        op: Op::Error {
            code,
            detail: detail.map(str::to_string),
            revision: None,
            controller: None,
        },
    });
    String::from_utf8(wire::encode(&message)).expect("wire JSON is UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The re-review's F4 on Astation's local link, whose route the App
    /// moves in its drain: each Station message is stamped with the route
    /// counts as the App reads it, in order with the challenges and
    /// verdicts of the same drain (a `heads` before the proof's ok: no
    /// announcement; after it: the announcement; after a fresh challenge:
    /// retired), and a relay link reader's stamp is kept as it came.
    #[test]
    fn station_messages_are_stamped_with_the_route_counts_they_were_read_under() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteContact, RouteIdentity, RouteState};
        use atem_client::host_route::{HostChallenge, RelayReply};
        let state = tempfile::tempdir().unwrap();
        let _profile = crate::test_profile::use_dir(state.path());
        let mut log = TestLog::genesis("acct-1", &secret("stamp astation"));
        log.add_host("host-1", 1, &secret("stamp host"));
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
                    "stamp host",
                ))),
            },
        );
        let mut app = App::new();
        app.astation_client = crate::websocket_client::AstationClient::new();
        app.astation_client
            .set_via_for_test(crate::websocket_client::LinkVia::Local);
        app.astation_client.local_route_for_test(handle, "room");
        app.astation_client
            .announce_for_test(&[atem_client::host_features::HOST_NATIVE_MAIL]);
        let _sent = app.astation_client.capture_sent_for_test();
        app.astation_connected = true;
        app.hosted = Some(Hosted::default());
        let t0 = Instant::now();
        let challenge = HostChallenge::new("room").to_json().to_string();
        let ok = RelayReply::Ok {
            host_id: "host-1".into(),
            head: log.log.head(),
        }
        .to_json()
        .to_string();
        let heads = |n: u64| format!(r#"{{"type":"relay","op":"heads","v":1,"n":{n}}}"#);
        // One drain: the challenge (answered), a `heads`, the ok (the
        // announcement handed over), a `heads`, a fresh challenge (too
        // early: ignored, its retirement counted), a `heads`, and one a
        // relay link's reader stamped.
        app.local_route_message(&challenge, t0);
        app.relay_message(heads(1), None);
        app.local_route_message(&ok, t0 + std::time::Duration::from_secs(1));
        app.relay_message(heads(2), None);
        let fresh = HostChallenge::new("room").to_json().to_string();
        app.local_route_message(&fresh, t0 + std::time::Duration::from_secs(2));
        app.relay_message(heads(3), None);
        let reader = RouteContact {
            proofs: 7,
            ..RouteContact::default()
        };
        app.relay_message(heads(4), Some(reader));
        let stamps: Vec<(String, RouteContact)> = app
            .hosted
            .as_ref()
            .unwrap()
            .relay
            .iter()
            .map(|(_, text, stamp)| (text.clone(), *stamp))
            .collect();
        let proved = RouteContact {
            station_seen: true,
            proofs: 1,
            retirements: 1,
            ..RouteContact::default()
        };
        let announced = RouteContact {
            announced: 1,
            announced_proof: 1,
            announced_retirements: 1,
            ..proved
        };
        let retired = RouteContact {
            retirements: 2,
            ..announced
        };
        assert_eq!(
            stamps,
            vec![
                (heads(1), proved),
                (heads(2), announced),
                (heads(3), retired),
                (heads(4), reader),
            ]
        );
        assert!(retired.retired());
        assert_eq!(app.astation_client.route_contact(), retired);
    }

    /// Task 30 re-review N4: a relay message dropped unread is counted
    /// only while the link carries r9, as `relay_message` takes them.
    #[test]
    fn a_relay_drop_counts_only_while_the_r9_link_is_up() {
        let _profile = crate::test_profile::temp();
        let mut app = App::new();
        app.hosted = Some(Hosted::default());
        app.relay_dropped(RELAY_MESSAGE_BYTES + 1);
        assert_eq!(app.hosted.as_ref().unwrap().relay_dropped, 0);
        app.astation_routed = true;
        app.relay_dropped(RELAY_MESSAGE_BYTES + 1);
        assert_eq!(app.hosted.as_ref().unwrap().relay_dropped, 1);
    }

    /// host-work-v1 §11.5 rule 9: while a mailbox of the host's own runs
    /// (`host.senders`, or `host.native_mail` alone:
    /// designs/offline-tasks.md §2.4), a mailbox message (told by its
    /// top-level `type` and `op`, scanned) keeps a 512 KiB bound; every
    /// other relay message, `heads` included, and every message with
    /// neither (as on main) keeps 256 KiB.
    #[test]
    fn mailbox_messages_keep_their_own_bound_only_with_a_mailbox() {
        let padded = |op: &str, len: usize| {
            let head = format!(r#"{{"type":"relay","op":"{op}","pad":""#);
            let pad = "a".repeat(len - head.len() - 2);
            format!(r#"{head}{pad}"}}"#)
        };
        let big = padded("mailbox_sync_result", RELAY_MESSAGE_BYTES + 1);
        assert_eq!(big.len(), RELAY_MESSAGE_BYTES + 1);
        assert_eq!(relay_bound_with(&big, true), 512 * 1024);
        assert_eq!(relay_bound_with(&big, false), RELAY_MESSAGE_BYTES);
        let heads = padded("heads", RELAY_MESSAGE_BYTES + 1);
        assert_eq!(relay_bound_with(&heads, true), RELAY_MESSAGE_BYTES);
        let not_relay = big.replacen(r#""relay""#, r#""other""#, 1);
        assert_eq!(relay_bound_with(&not_relay, true), RELAY_MESSAGE_BYTES);
        // The App keeps such a page for the broker with either mailbox,
        // `host.native_mail` alone included (offline-tasks.md §2.4: a native
        // page over 256 KiB is never dropped), and drops it with neither.
        let _profile = crate::test_profile::temp();
        let kept = |features: crate::runtime::test_hooks::HostFeatures| {
            let mut app = App::new();
            app.hosted = Some(Hosted::default());
            app.astation_routed = true;
            app.host_features = features;
            app.relay_message(big.clone(), None);
            let hosted = app.hosted.as_ref().unwrap();
            (hosted.relay.len(), hosted.relay_dropped)
        };
        let parse = |v: &str| crate::runtime::test_hooks::HostFeatures::parse(v).unwrap();
        assert_eq!(kept(parse("host.delegated")), (1, 0), "native mail alone");
        assert_eq!(
            kept(parse("host.delegated,host.senders,-host.native_mail")),
            (1, 0),
            "host senders alone"
        );
        assert_eq!(
            kept(parse("host.delegated,-host.native_mail")),
            (0, 1),
            "neither"
        );
    }

    /// §R9.7b: the reconnect after a pin waits for a running operation (or
    /// a session-family message waiting for admission); with no relay link
    /// that proved no route (none at all here) the event ends unused.
    #[test]
    fn the_route_reconnect_waits_and_happens_once_per_event() {
        let _profile = crate::test_profile::temp();
        let mut app = App::new();
        app.hosted = Some(Hosted::default());
        assert!(!app.route_reconnect_due(false, false), "no event");
        app.route_reconnect = Some(Instant::now());
        assert!(!app.route_reconnect_due(true, false));
        assert!(
            app.route_reconnect.is_some(),
            "kept while an operation runs"
        );
        app.hosted
            .as_mut()
            .unwrap()
            .inbox
            .push_back((1, "{}".into()));
        assert!(!app.route_reconnect_due(false, false));
        assert!(app.route_reconnect.is_some(), "kept while a request waits");
        app.hosted.as_mut().unwrap().inbox.clear();
        assert!(
            !app.route_reconnect_due(false, false),
            "no link to reconnect"
        );
        assert!(app.route_reconnect.is_none(), "consumed");
        assert!(app.astation_reconnect_at.is_none());
    }

    /// host-work-v1 §11.4 "An identity change": the reconnect after the
    /// host's identity moved on its live link waits for a running
    /// operation (the re-verify's own) or a request waiting for admission,
    /// then drops that socket's link, once; an event for a socket the
    /// client no longer runs on (a reconnect came first), or with no link,
    /// ends unused and leaves the link alone.
    #[test]
    fn the_identity_reconnect_waits_and_drops_only_its_own_socket_once() {
        let _profile = crate::test_profile::temp();
        let linked = |socket: u64| {
            let mut app = App::new();
            app.hosted = Some(Hosted::default());
            app.astation_client.relay_link_for_test();
            app.astation_client.socket_id_for_test(socket);
            app.astation_connected = true;
            app
        };
        let mut app = linked(41);
        assert!(!app.identity_reconnect_due(false, false), "no event");
        app.identity_reconnect = Some((Instant::now(), 41));
        assert!(!app.identity_reconnect_due(true, false));
        assert!(
            app.identity_reconnect.is_some(),
            "kept while an operation runs"
        );
        app.hosted
            .as_mut()
            .unwrap()
            .inbox
            .push_back((1, "{}".into()));
        assert!(!app.identity_reconnect_due(false, false));
        assert!(
            app.identity_reconnect.is_some(),
            "kept while a request waits"
        );
        app.hosted.as_mut().unwrap().inbox.clear();
        assert!(app.identity_reconnect_due(false, false), "reconnected");
        assert!(!app.astation_connected);
        assert!(app.astation_reconnect_at.is_some());
        assert!(app.identity_reconnect.is_none(), "consumed");
        // Another socket already: unused, the link stays.
        let mut app = linked(42);
        app.identity_reconnect = Some((Instant::now(), 41));
        assert!(!app.identity_reconnect_due(false, false));
        assert!(app.identity_reconnect.is_none() && app.astation_connected);
        // No link: unused.
        let mut app = App::new();
        app.hosted = Some(Hosted::default());
        app.identity_reconnect = Some((Instant::now(), 0));
        assert!(!app.identity_reconnect_due(false, false));
        assert!(app.identity_reconnect.is_none());
        assert!(app.astation_reconnect_at.is_none());
    }

    /// Unlock custody (#234, plan row 7(a)): the proxied route proof is
    /// answered on a host with a pinned list. A local link opened before
    /// its list was pinned has no route; once a list is pinned (the route
    /// state now serving, `local_route_proof` set again by the broker) it
    /// is reconnected once, as a relay link that proved no route is, so the
    /// new link answers the Station's challenge (in every build since the
    /// cutover, the control feeds on or not). Never while the list isn't
    /// pinned, nor for a local link that has its route. Since the owner's
    /// decision of 2026-12-20 the broker sets `local_route_proof` through
    /// `set_local_route_proof`, which has relay only drop the local link of
    /// a paired host instead (this reconnect's local branch kept for the
    /// local route proof's follow-up).
    #[test]
    fn a_custody_hosts_local_link_without_its_route_reconnects_once_a_list_is_pinned() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteIdentity, RouteState};
        use crate::websocket_client::LinkVia;
        let _profile = crate::test_profile::temp();
        let mut log = TestLog::genesis("acct-1", &secret("custody route astation"));
        log.add_host("host-1", 1, &secret("custody route host"));
        let ready = RouteState::Ready {
            id: RouteIdentity {
                account_id: "acct-1".into(),
                genesis_hash: log.log.genesis_hash(),
                host_id: "host-1".into(),
                head: log.log.head(),
                chain: std::sync::Arc::new(log.log.entries().iter().map(|e| e.hash()).collect()),
            },
            key: std::sync::Arc::new(crate::session_protocol::r9::HostKey::new(&secret(
                "custody route host",
            ))),
        };
        let linked = |controls: bool, pinned: bool| {
            let mut app = App::new();
            app.hosted = Some(Hosted::default());
            app.astation_client.set_via_for_test(LinkVia::Local);
            app.astation_connected = true;
            app.host_features.controls = controls;
            app.local_route_proof = crate::app::local_route_proof_for(app.host_features, pinned);
            route::set(&app.host_route, ready.clone());
            app.route_reconnect = Some(Instant::now());
            app
        };
        // Custody, a list pinned since the link connected: reconnected once.
        let mut app = linked(false, true);
        assert!(app.route_reconnect_due(false, false));
        assert!(!app.astation_connected);
        assert!(app.astation_reconnect_at.is_some());
        assert!(app.route_reconnect.is_none(), "consumed");
        // An operation running holds it, as for a relay link.
        let mut app = linked(false, true);
        assert!(!app.route_reconnect_due(true, false));
        assert!(app.route_reconnect.is_some() && app.astation_connected);
        // The control feeds on too: the same reconnect.
        let mut app = linked(true, true);
        assert!(app.route_reconnect_due(false, false));
        assert!(!app.astation_connected);
        for (controls, pinned, why) in [
            (false, false, "no list pinned"),
            (true, false, "the control feeds alone, no list pinned"),
        ] {
            let mut app = linked(controls, pinned);
            if !pinned {
                // No pinned list, no route to prove.
                route::set(&app.host_route, RouteState::Off("no device list"));
            }
            assert!(!app.route_reconnect_due(false, false), "{why}");
            assert!(app.astation_connected, "{why}");
            assert!(app.route_reconnect.is_none(), "{why}: consumed");
        }
        // Row 7's review, M5: a local link that has its route but never
        // proved (the challenge came while the list was held or frozen, and
        // no fresh one followed): reconnected once too.
        let mut app = linked(false, true);
        let handle = app.host_route.clone();
        app.astation_client.local_route_for_test(handle, "room");
        assert!(app.route_reconnect_due(false, false));
        assert!(!app.astation_connected);
        // One that proved: kept.
        let mut app = linked(false, true);
        let handle = app.host_route.clone();
        app.astation_client.local_route_for_test(handle, "room");
        let _sent = app.astation_client.capture_sent_for_test();
        let challenge = atem_client::host_route::HostChallenge::new("room")
            .to_json()
            .to_string();
        app.astation_client
            .local_route_message(&challenge, Instant::now());
        assert!(!app.route_reconnect_due(false, false));
        assert!(app.astation_connected);
        // With the control feeds on too: custody's rule, the same.
        let mut app = linked(true, true);
        let handle = app.host_route.clone();
        app.astation_client.local_route_for_test(handle, "room");
        assert!(app.route_reconnect_due(false, false));
        assert!(!app.astation_connected);
        // Paired as the broker sets it (`set_local_route_proof`, the owner's
        // decision of 2026-12-20): relay only drops the local link, and the
        // route reconnect leaves it to that drop (the event consumed, the
        // link kept until the drop's own check).
        let mut app = linked(false, false);
        app.set_local_route_proof(true);
        assert!(!app.route_reconnect_due(false, false));
        assert!(app.route_reconnect.is_none(), "consumed");
        assert!(app.astation_connected, "the drop's, not the reconnect's");
        app.check_relay_only_drop();
        assert!(!app.astation_connected, "relay only dropped it");
        assert_eq!(
            app.status_message.as_deref(),
            Some(super::super::relay_only::RELAY_ONLY_RECONNECT)
        );
    }

    /// §R9.7b review: an operation's relay link (no challenge state) counts
    /// as unproved; the reconnect fires only while the host can still
    /// answer a challenge (else the event is dropped); a channel still
    /// opening holds it for at most 30 s.
    #[test]
    fn the_route_reconnect_rechecks_the_route_and_caps_admission() {
        use crate::session_protocol::membership::r9log::{TestLog, secret};
        use crate::session_protocol::r9::route::{self, RouteIdentity, RouteState};
        use std::time::Duration;
        let _profile = crate::test_profile::temp();
        let mut log = TestLog::genesis("acct-1", &secret("route astation"));
        log.add_host("host-1", 1, &secret("route host"));
        let ready = RouteState::Ready {
            id: RouteIdentity {
                account_id: "acct-1".into(),
                genesis_hash: log.log.genesis_hash(),
                host_id: "host-1".into(),
                head: log.log.head(),
                chain: std::sync::Arc::new(log.log.entries().iter().map(|e| e.hash()).collect()),
            },
            key: std::sync::Arc::new(crate::session_protocol::r9::HostKey::new(&secret(
                "route host",
            ))),
        };
        let linked = || {
            let mut app = App::new();
            app.hosted = Some(Hosted::default());
            app.astation_client.relay_link_for_test();
            app.astation_connected = true;
            app
        };
        // Held again before it fired: dropped, the link stays.
        let mut app = linked();
        route::set(&app.host_route, RouteState::Off("device list held"));
        app.route_reconnect = Some(Instant::now());
        assert!(!app.route_reconnect_due(false, false));
        assert!(app.route_reconnect.is_none() && app.astation_connected);
        // Serving: an operation's relay link reconnects; a channel opening
        // holds it, at most 30 s.
        let mut app = linked();
        route::set(&app.host_route, ready.clone());
        app.route_reconnect = Some(Instant::now());
        assert!(!app.route_reconnect_due(false, true));
        assert!(app.route_reconnect.is_some(), "waits for the channel");
        app.route_reconnect = Instant::now().checked_sub(Duration::from_secs(31));
        assert!(app.route_reconnect_due(false, true), "capped");
        assert!(!app.astation_connected);
        assert!(app.astation_reconnect_at.is_some());
    }
}
