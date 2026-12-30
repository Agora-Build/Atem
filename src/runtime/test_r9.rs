//! The in-crate r9 test client (§R9.7a): a router's end of one `atem-ch1`
//! channel over a fake Astation link, shared by the operation and bridge
//! tests. The router's `channel` envelopes ride the peer's WebSocket; the
//! client is `atem_client::connect`, with the keys of a `TestLog`.
use crate::paths::ProfilePaths;
use crate::session_protocol::membership::pairing::pin_at_pairing_locked;
use crate::session_protocol::membership::r9log::{self, TestLog};
use crate::session_protocol::r9::{envelope, host_enc};
use atem_client::connect::{Attached, Connecting, Connector, Event, Identity};
use serde_json::Value;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// A client's monotonic ms (its own clock).
pub(super) fn client_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

/// The Mac's identity in `TestLog`'s device list.
pub(super) fn mac_identity() -> Identity {
    Identity::native(r9log::MAC, r9log::auth(r9log::MAC))
}

/// Pins a genesis device list on `profile`'s pairing (the Mac, `r9log::MAC`,
/// with `control, manage, view`, plus this host at `trust_gen`) as a
/// verification would; the list, to open channels with.
pub(super) fn pin_list(
    profile: &ProfilePaths,
    account: &str,
    host_id: &str,
    trust_gen: u64,
) -> TestLog {
    pin_list_with(profile, account, host_id, trust_gen, |_| {})
}

/// `pin_list`, with `extend` adding members (a view-only native, say)
/// before this host's `add_host`, which stays the head.
pub(super) fn pin_list_with(
    profile: &ProfilePaths,
    account: &str,
    host_id: &str,
    trust_gen: u64,
    extend: impl FnOnce(&mut TestLog),
) -> TestLog {
    pin_list_by(
        profile,
        account,
        host_id,
        trust_gen,
        &r9log::secret("test-r9 astation"),
        extend,
    )
}

/// `pin_list_with`, the Mac's P-256 key the secret `mac_secret` (a paired
/// Astation's own, so it is a custodian of the host: unlock custody).
pub(super) fn pin_list_by(
    profile: &ProfilePaths,
    account: &str,
    host_id: &str,
    trust_gen: u64,
    mac_secret: &[u8; 32],
    extend: impl FnOnce(&mut TestLog),
) -> TestLog {
    let mut log = TestLog::genesis(account, mac_secret);
    extend(&mut log);
    let seed = r9log::secret("test-r9 host");
    log.add_host(host_id, trust_gen, &seed);
    // Every verification brings its host encryption key (host-work-v1
    // §11.5), kept with the pin.
    let key = host_enc::make_for_ceremony_locked(
        &profile.pairing,
        &host_enc::Vouch {
            account_id: account,
            genesis_hash: &log.genesis_hash(),
            host_id,
            host_trust_gen: trust_gen,
            host_seed: &seed,
        },
    )
    .expect("the ceremony's key");
    pin_at_pairing_locked(
        &profile.pairing,
        &log.log,
        None,
        host_id,
        trust_gen,
        &seed,
        &key,
        None,
    )
    .expect("the list pins");
    log
}

/// Pins a new genesis list for `host_id` over a running host's state: as
/// `pin_list`, but the pin also resets the runtime's journal at
/// `journal_dir` (a pairing's new identity), as a verification does.
pub(super) fn repin_list(
    profile: &ProfilePaths,
    journal_dir: &std::path::Path,
    account: &str,
    host_id: &str,
    trust_gen: u64,
) -> TestLog {
    use crate::session_protocol::membership::{HostPin, MembershipHost};
    let mut log = TestLog::genesis(account, &r9log::secret("test-r9 astation"));
    let seed = r9log::secret("test-r9 host");
    log.add_host(host_id, trust_gen, &seed);
    let pin = HostPin {
        host_id: host_id.to_string(),
        host_trust_gen: trust_gen,
    };
    MembershipHost::pin(&profile.pairing, journal_dir, &pin, &log.log, &seed)
        .expect("the list pins");
    log
}

/// A peer's end of its link, borrowed for one call: its sender, its
/// receiver and its received-messages buffer (shared with the peer's own
/// waits, so channel traffic and `Peer` helpers interleave).
pub(super) struct Link<'a> {
    to_atem: mpsc::UnboundedSender<String>,
    from_atem: &'a mut mpsc::UnboundedReceiver<Value>,
    seen: &'a mut Vec<Value>,
}

impl<'a> Link<'a> {
    pub(super) fn new(
        to_atem: &mpsc::UnboundedSender<String>,
        from_atem: &'a mut mpsc::UnboundedReceiver<Value>,
        seen: &'a mut Vec<Value>,
    ) -> Self {
        Self {
            to_atem: to_atem.clone(),
            from_atem,
            seen,
        }
    }
}

/// Whether `event` answers nothing and comes when Atem read something: the
/// machine's numbers (`load`, session-v1 R9.18) or the lock state.
fn is_unasked(event: &Event) -> bool {
    match event {
        Event::CredChanged(_) => true,
        Event::Family(f) => f.data.as_ref().is_some_and(|d| d["op"] == "load"),
        _ => false,
    }
}

/// What Atem did next on a channel.
#[derive(Debug)]
pub(super) enum Next {
    /// A record, run through the client's machines.
    Events(Vec<Event>),
    /// The router closed the channel (`close{reason}`).
    Closed(Option<String>),
    /// Nothing within the wait.
    Timeout,
}

/// The router side of any number of channels on one link: per handle, the
/// index in the link's `seen` read up to. Holds no borrow: build a `Link`
/// from the peer for each call, so a test can wait on the peer in between.
#[derive(Default)]
pub(super) struct ChannelPeer {
    at: HashMap<String, usize>,
}

impl ChannelPeer {
    /// The next channel message on `handle` within `within`: its inner
    /// frame's bytes, or `Err(reason)` for its `close`; `None` on timeout.
    async fn raw(
        &mut self,
        link: &mut Link<'_>,
        handle: &str,
        within: Duration,
    ) -> Option<Result<Vec<u8>, Option<String>>> {
        let deadline = tokio::time::Instant::now() + within;
        let at = self.at.entry(handle.to_string()).or_insert(0);
        let found = 'wait: loop {
            while *at < link.seen.len() {
                let i = *at;
                *at += 1;
                let v = &link.seen[i];
                if v["type"] == "channel" && v["channel"] == handle {
                    break 'wait i;
                }
            }
            match tokio::time::timeout_at(deadline, link.from_atem.recv()).await {
                Ok(Some(message)) => link.seen.push(message),
                Ok(None) => panic!("the link closed"),
                Err(_) => return None,
            }
        };
        let v = &link.seen[found];
        Some(match v["event"].as_str() {
            Some("frame") => Ok(serde_json::to_vec(&v["frame"]).unwrap()),
            _ => Err(v["reason"].as_str().map(str::to_string)),
        })
    }

    /// Sends an already sealed record (from `Attached::list` and the like).
    pub(super) fn send_sealed(&self, link: &Link<'_>, handle: &str, frame: &[u8]) {
        link.to_atem.send(envelope::frame(handle, frame)).unwrap();
    }

    /// Opens `handle` and runs a full `atem-ch1` handshake for `identity`
    /// with `log`'s keys; the attachment, or the refusal's code and detail.
    pub(super) async fn open(
        &mut self,
        link: &mut Link<'_>,
        handle: &str,
        log: &TestLog,
        host_id: &str,
        identity: Identity,
    ) -> Result<Attached, (String, Option<String>)> {
        self.at.insert(handle.to_string(), link.seen.len());
        link.to_atem
            .send(envelope::open(handle, envelope::Transport::Direct))
            .unwrap();
        let (connecting, init): (Connecting, Vec<u8>) = Connector::new(host_id)
            .start(&log.log, client_ms())
            .map_err(|e| (format!("{e:?}"), None))?;
        self.send_sealed(link, handle, &init);
        let accept = self.frame(link, handle).await?;
        if let Ok(atem_client::channel::wire::Frame::Error { code }) =
            atem_client::channel::wire::parse_frame(&accept)
        {
            return Err((code, None));
        }
        let (welcoming, finish) = connecting
            .on_accept(&accept, &log.log, &log.keys, &identity, client_ms())
            .map_err(|e| (format!("{e:?}"), None))?;
        self.send_sealed(link, handle, &finish);
        let first = self.frame(link, handle).await?;
        match welcoming.on_frame(&first, &log.log, client_ms()) {
            Ok(attached) => Ok(attached),
            Err(atem_client::connect::ConnectError::Refused { error, .. }) => {
                Err((error.code.clone(), error.detail.clone()))
            }
            Err(e) => Err((format!("{e:?}"), None)),
        }
    }

    /// The next frame during the handshake (a close is a refusal).
    async fn frame(
        &mut self,
        link: &mut Link<'_>,
        handle: &str,
    ) -> Result<Vec<u8>, (String, Option<String>)> {
        self.raw(link, handle, WAIT)
            .await
            .expect("the handshake frame")
            .map_err(|reason| ("closed".into(), reason))
    }

    /// Seals an inner session, terminal or agentChat message and sends it
    /// on `handle`.
    pub(super) fn send(
        &self,
        link: &Link<'_>,
        handle: &str,
        attached: &mut Attached,
        inner: &Value,
    ) {
        let frame = attached
            .send(inner, client_ms())
            .unwrap_or_else(|e| panic!("not sendable: {e:?}"));
        self.send_sealed(link, handle, &frame);
    }

    /// Atem's next record on `handle` within `within`, run through the
    /// client's machines; or the router's close with its reason, or a timeout.
    /// What comes unasked (`is_unasked`) is passed over.
    pub(super) async fn next(
        &mut self,
        link: &mut Link<'_>,
        handle: &str,
        attached: &mut Attached,
        within: Duration,
    ) -> Next {
        loop {
            let frame = match self.raw(link, handle, within).await {
                None => return Next::Timeout,
                Some(Err(reason)) => return Next::Closed(reason),
                Some(Ok(frame)) => frame,
            };
            let events = attached
                .on_frame(&frame, client_ms())
                .expect("a valid record");
            if !events.iter().any(is_unasked) {
                return Next::Events(events);
            }
        }
    }
}

/// How long a handshake step waits.
const WAIT: Duration = Duration::from_secs(60);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::host_bridge::tests::{ACCOUNT, DEVICE, Runtime, TRUST_GEN, local};
    use crate::session_protocol::wire::Op;

    #[test]
    fn a_pinned_runtime_admits_the_mac_over_a_channel() {
        local(async {
            // The list is pinned before the broker starts, so its first
            // pass reads it.
            let mut log = None;
            let mut rt = Runtime::start_prepared(true, |profile| {
                let paths = crate::paths::ProfilePaths::in_dir(profile);
                log = Some(pin_list(&paths, ACCOUNT, DEVICE, TRUST_GEN));
            })
            .await;
            let log = log.unwrap();
            let peer = &mut rt.peer;
            let mut channels = ChannelPeer::default();
            let mut link = Link::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
            let mut attached = channels
                .open(&mut link, "mac-1", &log, DEVICE, mac_identity())
                .await
                .unwrap_or_else(|e| panic!("refused: {e:?}"));
            assert_eq!(attached.welcome().principal, "member:dev-mac");
            channels.send(
                &link,
                "mac-1",
                &mut attached,
                &serde_json::json!({"type": "session", "data": {
                    "v": 1, "op": "list", "id": uuid::Uuid::new_v4().to_string()}}),
            );
            let Next::Events(events) = channels
                .next(&mut link, "mac-1", &mut attached, Duration::from_secs(30))
                .await
            else {
                panic!("no record");
            };
            assert!(
                events.iter().any(|e| matches!(e, Event::Session(m)
                    if matches!(&m.op, Op::Sessions { .. }))),
                "{events:?}"
            );
            rt.shutdown().await;
        });
    }
}
