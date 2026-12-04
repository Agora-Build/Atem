//! The in-crate r9 test client (§R9.7a): a router's end of one `atem-ch1`
//! channel over a fake Astation link, shared by the operation and bridge
//! tests. The router's `channel` envelopes ride the peer's WebSocket; the
//! client is `atem_client::connect`, with the keys of a `TestLog`.
use crate::paths::ProfilePaths;
use crate::session_protocol::membership::pairing::pin_at_pairing_locked;
use crate::session_protocol::membership::r9log::{self, TestLog};
use crate::session_protocol::r9::envelope;
use atem_client::connect::{Attached, Connecting, Connector, Event, Identity};
use serde_json::Value;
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
    let mut log = TestLog::genesis(account, &r9log::secret("test-r9 astation"));
    let seed = r9log::secret("test-r9 host");
    log.add_host(host_id, trust_gen, &seed);
    pin_at_pairing_locked(&profile.pairing, &log.log, host_id, trust_gen, &seed, false)
        .expect("the list pins");
    log
}

/// The router side of one channel on a peer's link: borrows the peer's
/// sender, its receiver and its received-messages buffer (the peer's own
/// waits and this client's share the buffer). One channel at a time: the
/// handle of the latest `open`.
pub(super) struct ChannelPeer<'a> {
    to_atem: mpsc::UnboundedSender<String>,
    from_atem: &'a mut mpsc::UnboundedReceiver<Value>,
    seen: &'a mut Vec<Value>,
    handle: String,
    /// The index in `seen` read up to on the channel.
    at: usize,
}

impl<'a> ChannelPeer<'a> {
    pub(super) fn new(
        to_atem: &mpsc::UnboundedSender<String>,
        from_atem: &'a mut mpsc::UnboundedReceiver<Value>,
        seen: &'a mut Vec<Value>,
    ) -> Self {
        Self {
            to_atem: to_atem.clone(),
            from_atem,
            seen,
            handle: String::new(),
            at: 0,
        }
    }

    /// The next channel message on the handle within `within`: its inner
    /// frame's bytes, or `Err(reason)` for its `close`; `None` on timeout.
    async fn raw(&mut self, within: Duration) -> Option<Result<Vec<u8>, Option<String>>> {
        let deadline = tokio::time::Instant::now() + within;
        let found = 'wait: loop {
            while self.at < self.seen.len() {
                let i = self.at;
                self.at += 1;
                let v = &self.seen[i];
                if v["type"] == "channel" && v["channel"] == self.handle.as_str() {
                    break 'wait i;
                }
            }
            match tokio::time::timeout_at(deadline, self.from_atem.recv()).await {
                Ok(Some(message)) => self.seen.push(message),
                Ok(None) => panic!("the link closed"),
                Err(_) => return None,
            }
        };
        let v = &self.seen[found];
        Some(match v["event"].as_str() {
            Some("frame") => Ok(serde_json::to_vec(&v["frame"]).unwrap()),
            _ => Err(v["reason"].as_str().map(str::to_string)),
        })
    }

    fn send_raw(&self, frame: &[u8]) {
        self.to_atem
            .send(envelope::frame(&self.handle, frame))
            .unwrap();
    }

    /// Opens `handle` and runs a full `atem-ch1` handshake for `identity`
    /// with `log`'s keys; the attachment, or the refusal's code and detail.
    pub(super) async fn open(
        &mut self,
        handle: &str,
        log: &TestLog,
        host_id: &str,
        identity: Identity,
    ) -> Result<Attached, (String, Option<String>)> {
        self.handle = handle.to_string();
        self.at = 0;
        self.to_atem
            .send(envelope::open(handle, envelope::Transport::Direct))
            .unwrap();
        let (connecting, init): (Connecting, Vec<u8>) = Connector::new(host_id)
            .start(&log.log, client_ms())
            .map_err(|e| (format!("{e:?}"), None))?;
        self.send_raw(&init);
        let accept = self.frame().await?;
        if let Ok(atem_client::channel::wire::Frame::Error { code }) =
            atem_client::channel::wire::parse_frame(&accept)
        {
            return Err((code, None));
        }
        let (welcoming, finish) = connecting
            .on_accept(&accept, &log.log, &log.keys, &identity, client_ms())
            .map_err(|e| (format!("{e:?}"), None))?;
        self.send_raw(&finish);
        let first = self.frame().await?;
        match welcoming.on_frame(&first, &log.log, client_ms()) {
            Ok(attached) => Ok(attached),
            Err(atem_client::connect::ConnectError::Refused { error, .. }) => {
                Err((error.code.clone(), error.detail.clone()))
            }
            Err(e) => Err((format!("{e:?}"), None)),
        }
    }

    /// The next frame during the handshake (a close is a refusal).
    async fn frame(&mut self) -> Result<Vec<u8>, (String, Option<String>)> {
        self.raw(WAIT)
            .await
            .expect("the handshake frame")
            .map_err(|reason| ("closed".into(), reason))
    }

    /// Seals an inner session, terminal or agentChat message and sends it.
    pub(super) fn send(&mut self, attached: &mut Attached, inner: Value) {
        let frame = attached
            .send(&inner, client_ms())
            .unwrap_or_else(|e| panic!("not sendable: {e:?}"));
        self.send_raw(&frame);
    }

    /// Sends an already sealed record (from `Attached::list` and the like).
    pub(super) fn send_sealed(&mut self, frame: &[u8]) {
        self.send_raw(frame);
    }

    /// The events of Atem's next record on the channel, run through the
    /// client's machines, or `None` when nothing came within `within` or the
    /// router closed the channel.
    pub(super) async fn next(
        &mut self,
        attached: &mut Attached,
        within: Duration,
    ) -> Option<Vec<Event>> {
        let frame = self.raw(within).await?.ok()?;
        Some(
            attached
                .on_frame(&frame, client_ms())
                .expect("a valid record"),
        )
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
            let mut rt = Runtime::start(true).await;
            // The list is pinned before the runtime's first pass reads it.
            let profile = crate::profile::Sources::in_dir(&rt.dir.path().join("profile"));
            let log = pin_list(&profile.paths, ACCOUNT, DEVICE, TRUST_GEN);
            let peer = &mut rt.peer;
            let mut channel = ChannelPeer::new(&peer.to_atem, &mut peer.from_atem, &mut peer.seen);
            let mut attached = channel
                .open("mac-1", &log, DEVICE, mac_identity())
                .await
                .unwrap_or_else(|e| panic!("refused: {e:?}"));
            assert_eq!(attached.welcome().principal, "member:dev-mac");
            channel.send(
                &mut attached,
                serde_json::json!({"type": "session", "data": {
                    "v": 1, "op": "list", "id": uuid::Uuid::new_v4().to_string()}}),
            );
            let events = channel
                .next(&mut attached, Duration::from_secs(30))
                .await
                .expect("a record");
            assert!(
                events.iter().any(|e| matches!(e, Event::Session(m)
                    if matches!(&m.op, Op::Sessions { .. }))),
                "{events:?}"
            );
            rt.shutdown().await;
        });
    }
}
