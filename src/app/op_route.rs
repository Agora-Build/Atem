//! `atem runtime`'s Astation operations on the App's link (see
//! `runtime/ops.rs`): while some run, the handshake replies they wait for go
//! to them instead of the general handler (each to every one: an unlock knows
//! its own answers); with none running they are dropped.
//! See designs/agent-runtime.md "Astation operations through the runtime".

use super::App;
use crate::websocket_client::{AstationClient, AstationMessage};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// How long the next connect attempt waits at most for a verification to
/// end (`App::verify_hold`): far beyond its tail on a closed link (the
/// apply, then sends that fail at once), well below the 30 s retry a proof
/// under the old key would cost.
pub const VERIFY_HOLD: Duration = Duration::from_secs(10);

/// The next connect attempt waits for a verification (`App::verify_hold`).
#[derive(Debug, Clone, Copy)]
pub struct VerifyHold {
    /// When its certificate went to the operation.
    pub since: Instant,
    /// The operation ended ok: released after the broker's next pass.
    pub ended: bool,
}

/// Where the running operations' replies go.
pub struct OpRoute {
    /// The link they run on; another link's messages never reach them.
    pub link_gen: u64,
    pub txs: Vec<mpsc::Sender<AstationMessage>>,
}

impl OpRoute {
    /// Whether an operation still reads it.
    pub fn is_open(&self) -> bool {
        self.txs.iter().any(|tx| !tx.is_closed())
    }
}

/// Replies only an operation waits for: never applied by the general handler.
fn operation_only(message: &AstationMessage) -> bool {
    matches!(
        message,
        AstationMessage::VerifyKeys { .. }
            | AstationMessage::DeviceVerified { .. }
            | AstationMessage::VerifyAbort { .. }
            | AstationMessage::UnlockGrant { .. }
            | AstationMessage::UnlockDenied { .. }
    )
}

/// The wire `type` of `message`, for the log.
fn kind(message: &AstationMessage) -> String {
    serde_json::to_value(message)
        .ok()
        .and_then(|value| value.get("type")?.as_str().map(str::to_string))
        .unwrap_or_else(|| "message".into())
}

impl App {
    /// Routes `message` to the running operations when it is one of its
    /// replies (`None` back: taken or dropped); else gives it back for the
    /// general handler.
    pub(crate) fn route_to_op(&mut self, message: AstationMessage) -> Option<AstationMessage> {
        if !operation_only(&message) {
            return Some(message);
        }
        let route = self
            .op_route
            .as_ref()
            .filter(|route| route.link_gen == self.astation_link_gen && route.is_open());
        match route {
            Some(route) => {
                let what = kind(&message);
                let certificate = matches!(message, AstationMessage::DeviceVerified { .. });
                let mut taken = false;
                for tx in route.txs.iter().filter(|tx| !tx.is_closed()) {
                    if tx.try_send(message.clone()).is_ok() {
                        taken = true;
                    } else {
                        eprintln!("atem: dropped a {what}: an Astation operation isn't reading");
                    }
                }
                if taken
                    && certificate
                    && matches!(
                        self.astation_client.via(),
                        Some(crate::websocket_client::LinkVia::Relay { .. })
                    )
                {
                    // The operation pins the new device list next: a relay
                    // reconnect meanwhile would prove its route under the
                    // old one (`verify_hold`).
                    self.verify_hold = Some(VerifyHold {
                        since: Instant::now(),
                        ended: false,
                    });
                }
                None
            }
            None => {
                eprintln!(
                    "atem: dropped a {} from Astation: no pairing or unlock is in progress",
                    kind(&message)
                );
                None
            }
        }
    }

    /// A handle on the authenticated link for one operation, its replies
    /// routed to it from now on; `None` while the link is down.
    pub(crate) fn open_op_route(&mut self) -> Option<AstationClient> {
        if !self.astation_connected || self.relay_only_drop_pending() {
            return None;
        }
        let (view, tx) = self.astation_client.op_view();
        match self.op_route.as_mut() {
            Some(route) if route.link_gen == self.astation_link_gen => route.txs.push(tx),
            _ => {
                self.op_route = Some(OpRoute {
                    link_gen: self.astation_link_gen,
                    txs: vec![tx],
                })
            }
        }
        Some(view)
    }

    /// The link went away: no operation reads replies from it any more.
    pub(crate) fn close_op_route(&mut self) {
        self.op_route = None;
    }

    /// An operation ended: with none left on the link, replies are dropped
    /// from now on.
    pub(crate) fn op_left(&mut self) {
        if let Some(route) = self.op_route.as_mut() {
            route.txs.retain(|tx| !tx.is_closed());
            if route.txs.is_empty() {
                self.op_route = None;
            }
        }
    }

    /// The verification operation ended (`ok`: a pairing or verification
    /// that succeeded): whether the broker's next pass must read the
    /// device list (it pinned one) before the held reconnect goes on.
    pub(crate) fn verification_ended(&mut self, ok: bool) -> bool {
        match self.verify_hold.as_mut() {
            Some(hold) if ok => {
                hold.ended = true;
                true
            }
            _ => {
                self.verify_hold = None;
                false
            }
        }
    }

    /// The broker's pass ran: a hold waiting for it (its operation ended
    /// ok, and this pass read the list it pinned) ends.
    pub(crate) fn verify_hold_pass(&mut self) {
        if self.verify_hold.is_some_and(|hold| hold.ended) {
            self.verify_hold = None;
        }
    }

    /// Whether a reconnect waits for a verification (`verify_hold`); past
    /// [`VERIFY_HOLD`] the hold ends, and the reconnect goes on as before.
    pub(crate) fn reconnect_held(&mut self) -> bool {
        let Some(hold) = self.verify_hold else {
            return false;
        };
        if hold.since.elapsed() < VERIFY_HOLD {
            return true;
        }
        self.verify_hold = None;
        if !hold.ended {
            eprintln!(
                "atem runtime: the device verification didn't end within {} s; reconnecting anyway",
                VERIFY_HOLD.as_secs()
            );
        }
        false
    }

    /// The link the running operations use, if one is on it.
    pub(crate) fn op_route_gen(&self) -> Option<u64> {
        self.op_route.as_ref().map(|route| route.link_gen)
    }

    /// A new verification of the pairing: its link's pairing moves to a new binding in the
    /// next trust generation (`pairing::rebind_for_verification`), and the
    /// link adopts it, so it stays current. Returns (before, after) for the
    /// operation's own handle.
    pub(crate) fn rebind_for_verification(
        &mut self,
        astation_id: &str,
    ) -> anyhow::Result<(crate::pairing::TrustState, crate::pairing::TrustState)> {
        let capture = self
            .astation_client
            .capture()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!(crate::pairing::NO_BINDING))?;
        let before = capture.state.clone();
        let after =
            crate::pairing::rebind_for_verification(capture.sources(), &before, astation_id)?;
        self.astation_client.adopt_binding(&before, &after)?;
        Ok((before, after))
    }

    /// A first pairing made `client` (authenticated, bound to the new
    /// pairing): it replaces the link, as a reconnect would.
    pub(crate) fn install_astation_link(&mut self, client: AstationClient) {
        self.astation_connect_rx = None;
        self.astation_reconnect_at = None;
        self.astation_reauth = None;
        self.astation_client = client;
        self.astation_connected = true;
        self.astation_connected_at = Some(std::time::Instant::now());
        self.connect_retry.linked();
        self.astation_routed = false;
        self.astation_link_gen += 1;
        self.r9_channel_gen += 1;
        self.pairing_code = None;
        self.last_session_refresh = Some(Instant::now());
        self.rebuild_menu();
        self.status_message = Some("Connected to Astation".to_string());
    }
}
