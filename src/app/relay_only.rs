//! Relay only: a paired host (`App::paired_host`: a device list pinned,
//! device-list files that don't open, or the control feeds on) reaches
//! Astation only through its relay identity room, never the local
//! `astation_ws` (the owner's decision of 2026-12-20: Astation dropped its
//! local Station proxy, #234 7879564098). The connect loop
//! (`App::spawn_astation_connect`) skips the local link, and a local link
//! that is up or comes up is dropped once no Astation operation runs on
//! it. The local link is for pairing only (`atem pair` with no pairing
//! record, or a paired host with no list pinned yet), whose link is its
//! operation's from the install (`OpCall::Install`), so no pass drops it in
//! between. (The host policy of session-v1 §R9.8a, which a manager set
//! inside an r9 channel, is removed: a paired host is relay only anyway.)
use super::App;
use crate::websocket_client::LinkVia;

/// The status after a paired host's local link was dropped.
pub(super) const RELAY_ONLY_RECONNECT: &str =
    "Astation allows only the relay; reconnecting through it";

/// This profile's pairing record, read the one way every link decision
/// reads it: from the profile's pairing path, which doesn't depend on
/// config.toml, so a broken config.toml is never taken for a damaged record.
pub(super) fn stored_record() -> anyhow::Result<Option<crate::records::PairingRecord>> {
    crate::records::PairingRecord::load(&crate::paths::ProfilePaths::default_paths().pairing)
}

impl App {
    /// Whether an Astation operation runs on the current link.
    fn op_on_link(&self) -> bool {
        self.op_route
            .as_ref()
            .is_some_and(|route| route.link_gen == self.astation_link_gen && !route.tx.is_closed())
    }

    /// Whether relay only is about to drop the current link: no Astation
    /// operation or r9 channel is handed this link (they wait for the next),
    /// while Astation authenticates it again too.
    pub(crate) fn relay_only_drop_pending(&self) -> bool {
        self.r9_channels_up() && self.drop_waits()
    }

    /// A local link that (re)authenticated while the host is paired
    /// (`paired_host`), or with a pairing record that can't be read:
    /// dropped by the next pass once no operation runs on it.
    pub(crate) fn drop_local_link_if_relay_only(&mut self) {
        if self.astation_client.via() != Some(&LinkVia::Local) || self.drop_waits() {
            return;
        }
        if self.paired_host || stored_record().is_err() {
            self.relay_only_drop = Some(self.astation_link_gen);
        }
    }

    /// Whether this host is paired as the link rules read it
    /// (`paired_host`, set again by the broker at every pass): once it
    /// is, a local link is dropped (the owner's decision of 2026-12-20).
    pub(crate) fn set_paired_host(&mut self, on: bool) {
        self.paired_host = on;
        if on {
            self.drop_local_link_if_relay_only();
        }
    }

    /// Astation authenticated the link again (`app/reauth.rs`), its link
    /// generation moving on from `from`: a drop waiting for that link
    /// (scheduled before or during the re-authentication) is the same
    /// link's still.
    pub(super) fn carry_relay_only_drop(&mut self, from: u64) {
        if self.relay_only_drop == Some(from) {
            self.relay_only_drop = Some(self.astation_link_gen);
        }
    }

    /// Whether a drop of the current link is still waiting.
    pub(super) fn drop_waits(&self) -> bool {
        self.relay_only_drop == Some(self.astation_link_gen)
    }

    /// The local link drop relay only scheduled: done once no operation
    /// runs on that link; forgotten when the link already went, or when the
    /// host is no longer paired by then (an unpair meanwhile).
    pub(crate) fn check_relay_only_drop(&mut self) {
        if self.relay_only_drop.is_none() {
            return;
        }
        if !self.r9_channels_up() || !self.drop_waits() {
            self.relay_only_drop = None;
            return;
        }
        if self.op_on_link() {
            return;
        }
        self.relay_only_drop = None;
        // Checked again at the close.
        if !self.paired_host && stored_record().is_ok() {
            return;
        }
        self.drop_astation_link(RELAY_ONLY_RECONNECT.into());
    }
}
