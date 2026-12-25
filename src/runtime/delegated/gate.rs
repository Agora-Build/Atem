//! The revocation gate (design I.5.8; host-work-v1 §11.6, start check
//! condition 5): an unstarted task starts only while its sender's gate is
//! open.
//!
//! - **A Station's gate** has two parts (I.5.8): its feed, applied up to
//!   the announced head (the host's sync, [`super::sync`]), and the device
//!   list, fetched up to the head that Station announced or up to a
//!   deferred entry (`StartView::fetched`, from the host's own fetch on its
//!   link, so only the host's own Station's gate can have it). It opens
//!   only with both.
//! - **A service** waits for the gate of the origin of its principal's
//!   **current** coverage (step 4's Decision 14); with none it waits
//!   (agreed with Astation, #320 comment 8050821479, point 6).
//! - **A native member** waits for the gate of the host's own Station (the
//!   selected route's relay origin), or passes while it holds an authorized
//!   channel whose `hello` carriage brought the host up to the native's own
//!   head (I.5.8, "Native senders"; `R9Host::native_caught_up`), so a
//!   host reached only on a local network, with no Station, still runs a
//!   connected native's work (VII.A test 20).
//! - **A browser grant** waits for its issuer's gate, a native's: the
//!   device list says whether the issuer may still send. It never waits for
//!   the native mailbox: a browser has none.
//! - **`local`** has no gate: nobody revokes it, so a host runs its own
//!   agents' tasks with the Station unreachable.
//!
//! - **A host sender** waits for the host's own Station's gate and, with
//!   it, the gate's mailbox part (design II.5): the host's own mailbox read
//!   and committed up to the announced head, nothing left for want of room
//!   ([`super::mailbox::MailboxClient::open`], [`Gates::set_mailbox`]), and
//!   none of its own inbox rows waiting for admission
//!   ([`Gates::set_mailbox_undecided`]): a committed row holds its own
//!   sender's task starts only, never another sender's (final readings
//!   item 6's proviso, #120 comment 7028723996). Natives and services never
//!   wait for the mailbox.
//! - **A native member** also waits for the native mailbox (designs/offline-tasks.md
//!   §3.7; agreed with Astation, #120 7689760742, item 8): its gate above,
//!   and then the native mailbox's part ([`Gates::set_native_mail`]): the
//!   host's native mailbox read to its announced head, nothing waiting for
//!   room ([`NativeMail::Open`]), and none of the native's own inbox rows
//!   waiting for admission. With no native mailbox to wait for
//!   ([`NativeMail::NotAnnounced`]: no Station on the link, or the live
//!   link's `heads`, read after this host's announcement on its socket,
//!   carry none) the part is open and the caught-up channel alone still
//!   opens the gate (VII.A test 20); what the host doesn't know yet on the
//!   live link is [`NativeMail::Closed`] (the bridge's reading,
//!   `HostBridge::native_mail_gate`). A stop waiting there may be for any of
//!   the native's tasks, its channel-sent ones included, so all of them
//!   wait. Which part holds a native is the wait's ([`GateWait`]): the
//!   Station's or channel's first, then the mailbox's alone. Host senders
//!   and services never wait for the native mailbox.
//!
//! The feed part is the host's sync's ([`super::sync::FeedSync`]): it
//! syncs only its own Station's feed (Decision 14), so only that Station's
//! gate opens. The start view holds a copy ([`Gates`]), given at each
//! change ([`Gates::set_feeds`], Decision 16), beside the natives'
//! caught-up channels.
use super::{DelegatedSender, FeedRef};
use std::collections::BTreeSet;

/// Tests: whether a sender's gate is open now, a service's under the coverage
/// given with it; `fetched`: the Station whose gate has its device-list part
/// (`StartView::fetched`). The start check reads [`Gates::wait_for`], which
/// also says which part holds it; the tests ask the gates and the feed sync
/// alike through this.
#[cfg(test)]
pub trait GateView {
    fn open_for(&self, sender: &(DelegatedSender, Option<FeedRef>), fetched: Option<&str>) -> bool;
}

/// Which part of a sender's gate holds it ([`Gates::wait_for`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateWait {
    /// Its Station's gate (the feed and device-list parts) and no channel
    /// of its opens it, or, for a host sender, its mailbox part or its own
    /// inbox rows (design II.5): `revocations not yet checked`.
    Station,
    /// A native's Station's gate or caught-up channel opens it, and only
    /// the native mailbox's part holds it (designs/offline-tasks.md §3.7):
    /// the part closed, or the native's own inbox rows waiting for
    /// admission. `waiting for the Station's mailbox`.
    Mailbox,
}

/// The native mailbox's part of natives' gate (designs/offline-tasks.md
/// §3.7), as the start view holds it: the bridge's reading of the host's
/// native mailbox on the live Station link
/// (`HostBridge::native_mail_gate`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum NativeMail {
    /// No native mailbox to wait for: no Station on the link, or the live
    /// link's `heads`, read after this host's `host_features` announcement
    /// on its socket, carry none. Nothing waits on the part: a native's
    /// caught-up channel opens its gate alone (VII.A test 20).
    NotAnnounced,
    /// The native mailbox announced on the live link and read to its head,
    /// nothing waiting for room.
    Open,
    /// The native mailbox announced and not read to its head (a refusal,
    /// fault or reset waiting, an object left on the Station for want of
    /// room), or whether one is announced isn't known on the live link (no
    /// `heads` yet, an identity change, a suspension, this host's
    /// announcement not yet told): every native waits. The default: closed
    /// until the bridge reads it.
    #[default]
    Closed,
}

/// The gates as the start view holds them: all closed by default.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gates {
    /// The Station origins whose feed part is open (design I.5.8): the
    /// host's own, or none ([`super::sync::FeedSync::take_gates`]).
    open: BTreeSet<String>,
    /// Tests only: the Station origins whose whole gate is open, its
    /// device-list part too, with no fetch.
    #[cfg(test)]
    stood_in: BTreeSet<String>,
    /// The host's own Station's origin: a native member's gate.
    own: Option<String>,
    /// The native members (`member:<id>`) holding a caught-up channel
    /// (`R9Host::native_caught_up`).
    caught_up: BTreeSet<String>,
    /// The mailbox part, host senders' only (design II.5): what holds every
    /// host sender (the mailbox not read to its head, a reset, an object
    /// left for want of room: nobody knows whose it is yet).
    mailbox: bool,
    /// The host senders (`host_id`) with committed inbox rows not yet
    /// decided: each holds its own sender's task starts only.
    mailbox_undecided: BTreeSet<String>,
    /// The native mailbox's part, natives' only (designs/offline-tasks.md
    /// §3.7).
    native: NativeMail,
    /// The natives (`device_id`) with committed native inbox rows not yet
    /// decided: each holds its own sender's starts only.
    native_undecided: BTreeSet<String>,
}

impl Gates {
    /// The native members holding a caught-up channel, as the r9 engine
    /// has them now.
    pub fn set_caught_up(&mut self, natives: BTreeSet<String>) {
        self.caught_up = natives;
    }

    /// The feed part as the host's sync has it now: its own Station's
    /// origin, and the origins whose feed part is open.
    pub fn set_feeds(&mut self, own: Option<String>, open: BTreeSet<String>) {
        self.own = own;
        self.open = open;
    }

    /// The mailbox part as the host's mailbox client has it now (design
    /// II.5).
    pub fn set_mailbox(&mut self, open: bool) {
        self.mailbox = open;
    }

    /// The host senders whose task starts their own inbox rows hold, as
    /// the store committed them (a request or `cancel` waiting
    /// for admission, one held for room among its sender's early stops
    /// included, ruling R47): read from the same store as the mailbox part,
    /// so a restart has them before the part opens.
    pub fn set_mailbox_undecided(&mut self, undecided: BTreeSet<String>) {
        self.mailbox_undecided = undecided;
    }

    /// The native mailbox's part and the natives whose own inbox rows wait
    /// for admission (read from the committed rows), as the bridge reads
    /// them now (designs/offline-tasks.md §3.7).
    pub fn set_native_mail(&mut self, part: NativeMail, undecided: BTreeSet<String>) {
        self.native = part;
        self.native_undecided = undecided;
    }

    /// The native mailbox's part as the view holds it now (tests).
    #[cfg(test)]
    pub fn native_mail(&self) -> NativeMail {
        self.native
    }

    /// Every Station's gate closed (design I.6.2 step 7, at a start's
    /// recovery): the remote senders' tasks wait until their feed is
    /// synced again (the sync is told too, `FeedSync::restart`), and the
    /// native mailbox's part with them, until the bridge reads it again.
    /// The natives' caught-up channels stay: each one's carriage was
    /// applied in this run.
    pub fn close_stations(&mut self) {
        self.open.clear();
        self.mailbox = false;
        self.native = NativeMail::Closed;
        #[cfg(test)]
        self.stood_in.clear();
    }

    /// Which part of `sender`'s gate holds it now (none: open): the
    /// Station's (or a channel's) first, then, for a native, the native
    /// mailbox's alone ([`GateWait`]). `coverage`: the feed that covers a
    /// service now.
    pub fn wait_for(
        &self,
        sender: &DelegatedSender,
        coverage: Option<&FeedRef>,
        fetched: Option<&str>,
    ) -> Option<GateWait> {
        let own_open = || {
            self.own
                .as_deref()
                .is_some_and(|own| self.station_open(own, fetched))
        };
        let native_open = |id: &str| own_open() || self.caught_up.contains(&format!("member:{id}"));
        match sender {
            DelegatedSender::Local => None,
            DelegatedSender::Browser { issuer, .. } => {
                (!native_open(issuer)).then_some(GateWait::Station)
            }
            DelegatedSender::Native { device_id } => {
                if !native_open(device_id) {
                    return Some(GateWait::Station);
                }
                // With one announced, the caught-up channel needs the
                // mailbox part too (§3.7): else a task could start in the
                // instant between the phone's channel catching up and its
                // re-sent `cancel`.
                let part_open = self.native != NativeMail::Closed;
                (!part_open || self.native_undecided.contains(device_id))
                    .then_some(GateWait::Mailbox)
            }
            DelegatedSender::Service { .. } => {
                let open = coverage.is_some_and(|feed| self.station_open(&feed.origin, fetched));
                (!open).then_some(GateWait::Station)
            }
            // The host's own Station's gate (design II.5): its feed and its
            // device list, which carry every stop of a host sender. No
            // channel opens it: a host sender has none, and a native's
            // caught-up channel speaks for that native only.
            // And the mailbox part (design II.5), with none of its own
            // inbox rows undecided.
            DelegatedSender::Host { host_id, .. } => {
                let open = self.mailbox && !self.mailbox_undecided.contains(host_id) && own_open();
                (!open).then_some(GateWait::Station)
            }
        }
    }

    /// Whether any Station's gate is open.
    #[cfg(test)]
    pub fn any_station_open(&self) -> bool {
        !self.open.is_empty()
    }

    /// Tests: `origin`'s whole gate is open, and it is the host's own
    /// Station's, with no feed sync and no fetch (unit tests of the
    /// lifecycle; the binary tests go through both).
    #[cfg(test)]
    pub fn open_own_station(&mut self, origin: &str) {
        self.open_feed(origin);
        self.stood_in.insert(origin.to_string());
        self.mailbox = true;
    }

    /// Tests: `origin`'s feed part is open, and it is the host's own
    /// Station's, the native mailbox's part open; its device-list part is
    /// the fetch's.
    #[cfg(test)]
    pub fn open_feed(&mut self, origin: &str) {
        self.own = Some(origin.to_string());
        self.open.insert(origin.to_string());
        self.native = NativeMail::Open;
    }

    /// `origin`'s gate: its feed part, and its device-list part (`fetched`
    /// names it).
    fn station_open(&self, origin: &str, fetched: Option<&str>) -> bool {
        #[cfg(test)]
        let fetched = if self.stood_in.contains(origin) {
            Some(origin)
        } else {
            fetched
        };
        self.open.contains(origin) && fetched == Some(origin)
    }
}

#[cfg(test)]
impl GateView for Gates {
    fn open_for(
        &self,
        (sender, coverage): &(DelegatedSender, Option<FeedRef>),
        fetched: Option<&str>,
    ) -> bool {
        self.wait_for(sender, coverage.as_ref(), fetched).is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::delegated::FeedRef;

    const ORIGIN: &str = "https://station-dev.agora.build";

    /// A sender, and the feed that covers it.
    type Whose = (DelegatedSender, Option<FeedRef>);

    fn native(id: &str) -> Whose {
        let device_id = id.into();
        (DelegatedSender::Native { device_id }, None)
    }

    /// The bot, covered by a feed of `origin`.
    fn service(origin: &str) -> Whose {
        let feed = FeedRef {
            origin: origin.into(),
            feed_id: "feed-1".into(),
        };
        let device_id = "svc-bot".into();
        (DelegatedSender::Service { device_id }, Some(feed))
    }

    fn host(id: &str, epoch: u64) -> Whose {
        let host_id = id.into();
        (DelegatedSender::Host { host_id, epoch }, None)
    }

    impl Gates {
        fn wait(&self, (sender, coverage): &Whose, fetched: Option<&str>) -> Option<GateWait> {
            self.wait_for(sender, coverage.as_ref(), fetched)
        }
    }

    /// The gates closed (VII.A test 20, design I.5.8): a service never
    /// passes and a native passes only while it holds a caught-up channel,
    /// its own; once the host's own Station's gate opens, every native
    /// passes and a service whose current coverage names that origin does.
    #[test]
    fn closed_gates_pass_only_a_caught_up_native() {
        let mut gates = Gates::default();
        gates.set_native_mail(NativeMail::NotAnnounced, BTreeSet::new());
        assert!(!gates.open_for(&native("dev-phone"), None));
        assert!(!gates.open_for(&service(ORIGIN), None));
        gates.set_caught_up(BTreeSet::from(["member:dev-phone".to_string()]));
        assert!(gates.open_for(&native("dev-phone"), None));
        assert!(
            !gates.open_for(&native("dev-tablet"), None),
            "its own channel only"
        );
        assert!(!gates.open_for(&service(ORIGIN), None));
        gates.set_caught_up(BTreeSet::new());
        assert!(
            !gates.open_for(&native("dev-phone"), None),
            "the channel closed"
        );

        gates.open_own_station(ORIGIN);
        assert!(gates.open_for(&native("dev-tablet"), None));
        assert!(gates.open_for(&service(ORIGIN), None));
        assert!(!gates.open_for(&service("https://other.example"), None));

        // A start's recovery closes every Station's gate; a native's own
        // caught-up channel still opens its own, once the native mailbox's
        // part is read again.
        gates.set_caught_up(BTreeSet::from(["member:dev-phone".to_string()]));
        gates.close_stations();
        assert!(!gates.open_for(&native("dev-phone"), None));
        gates.set_native_mail(NativeMail::NotAnnounced, BTreeSet::new());
        assert!(!gates.any_station_open());
        assert!(!gates.open_for(&native("dev-tablet"), None));
        assert!(!gates.open_for(&service(ORIGIN), None));
        assert!(gates.open_for(&native("dev-phone"), None));

        // The feed part alone: the device-list part is the fetch's, and
        // only for the Station it names.
        let mut gates = Gates::default();
        gates.open_feed(ORIGIN);
        assert!(!gates.open_for(&service(ORIGIN), None));
        assert!(!gates.open_for(&native("dev-tablet"), None));
        assert!(!gates.open_for(&service(ORIGIN), Some("https://other.example")));
        assert!(gates.open_for(&service(ORIGIN), Some(ORIGIN)));
        assert!(gates.open_for(&native("dev-tablet"), Some(ORIGIN)));
        // The fetch's part with no feed part: closed.
        let gates = Gates::default();
        assert!(!gates.open_for(&service(ORIGIN), Some(ORIGIN)));
    }

    /// Design II.5: a host sender waits for the host's own Station's gate,
    /// its feed and device-list parts both (its stops come with them); no
    /// channel opens it, a caught-up native's included.
    #[test]
    fn a_host_sender_waits_for_the_own_stations_gate() {
        let host = host("host-b", 3);
        let mut gates = Gates::default();
        gates.set_caught_up(BTreeSet::from(["member:dev-phone".to_string()]));
        gates.set_mailbox(true);
        assert!(!gates.open_for(&host, None));
        gates.open_feed(ORIGIN);
        assert!(!gates.open_for(&host, None), "the feed part alone");
        assert!(!gates.open_for(&host, Some("https://other.example")));
        assert!(gates.open_for(&host, Some(ORIGIN)));
        gates.close_stations();
        assert!(!gates.open_for(&host, Some(ORIGIN)));
        gates.open_own_station(ORIGIN);
        assert!(gates.open_for(&host, None));
    }

    /// Design II.5: a host sender's gate also needs the mailbox part (the
    /// host's own mailbox read and committed to the announced head; its own
    /// inbox rows, below); natives and services never wait for it. A
    /// start's recovery closes it with the Stations' gates.
    #[test]
    fn only_host_senders_wait_for_the_mailbox() {
        let host = host("host-b", 1);
        let mut gates = Gates::default();
        gates.open_feed(ORIGIN);
        let fetched = Some(ORIGIN);
        assert!(gates.open_for(&native("dev-tablet"), fetched));
        assert!(gates.open_for(&service(ORIGIN), fetched));
        assert!(!gates.open_for(&host, fetched), "the mailbox part");
        gates.set_mailbox(true);
        assert!(gates.open_for(&host, fetched));
        gates.close_stations();
        gates.open_feed(ORIGIN);
        assert!(!gates.open_for(&host, fetched), "closed with the Stations");
        assert!(gates.open_for(&service(ORIGIN), fetched));
    }

    /// designs/offline-tasks.md §3.7: a native's gate is its Station's (feed
    /// and device-list parts) or its own caught-up channel, as before, and
    /// then the native mailbox's part: open, or none announced (no Station on
    /// the link, or the live link's `heads` told none: the caught-up channel
    /// alone opens it then); closed (announced and not read to its head, or
    /// not known on the live link), every native waits. Which part holds it is
    /// the wait's: the Station's or channel's first (`revocations not yet
    /// checked`), then the mailbox's (`waiting for the Station's mailbox`).
    /// Every combination.
    #[test]
    fn a_natives_gate_needs_the_native_mailbox_part_too() {
        let parts = [
            NativeMail::NotAnnounced,
            NativeMail::Open,
            NativeMail::Closed,
        ];
        for feed in [false, true] {
            for fetched in [None, Some(ORIGIN)] {
                for caught_up in [false, true] {
                    for part in parts {
                        let mut gates = Gates::default();
                        if feed {
                            gates.open_feed(ORIGIN);
                        }
                        if caught_up {
                            gates.set_caught_up(BTreeSet::from(["member:dev-phone".to_string()]));
                        }
                        gates.set_native_mail(part, BTreeSet::new());
                        let station = (feed && fetched.is_some()) || caught_up;
                        let want = if !station {
                            Some(GateWait::Station)
                        } else if part == NativeMail::Closed {
                            Some(GateWait::Mailbox)
                        } else {
                            None
                        };
                        let case = format!(
                            "feed {feed}, fetched {fetched:?}, caught up {caught_up}, {part:?}"
                        );
                        assert_eq!(gates.wait(&native("dev-phone"), fetched), want, "{case}");
                        assert_eq!(
                            gates.open_for(&native("dev-phone"), fetched),
                            want.is_none(),
                            "{case}"
                        );
                    }
                }
            }
        }
    }

    /// A browser grant's gate is its issuer's, without the native mailbox's
    /// part (a browser has no mailbox): the host's own Station's, or the
    /// issuer's caught-up channel. This host's own tasks have no gate.
    #[test]
    fn a_browser_grant_waits_as_its_issuer_and_local_never() {
        let browser = |issuer: &str| {
            let sender = DelegatedSender::Browser {
                issuer: issuer.into(),
                issuer_key: String::new(),
            };
            (sender, None)
        };
        let local = (DelegatedSender::Local, None);
        let mut gates = Gates::default();
        assert_eq!(
            gates.wait(&browser("dev-phone"), None),
            Some(GateWait::Station)
        );
        assert_eq!(gates.wait(&local, None), None);
        gates.set_caught_up(BTreeSet::from(["member:dev-phone".to_string()]));
        assert_eq!(gates.wait(&browser("dev-phone"), None), None);
        assert_eq!(
            gates.wait(&browser("dev-tablet"), None),
            Some(GateWait::Station)
        );
        gates.open_own_station(ORIGIN);
        gates.set_native_mail(
            NativeMail::Closed,
            BTreeSet::from(["dev-tablet".to_string()]),
        );
        assert_eq!(gates.wait(&browser("dev-tablet"), None), None);
    }

    /// designs/offline-tasks.md §3.7: a native's committed inbox rows
    /// waiting for admission hold its own starts only, whatever the part
    /// says (none announced included: a row committed earlier still waits);
    /// another native passes. Its wait is the mailbox's.
    #[test]
    fn a_natives_inbox_row_holds_only_its_own_starts() {
        for part in [NativeMail::NotAnnounced, NativeMail::Open] {
            let mut gates = Gates::default();
            gates.open_own_station(ORIGIN);
            gates.set_native_mail(part, BTreeSet::from(["dev-phone".to_string()]));
            assert_eq!(
                gates.wait(&native("dev-phone"), None),
                Some(GateWait::Mailbox),
                "{part:?}: its own row"
            );
            assert_eq!(gates.wait(&native("dev-tablet"), None), None, "{part:?}");
            // Behind a caught-up channel too.
            let mut gates = Gates::default();
            gates.set_caught_up(BTreeSet::from(["member:dev-phone".to_string()]));
            gates.set_native_mail(part, BTreeSet::from(["dev-phone".to_string()]));
            assert_eq!(
                gates.wait(&native("dev-phone"), None),
                Some(GateWait::Mailbox),
                "{part:?}: its own row behind its channel"
            );
        }
    }

    /// designs/offline-tasks.md §3.7: host senders' gate is unchanged (its
    /// own mailbox part and rows, its wait the Station's), services' too:
    /// neither ever waits for the native mailbox, closed or with rows. A
    /// start's recovery closes the native part with the Stations' gates;
    /// off stays off.
    #[test]
    fn only_natives_wait_for_the_native_mailbox() {
        let host = host("host-b", 1);
        let mut gates = Gates::default();
        gates.open_own_station(ORIGIN);
        gates.set_native_mail(
            NativeMail::Closed,
            BTreeSet::from(["svc-bot".to_string(), "host-b".to_string()]),
        );
        assert_eq!(gates.wait(&host, None), None);
        assert_eq!(gates.wait(&service(ORIGIN), None), None);
        assert_eq!(
            gates.wait(&native("dev-tablet"), None),
            Some(GateWait::Mailbox)
        );
        // Host senders' own part closed: theirs is the Station's wait.
        gates.set_mailbox(false);
        assert_eq!(gates.wait(&host, None), Some(GateWait::Station));
        gates.set_mailbox(true);
        gates.set_mailbox_undecided(BTreeSet::from(["host-b".to_string()]));
        assert_eq!(gates.wait(&host, None), Some(GateWait::Station));
        // A recovery closes it.
        let mut gates = Gates::default();
        gates.set_caught_up(BTreeSet::from(["member:dev-phone".to_string()]));
        gates.set_native_mail(NativeMail::Open, BTreeSet::new());
        gates.close_stations();
        assert_eq!(gates.native_mail(), NativeMail::Closed);
        assert_eq!(
            gates.wait(&native("dev-phone"), None),
            Some(GateWait::Mailbox)
        );
    }

    /// Final readings item 6's proviso (#120 comment 7028723996): a host
    /// sender's committed inbox rows waiting for admission hold its own
    /// task starts only; another host sender's, natives' and services'
    /// pass. The mailbox part closed holds every host sender, rows or not.
    #[test]
    fn an_undecided_inbox_row_holds_only_its_own_sender() {
        let host = |id: &str| host(id, 1);
        let mut gates = Gates::default();
        gates.open_own_station(ORIGIN);
        gates.set_mailbox_undecided(BTreeSet::from(["host-b".to_string()]));
        assert!(!gates.open_for(&host("host-b"), None), "its own row");
        assert!(gates.open_for(&host("host-c"), None), "not another's");
        assert!(gates.open_for(&native("dev-tablet"), None));
        assert!(gates.open_for(&service(ORIGIN), None));
        gates.set_mailbox(false);
        assert!(!gates.open_for(&host("host-c"), None), "the part closed");
        gates.set_mailbox(true);
        gates.set_mailbox_undecided(BTreeSet::new());
        assert!(gates.open_for(&host("host-b"), None), "decided");
    }
}
