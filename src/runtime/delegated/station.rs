//! The host's Station link (the delegated host-work design I.5.8;
//! host-work-v1 §11.4): the Station's messages to this host on Atem's one
//! link, read strictly by the shared reader (`atem_client::control::relay`),
//! and the calls the host makes. Only with the control feeds on (opted in,
//! or controls only; step 4's Decision 11), or with unlock custody's
//! plumbing running (#234: its gate on and a device list pinned,
//! `HostBridge::custody_runs`; the custody plan's row 7(c) and ruling O8):
//! no welcome feature gates relay messages, so the host's mode is the
//! switch, and no call reaches the relay or Station otherwise. A link that
//! runs for custody alone makes only the device list's fetch and custody's
//! puts ([`crate::runtime::custody::puts`]): no `control_sync`, no
//! `control_ack`, no mailbox call (those keep their own gates), and a feed
//! message it never asked for is ignored ([`Station::set_feeds`]).
//!
//! The link is whichever the host has: the relay (Astation authenticating
//! it), Astation's local `:8080` (which proxies the calls to the Station),
//! or a routed relay link with no Astation (§R9.7b). Its Station is the
//! selected Station ([`StationLink::origin`]). A new link generation starts
//! afresh: the fetch in flight doesn't carry over, a refusal's backoff
//! ends, and the live `control_sync` is retired by its id (a page that
//! still carries it is drained: [`FeedSync::on_link`], ruling C1b-a); the
//! fetch's pacing carries over ([`DeviceListFetch::next_generation`]), and
//! so does the sync's.
//!
//! The host's identity changing while the link is up (a re-verify on the
//! live link: host-work-v1 §11.4, "An identity change"), or while Astation
//! authenticates it again (the link down until the same socket comes back),
//! ends the link's association: the fetch in flight is dropped, the feed
//! sync's call retired, and nothing more is fetched or asked on that socket
//! ([`Station::on_identity`]) until a link on a new socket.
//!
//! Here: the device list's fetch ([`super::fetch`]) and its part of the
//! revocation gate ([`Station::list_fetch`]), the sync of the host's own
//! Station's control feed and the gate's feed part ([`super::sync`]: the
//! bridge hands it `heads` and pages, [`Inbound::Heads`] and
//! [`Inbound::Page`], with the feed store and the clock), and the
//! refusals: every gate the link serves closes ([`FeedSync::on_refused`])
//! and a runtime.log line goes at most once an hour per kind (Decision 20).
//! A message the reader refuses is counted and dropped, unless it is a
//! `control_sync_result` (peeked leniently, so a page that isn't strict
//! JSON is still known as one): that page is a Station fault the sync
//! answers ([`Inbound::Page`] with the reader's error).
//!
//! **The Station's suspension** of this host's service (the delegated
//! host-work design III.5, its `service_suspended` notice, which the App
//! reads and the bridge hands over, matched by socket, before anything
//! else of its pass reads that socket: [`Station::on_suspended`]). On a
//! relay or routed link (which the Station closes after it): every live
//! call on the socket is retired (the sync's, the fetch's, the mailbox's
//! syncs and dones, the puts; the acknowledgments the bridge's book sent on
//! any connection of that socket go again on the next link), the origin's
//! gates close at once, and nothing more is asked on that socket, nor does
//! anything read on it reopen a gate, until a link on a new socket. Station
//! messages read in the same pass before the notice are dropped with it
//! (fail closed: the cursor didn't move, so their records are read again
//! after the restore). On Astation's local link (which stays): as a
//! refusal of every call kind, its 30-second backoff included, its
//! acknowledgment and done holds ending once the Station serves the link
//! again. Never a trust or state change (no cursor, mark, fence or
//! identity moves). **Atem's proposal (#120 7207832274), agreed with
//! Astation (#120 7212501350 and 7213560895).**
use super::fetch::{DeviceListFetch, FetchApply};
use super::mailbox::MailboxClient;
use super::puts::PutClient;
use super::start::StationFetch;
use super::sync::{Clocks, FeedSync};
use crate::runtime::custody::puts::{Answered, CustodyPuts};
use crate::session_protocol::r9::route::RouteContact;
use atem_client::SignedObject;
use atem_client::control::{
    Accept, ControlSync, ControlSyncResult, CustodyPut, Heads, MembershipFetch, RefusedCall,
    RelayError, ToHost,
};
use atem_client::host_mail::mailbox::{
    MailboxDone, MailboxPut, MailboxSync, MailboxToHost, op as mailbox_op,
};
use atem_client::membership::Head;
use serde_json::{Value, json};

/// A refusal's runtime.log line at most this often per kind (Decision 20).
const REFUSAL_LOG_EVERY_MS: u64 = 60 * 60 * 1000;

/// How the host's link reaches its Station.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkKind {
    /// The relay, Astation authenticating the link.
    Relay,
    /// Astation's local link (`:8080`), which proxies the calls.
    Local,
    /// A relay link routed on the host's route proof, no Astation (§R9.7b).
    Routed,
}

impl LinkKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LinkKind::Relay => "relay",
            LinkKind::Local => "local",
            LinkKind::Routed => "routed",
        }
    }
}

/// The host's link to its Station, one link generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StationLink {
    /// The link generation (the App's `astation_link_gen`).
    pub link_gen: u64,
    /// The socket it runs on (`AstationClient::socket_id`): captured with
    /// each `control_sync`, which a page answers only on the generation and
    /// socket it went on (host-work-v1 §11.4, "Matching a page to its
    /// call"; ruling C1b-a).
    pub socket: u64,
    pub kind: LinkKind,
    /// The selected Station's origin (`station_route::destination`,
    /// normalized by `normalize_relay`), whatever the link: Astation's
    /// `:8080` proxies to it. `None` when the selection can't be read: no
    /// feed is this host's own Station's then (fail closed).
    pub origin: Option<String>,
}

/// What the bridge does with a Station's message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    Nothing,
    /// Apply these entries as any carriage (`HostBridge::carry`, then
    /// `R9Host::carried`), then [`DeviceListFetch::carried`] with where the
    /// carriage stopped at a deferred entry.
    Carry(Vec<SignedObject>),
    /// `heads`: the fetch's call, if one is due ([`DeviceListFetch`] took
    /// the announced list head already); the heads for the feed sync
    /// ([`FeedSync::on_heads`], with the clock and the feed store).
    Heads(Heads, Option<MembershipFetch>),
    /// A `control_sync_result`, or a message that was one and the reader
    /// refused: for [`FeedSync::on_page`].
    Page(Result<ControlSyncResult, RelayError>),
    /// `control_ack_refused`: the gates closed ([`FeedSync::on_refused`]);
    /// for the acknowledgments' book too (`AckBook::on_refused`).
    AckRefused,
    /// A mailbox message, while a mailbox of the host's own runs
    /// (`host.senders`, host-work-v1 §11.5; `host.native_mail`,
    /// designs/offline-tasks.md §3.2), or a `mailbox_sync_result` the
    /// reader refused (a Station fault): for the mailbox client it is for
    /// ([`MailTo`]).
    Mailbox(MailTo, Result<MailboxToHost, RelayError>),
    /// A `custody_put_result`, while unlock custody runs (#234): what the
    /// custody client made of it ([`CustodyPuts::on_result`]), for the
    /// rotation driver.
    Custody(Answered),
}

/// Which of the host's two mailbox clients a Station's mailbox message is
/// for ([`Station::receive`]), with both running on one link
/// (designs/offline-tasks.md §3.2). With one alone, every message is its
/// own, but a put's answer, which is always host senders' puts client's
/// (it counts one it never asked for as unsolicited).
///
/// - A page goes to the client that asked its `request_id` (live, or
///   retired and still kept); one neither asked goes to the client whose
///   mailbox its `mailbox_id` names (announced, or read by its store),
///   where it is a fault; one naming neither, or one the reader refused
///   whose ids can't be read, to both (each a fault: whose it was can't be
///   told, so both fail closed).
/// - A done's answer goes to the client that sent its `request_id`, else
///   by its `mailbox_id`, else to host senders' (an unsolicited answer,
///   only counted).
/// - `mailbox_sync_refused` and `mailbox_done_refused` name a call kind,
///   never a request (rule 8), yet a refusal can be one mailbox's alone
///   (rules 1 and 7: a call naming that mailbox's `mailbox_id` from before
///   its reset). A refusal that echoes the refused call's `mailbox_id`
///   (Atem's proposal 1, agreed by Astation, #120 7808168877: its Station
///   echoes it only toward a host that announced `host.native_mail`) goes
///   to the client whose mailbox it names (announced, or read by its
///   store: [`MailboxClient::names`]). One without the echo, or echoing a
///   mailbox neither names, goes to the client(s) with a call of its kind
///   live on this link generation (a refusal answers a call sent on the
///   link): the one that has one, or both when both have one (whose it was
///   can't be told: both fail closed). With neither, it answers no live
///   call: both take it, as each client takes such a refusal on its own
///   (fail closed). The residual, only for a refusal without the echo (a
///   Station that doesn't echo, or a host that didn't announce
///   `host.native_mail`): with both live (or neither), a refusal meant for
///   one holds the other too, a done refusal its dones for the link
///   generation (**Atem's reading**, agreed with Astation, #120
///   7808168877). On a link whose refusals are echoed (it announced
///   `host.native_mail`), a `mailbox_done_refused` with no echo while a
///   retired store's done is live goes to the client(s) with one, and
///   holds only those (review I2: never the current mailbox's dones). An
///   unechoed refusal of the current mailbox's own done arriving then holds
///   only the retired dones too, at the cost of one extra 35 s round for
///   the own done (re-review m1).
/// - A put's answer: host senders' puts client's (only they put).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MailTo {
    Host,
    Native,
    Both,
}

/// What the host knows of its native mailbox's announcement on the live
/// Station link ([`Station::native_known`]; designs/offline-tasks.md §3.7,
/// and the gate's ruling on row 5's re-review: only (a) no Station on the
/// link or (b) the live link's `heads`, read after this host's
/// announcement on its socket, carrying none, count as not announced, the
/// latest announcement newer than every proof and retirement on the
/// socket; what isn't known yet counts as closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeKnown {
    /// No Station on the link: no Astation link at all (no Station link,
    /// and the channel layer down too: no channel can be caught up), or
    /// Astation's local link on whose socket no Station has shown itself
    /// (no challenge or verdict, no route proof, no announcement, no
    /// Station message) [`NO_STATION_SIGN_MS`] after this link generation
    /// began (VII.A test 20's host reached only on the local network).
    /// Nothing to wait for.
    NoStation,
    /// The live link's `heads`, read after this host's announcement on its
    /// socket, tell none: the second such `heads` (the first may have been
    /// sent before the Station read the announcement), or one carrying
    /// host senders' mailbox (the same announcement, so the Station took
    /// it). Nothing to wait for.
    NotAnnounced,
    /// A `heads` read since this host's latest announcement on the socket
    /// (newer than every proof and retirement there) carries this host's
    /// native mailbox (its client's `open` decides).
    Announced,
    /// Not known on the live link yet, why: counts as closed.
    Unknown(&'static str),
}

/// How long a fresh local link (a new link generation on Astation's local
/// link: a connect, or Astation authenticating it again) with no sign of a
/// Station on its socket stays "not known" before it counts as one with no
/// Station behind it (designs/offline-tasks.md §3.7; Atem's reading, for
/// Astation's agreement): the local route proof's own bound for a verdict
/// that never came (`route::UNANSWERED_AFTER_MS`, 35 s), on the monotonic
/// clock alone: a suspend doesn't count, so the grace never ends while the
/// host sleeps (the review's R2).
pub const NO_STATION_SIGN_MS: u64 = crate::session_protocol::r9::route::UNANSWERED_AFTER_MS;

/// [`NativeKnown::Unknown`]: an identity change on the live link
/// (§11.4): nothing read on that socket counts until a new one.
pub const NATIVE_MOVED: &str = "this host's identity changed";
/// [`NativeKnown::Unknown`]: the Station suspended this host's service
/// (III.5): a relay or routed socket's until a new socket, Astation's local
/// link's until its feed is read again.
pub const NATIVE_SUSPENDED: &str = "the Station suspended this host's service";
/// [`NativeKnown::Unknown`]: no Station link while the channel layer is up
/// (Astation authenticating the link again over its open socket, its
/// channels served throughout: R9.7a item 6 as amended).
pub const NATIVE_REAUTH: &str = "Astation is authenticating the link again";
/// [`NativeKnown::Unknown`]: a fresh local link with no sign of a Station
/// on its socket yet, before [`NO_STATION_SIGN_MS`].
pub const NATIVE_NO_SIGN: &str = "waiting for a sign of Astation's Station";
/// [`NativeKnown::Unknown`]: no `heads` on this link generation yet.
pub const NATIVE_NO_HEADS: &str = "waiting for the Station's heads";
/// [`NativeKnown::Unknown`]: no `heads` for 60 s on the live link (the
/// feed part's own rule, `sync::NO_HEADS_MS`), which a native's caught-up
/// channel would otherwise bypass.
pub const NATIVE_HEADS_LATE: &str = "no heads from the Station for 60 s";
/// [`NativeKnown::Unknown`]: `heads`, but no announcement of this host's
/// on the link's socket (the Station takes one only after a verified route
/// proof).
pub const NATIVE_UNANNOUNCED: &str = "this host hasn't announced host.native_mail on this link yet";
/// [`NativeKnown::Unknown`]: this host announced on the link's socket, and
/// no `heads` read since tells yet.
pub const NATIVE_AWAITING: &str = "waiting for the Station's heads after this host's announcement";
/// [`NativeKnown::Unknown`]: a proof went on the socket after this host's
/// latest announcement there (or a suspension came since it): the Station
/// retired that announcement (host-work-v1 §11.5 rule 6), so its `heads`
/// tell nothing of a native mailbox until this host's next announcement
/// (the review's R1: a fresh proof whose verdict comes late, or never, is
/// never read as the Station dropping the native mailbox).
pub const NATIVE_RETIRED: &str =
    "waiting for this host's next announcement (the Station retired the last one)";
/// [`NativeKnown::Unknown`]: the `heads` dropped a native mailbox they
/// carried since this host's latest announcement (the Station retired the
/// announcement: a fresh proof under way, or no native mailbox for this
/// host any more), and the next `heads` hasn't told yet: as after an
/// announcement, the second `heads` without one tells none (rule (b)), so
/// a drop never holds natives for good.
pub const NATIVE_DROPPED: &str = "the Station stopped announcing this host's native mailbox";

/// What the link told of the native mailbox's announcement
/// ([`Station::native_known`]): per socket, the route on it and the
/// `heads` read since this host's latest announcement there (or since a
/// drop); per link generation, when it began and when its latest `heads`
/// came; and the pass's clocks.
#[derive(Debug, Default)]
struct NativeSeen {
    socket: Option<u64>,
    link_gen: Option<u64>,
    /// The route on the socket ([`Station::on_route`]).
    contact: RouteContact,
    /// A Station's message read on the socket.
    station_read: bool,
    /// The pass's clocks ([`Station::on_clocks`]); none: not known (tests
    /// that drive the link by hand), so no time-based reading is made.
    now: Option<Clocks>,
    /// When this link generation was first seen with clocks.
    gen_since: Option<Clocks>,
    /// A `heads` read on this link generation, and when the latest came.
    heads_this_gen: bool,
    heads_at: Option<Clocks>,
    /// Since this host's latest announcement on the socket (or the latest
    /// drop; before any, since the socket began, telling nothing): `heads`
    /// read at the route counts now ([`NativeSeen::on_heads`]), whether one
    /// carried the native mailbox, whether one carried host senders'
    /// mailbox, and whether the count runs from a drop of the native
    /// mailbox.
    heads_after: u32,
    carried: bool,
    taken: bool,
    dropped: bool,
}

/// The time elapsed from `then` to `now`: the larger of the monotonic and
/// the boot-time elapsed times (a suspend counts), as the feed's 60 s.
fn elapsed(then: Clocks, now: Clocks) -> u64 {
    let mono = now.mono_ms.saturating_sub(then.mono_ms);
    let boot = then
        .boot_ms
        .zip(now.boot_ms)
        .map_or(0, |(then, now)| now.saturating_sub(then));
    mono.max(boot)
}

impl NativeSeen {
    /// The link now (`None`: down, its socket kept): a new socket starts
    /// afresh, a new generation waits for its own `heads` (and, on the
    /// local link, its own sign of a Station or its grace).
    fn on_link(&mut self, link: Option<&StationLink>) {
        if let Some(link) = link
            && self.socket != Some(link.socket)
        {
            *self = NativeSeen {
                socket: Some(link.socket),
                now: self.now,
                ..NativeSeen::default()
            };
        }
        let link_gen = link.map(|l| l.link_gen);
        if self.link_gen != link_gen {
            self.link_gen = link_gen;
            self.heads_this_gen = false;
            self.heads_at = None;
            self.gen_since = link_gen.and(self.now);
        }
    }

    fn on_clocks(&mut self, now: Clocks) {
        self.now = Some(now);
        if self.link_gen.is_some() && self.gen_since.is_none() {
            self.gen_since = Some(now);
        }
    }

    fn on_route(&mut self, contact: RouteContact) {
        if contact.announced != self.contact.announced {
            self.heads_after = 0;
            self.carried = false;
            self.taken = false;
            self.dropped = false;
        }
        self.contact = contact;
    }

    /// A `heads` read on the socket under the route counts `stamp` (none:
    /// not known, tests that drive the link by hand: read as now). It tells
    /// of the native mailbox only when it was read at the socket's current
    /// announcement, not retired then: one read before that announcement,
    /// or while the one before it was retired, was sent before the Station
    /// could have read it, however late the bridge judges it (the
    /// re-review's F4: a stop's store `heads` sent while a fresh proof is
    /// verified, judged at a pass that already counted the proof's ok and
    /// the next announcement). Before any announcement on the socket they
    /// are counted too, and tell nothing: [`Station::native_known`] reads
    /// no announcement first, and the first announcement starts the count
    /// again ([`NativeSeen::on_route`]).
    fn on_heads(&mut self, carried: bool, taken: bool, stamp: Option<RouteContact>) {
        self.heads_this_gen = true;
        self.heads_at = self.now;
        if let Some(stamp) = stamp
            && (stamp.announced != self.contact.announced || stamp.retired())
        {
            return;
        }
        if carried {
            self.heads_after = self.heads_after.saturating_add(1);
            self.carried = true;
            self.dropped = false;
        } else if self.carried {
            // A drop: told as after an announcement, from this `heads`.
            self.carried = false;
            self.dropped = true;
            self.heads_after = 1;
            self.taken = taken;
        } else {
            self.heads_after = self.heads_after.saturating_add(1);
            self.taken |= taken;
        }
    }

    /// A Station showed itself on the socket: its challenge or verdict, a
    /// proof or an announcement, or one of its messages.
    fn station_shown(&self) -> bool {
        self.station_read || self.contact != RouteContact::default()
    }

    /// Time since `then`, on the pass's clocks (none without them).
    fn since(&self, then: Option<Clocks>) -> Option<u64> {
        Some(elapsed(then?, self.now?))
    }

    /// Time since `then` on the monotonic clock alone (none without
    /// clocks): a suspend doesn't count, so a fresh local link's grace never
    /// ends while the host sleeps (the review's R2).
    fn since_mono(&self, then: Option<Clocks>) -> Option<u64> {
        Some(self.now?.mono_ms.saturating_sub(then?.mono_ms))
    }

    /// The Station retired the socket's latest announcement (host-work-v1
    /// §11.5 rule 6: a fresh challenge or proof, a refusal or a suspension
    /// retires it): a challenge or proof read after it (a refusal answers a
    /// proof too), or a local link's suspension notice since it, each
    /// counted in the route's cell in the order the host read it
    /// ([`RouteContact::retired`]). Its `heads` tell nothing of a native
    /// mailbox until this host's next announcement.
    fn retired(&self) -> bool {
        self.contact.retired()
    }
}

/// A call the host sends its Station on the link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Fetch(MembershipFetch),
    Sync(ControlSync),
    /// The host's own mailbox (host-work-v1 §11.5), with `host.senders`.
    MailboxSync(MailboxSync),
    MailboxDone(MailboxDone),
    /// An object into another host's mailbox (the sending host's puts).
    MailboxPut(MailboxPut),
    /// A custody copy into its slot (unlock custody, #234).
    CustodyPut(CustodyPut),
}

impl Call {
    /// The wire text (the shared builder's; a custody put keeps its object
    /// verbatim).
    pub fn to_text(&self) -> Option<String> {
        let json = match self {
            Call::Fetch(fetch) => fetch.to_json(),
            Call::Sync(sync) => sync.to_json(),
            Call::MailboxSync(sync) => sync.to_json(),
            Call::MailboxDone(done) => done.to_json(),
            Call::MailboxPut(put) => put.to_json(),
            Call::CustodyPut(put) => return put.to_text().ok(),
        };
        json.ok().map(|value| value.to_string())
    }
}

/// The host's side of its Station (the module docs give the rules).
#[derive(Debug)]
pub struct Station {
    link: Option<StationLink>,
    pub fetch: DeviceListFetch,
    /// The sync of the host's own Station's control feed.
    pub feed: FeedSync,
    /// `host.senders` (the opt-in's, or the hook's with `host.delegated`): `heads` is read
    /// with its mailbox head (host-work-v1 §11.5 rule 6). Off, the link
    /// reads exactly as main.
    senders: bool,
    /// `host.native_mail` (designs/offline-tasks.md §2.4, §3.1): the host
    /// announces it, so the Station's `heads` on the link may carry the
    /// host's native mailbox head, which the native mailbox's client reads
    /// (§3.2). Off, a `heads` carrying one is refused, as on main.
    native_mail: bool,
    /// The host's own mailbox (host senders' mail), only with `senders`.
    pub mailbox: MailboxClient,
    /// The host's native mailbox (natives' sealed objects,
    /// designs/offline-tasks.md §3.2), only with `native_mail`: a second
    /// client on the same link ([`MailboxClient::native`]).
    pub native: MailboxClient,
    /// The host's puts into other hosts' mailboxes, only with `senders`.
    pub puts: PutClient,
    /// What the link told of the host's native mailbox's announcement
    /// ([`Station::native_known`]), only with `native_mail`.
    native_seen: NativeSeen,
    /// The control feeds run on this link (`HostFeatures::controls`): its
    /// feed's messages are read. Off (a link that runs for unlock custody
    /// alone, #234), a page or a feed call's refusal, none of which it
    /// asked for, is ignored (`ignored`).
    feeds: bool,
    /// Unlock custody runs (#234; `HostBridge::custody_runs`): its puts
    /// go on the link and their answers reach `custody`. Off, an answer is
    /// a message the link doesn't read.
    custody_on: bool,
    /// The host's custody puts (unlock custody, #234), only with
    /// `custody_on`.
    pub custody: CustodyPuts,
    /// Feed messages read with the feeds off.
    ignored: u64,
    /// The channel layer is up (the bridge's `channel_link`).
    channels_up: bool,
    /// The host's monotonic clock at the last tick (ms).
    now: u64,
    /// `heads` read.
    heads: u64,
    /// Refusals read, and when each kind was last logged, by
    /// [`slot`].
    refusals: [u64; 3],
    logged: [Option<u64>; 3],
    /// Messages the shared reader refused.
    unread: u64,
    /// The socket of a relay or routed link the Station suspended this
    /// host's service on (III.5): nothing read on it counts any more.
    suspended: Option<u64>,
    /// The Station's suspensions read, and the messages read after one on
    /// its socket (dropped).
    suspensions: u64,
    after_suspension: u64,
}

fn slot(call: RefusedCall) -> usize {
    match call {
        RefusedCall::ControlSync => 0,
        RefusedCall::MembershipFetch => 1,
        RefusedCall::ControlAck => 2,
    }
}

/// The call a refusal answers, as named on the wire.
fn call_name(call: RefusedCall) -> &'static str {
    match call {
        RefusedCall::ControlSync => "control_sync",
        RefusedCall::MembershipFetch => "membership_fetch",
        RefusedCall::ControlAck => "control_ack",
    }
}

impl Default for Station {
    /// A host's link running neither mailbox, its native mailbox's client
    /// the native kind all the same.
    fn default() -> Station {
        Station {
            link: None,
            fetch: DeviceListFetch::default(),
            feed: FeedSync::default(),
            senders: false,
            native_mail: false,
            mailbox: MailboxClient::default(),
            native: MailboxClient::native(),
            puts: PutClient::default(),
            native_seen: NativeSeen::default(),
            feeds: true,
            custody_on: false,
            custody: CustodyPuts::default(),
            ignored: 0,
            channels_up: false,
            now: 0,
            heads: 0,
            refusals: [0; 3],
            logged: [None; 3],
            unread: 0,
            suspended: None,
            suspensions: 0,
            after_suspension: 0,
        }
    }
}

impl Station {
    /// A host's link without `host.senders` (tests; the bridge says which:
    /// [`Station::with_features`]).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new() -> Station {
        Station::default()
    }

    /// A Station link of a host that runs `host.senders` (`senders`) and
    /// `host.native_mail` (`native_mail`) as it announces them.
    pub fn with_features(senders: bool, native_mail: bool) -> Station {
        Station {
            senders,
            native_mail,
            ..Station::default()
        }
    }

    /// Whether the control feeds run on this link (`HostFeatures::controls`;
    /// the bridge says at every link sync): off, the link runs for unlock
    /// custody alone and takes no feed message.
    pub fn set_feeds(&mut self, feeds: bool) {
        self.feeds = feeds;
    }

    /// Whether unlock custody runs (`HostBridge::custody_runs`; the bridge
    /// says at every link sync): stopping it (its list unpinned) drops
    /// every copy and retires every put.
    pub fn set_custody(&mut self, on: bool) {
        if self.custody_on && !on {
            self.custody.abandon();
        }
        self.custody_on = on;
    }

    /// Whether unlock custody runs on this link.
    pub fn custody_on(&self) -> bool {
        self.custody_on
    }

    /// The link as the App has it now (`link_gen`: the r9 link generation, none
    /// while it is down; `socket`: the socket it runs on): a new generation
    /// starts afresh (the fetch's pacing kept), its kind and origin taken
    /// then; the kind is followed within a generation (a routed link
    /// Astation authenticates becomes a relay link).
    pub fn sync_link(
        &mut self,
        link_gen: Option<u64>,
        socket: u64,
        kind: impl FnOnce() -> LinkKind,
        origin: impl FnOnce() -> Option<String>,
    ) {
        let Some(link_gen) = link_gen else {
            if self.link.take().is_some() {
                self.fetch = self.fetch.next_generation();
                self.feed.on_link_down();
                self.mailbox.on_link(None);
                self.native.on_link(None);
                self.puts.on_link(None);
                self.custody.on_link(None);
                self.native_seen.on_link(None);
            }
            return;
        };
        match self.link.as_mut() {
            Some(link) if link.link_gen == link_gen && link.socket == socket => link.kind = kind(),
            _ => {
                self.link = Some(StationLink {
                    link_gen,
                    socket,
                    kind: kind(),
                    origin: origin(),
                });
                self.fetch = self.fetch.next_generation();
                self.feed.on_link(self.link.as_ref());
                self.mailbox.on_link(self.link.as_ref());
                self.native.on_link(self.link.as_ref());
                self.puts.on_link(self.link.as_ref());
                self.custody.on_link(self.link.as_ref());
                self.native_seen.on_link(self.link.as_ref());
            }
        }
    }

    /// The route on the link's socket as the link's client has it now
    /// (`AstationClient::route_contact`: a proof went on it, and how many
    /// `host_features` announcements), for [`Station::native_known`]. A
    /// new announcement starts the count of `heads` read after it again.
    pub fn on_route(&mut self, contact: RouteContact) {
        if self.link.is_some() {
            self.native_seen.on_route(contact);
        }
    }

    /// What the host knows now of its native mailbox's announcement on the
    /// live link (designs/offline-tasks.md §3.7; the gate's ruling, row 5's
    /// re-review): with no Station on the link nothing is to wait for; a
    /// native mailbox counts as not announced only once the live link's
    /// `heads`, read after this host's `host_features` announcement on its
    /// socket, tell none; anything else not known yet counts as closed
    /// ([`NativeKnown`]).
    pub fn native_known(&self) -> NativeKnown {
        let Some(link) = &self.link else {
            // No Station link: "no Station" only with the channel layer down
            // too, so no channel can be caught up. With it up (Astation
            // authenticating the link again, its channels served), the
            // Station is still on the socket: not known.
            return if self.channels_up {
                NativeKnown::Unknown(NATIVE_REAUTH)
            } else {
                NativeKnown::NoStation
            };
        };
        if self.feed.moved_socket().is_some() {
            return NativeKnown::Unknown(NATIVE_MOVED);
        }
        if self.feed.suspension_holds() {
            return NativeKnown::Unknown(NATIVE_SUSPENDED);
        }
        let seen = &self.native_seen;
        // Astation's local link with no sign of a Station on its socket:
        // not known for its first 35 s, then none behind it (VII.A test 20:
        // a host reached only on the local network).
        if link.kind == LinkKind::Local && !seen.station_shown() {
            return match seen.since_mono(seen.gen_since) {
                Some(age) if age >= NO_STATION_SIGN_MS => NativeKnown::NoStation,
                _ => NativeKnown::Unknown(NATIVE_NO_SIGN),
            };
        }
        if !seen.heads_this_gen {
            return NativeKnown::Unknown(NATIVE_NO_HEADS);
        }
        if seen
            .since(seen.heads_at)
            .is_some_and(|age| age >= super::sync::NO_HEADS_MS)
        {
            return NativeKnown::Unknown(NATIVE_HEADS_LATE);
        }
        // No announcement of this host's on the socket: whatever its `heads`
        // carry (the Station sends the native mailbox only on a connection
        // that announced it, and this one's is unknown to the host), before
        // anything they tell (F1; the re-review's F5).
        if seen.contact.announced == 0 {
            return NativeKnown::Unknown(NATIVE_UNANNOUNCED);
        }
        // Nothing told before a proof or retirement counts after it, an
        // announced native mailbox's head included (F1): never "none" or
        // "announced" unless the latest announcement on the socket is
        // newer than every proof and retirement on it (the review's R1), a
        // drop then the Station's own (rule (b) from it).
        if seen.retired() {
            return NativeKnown::Unknown(NATIVE_RETIRED);
        }
        // Announced only by a `heads` carrying the native mailbox read since
        // that announcement.
        if self.native.announced().is_some() && seen.carried {
            return NativeKnown::Announced;
        }
        if seen.taken || seen.heads_after >= 2 {
            return NativeKnown::NotAnnounced;
        }
        NativeKnown::Unknown(if seen.dropped {
            NATIVE_DROPPED
        } else {
            NATIVE_AWAITING
        })
    }

    /// Whether the channel layer is up now (the bridge's `channel_link`):
    /// with no Station link, a native's channel could be caught up only
    /// while it is ([`Station::native_known`]).
    pub fn on_channels(&mut self, up: bool) {
        self.channels_up = up;
    }

    /// The pass's clocks, for what the link tells of the native mailbox
    /// with time: a fresh local link's grace, the 60 s without `heads`.
    pub fn on_clocks(&mut self, now: Clocks) {
        self.native_seen.on_clocks(now);
    }

    /// Tests: the link generation began, and its latest `heads` came, `ms`
    /// earlier than recorded (a bridge test's real clocks can't wait 35 s).
    #[cfg(test)]
    pub fn backdate_link_for_test(&mut self, ms: u64) {
        let back = |at: &mut Option<Clocks>| {
            if let Some(at) = at.as_mut() {
                at.mono_ms = at.mono_ms.saturating_sub(ms);
                at.boot_ms = at.boot_ms.map(|b| b.saturating_sub(ms));
            }
        };
        back(&mut self.native_seen.gen_since);
        back(&mut self.native_seen.heads_at);
    }

    /// Whether the link reads the host's native mailbox
    /// (`host.native_mail`).
    pub fn native_mail(&self) -> bool {
        self.native_mail
    }

    /// The link now (the feeds read its origin).
    pub fn link(&self) -> Option<&StationLink> {
        self.link.as_ref()
    }

    /// What the revocation gate reads of the host's own fetch on this link
    /// (design I.5.8): its Station's origin and the fetch's device-list part;
    /// none without a link.
    pub fn list_fetch(&self) -> Option<StationFetch> {
        let link = self.link.as_ref()?;
        Some(StationFetch {
            origin: link.origin.clone(),
            part: self.fetch.part(),
        })
    }

    /// The pass's monotonic time, the device list's head (`None`: no list)
    /// and its deferral (the deferred entry's `seq`): a call due now.
    pub fn tick(
        &mut self,
        now_mono: u64,
        applied: Option<Head>,
        deferred: Option<u64>,
    ) -> Option<MembershipFetch> {
        self.now = now_mono;
        // Nothing on a socket of another identity's association, or one
        // the Station suspended this host's service on (III.5).
        if self.feed.socket_ended() {
            return None;
        }
        self.fetch.tick(now_mono, applied.as_ref(), deferred)
    }

    /// Tests: a Station's message read under the route counts as they are
    /// now ([`Station::receive_stamped`] with no stamp).
    #[cfg(test)]
    pub fn receive(
        &mut self,
        bytes: &str,
        applied: Option<Head>,
        deferred: Option<u64>,
    ) -> Inbound {
        self.receive_stamped(bytes, None, applied, deferred)
    }

    /// A Station's message on the link (`bytes` as received), with the
    /// route counts on its socket when the link's reader (or, for
    /// Astation's local link, the App) read it (`stamp`; none: not known,
    /// read as now): a `heads` tells of the native mailbox by them
    /// (designs/offline-tasks.md §3.7); `applied`: the device list's head
    /// (`None`: no list, nothing to fetch), and its deferral (`deferred`,
    /// the deferred entry's `seq`).
    pub fn receive_stamped(
        &mut self,
        bytes: &str,
        stamp: Option<RouteContact>,
        applied: Option<Head>,
        deferred: Option<u64>,
    ) -> Inbound {
        let Some(link) = self.link.as_ref() else {
            return Inbound::Nothing;
        };
        // Nothing read on a socket the Station suspended this host's
        // service on reopens anything (III.5).
        if self.suspended == Some(link.socket) {
            self.after_suspension += 1;
            return Inbound::Nothing;
        }
        // A Station is behind the link (designs/offline-tasks.md §3.7).
        self.native_seen.station_read = true;
        // The mailbox's messages only while a mailbox of the host's own
        // runs (`host.senders`, `host.native_mail`), each for its client.
        if (self.senders || self.native_mail)
            && let Some(op) = top_level_op(
                bytes,
                crate::session_protocol::r9::is_mailbox_message_to_host,
            )
        {
            let message = match MailboxToHost::decode(bytes.as_bytes()) {
                Ok(message) => Ok(message),
                Err(e) if op == mailbox_op::MAILBOX_SYNC_RESULT => Err(e),
                Err(e) => {
                    self.unread(e);
                    return Inbound::Nothing;
                }
            };
            let to = self.mail_to(bytes, &message);
            return Inbound::Mailbox(to, message);
        }
        // `heads.mailbox` only with `host.senders` (rule 6), and
        // `heads.native_mailbox` only with `host.native_mail` (the Station
        // sends each only on a connection that announced it): every other
        // host reads `heads` exactly as §11.4 has it.
        let accept = Accept {
            mailbox: self.senders,
            native_mailbox: self.native_mail,
        };
        match ToHost::decode_mailboxes(bytes.as_bytes(), accept) {
            Ok((ToHost::Heads(heads), mailboxes)) => {
                self.heads += 1;
                // The Station associated the link with this host: custody's
                // puts may go (plan ruling O20).
                if self.custody_on {
                    self.custody.on_heads();
                }
                let taken = mailboxes.mailbox.is_some();
                if self.senders {
                    // Puts go once the Station associated the link: a
                    // `heads` with this host's mailbox.
                    self.puts.on_heads(mailboxes.mailbox.is_some());
                    self.mailbox.on_heads(mailboxes.mailbox);
                }
                // The native mailbox's head, for its own client
                // (designs/offline-tasks.md §3.2), and what the `heads`
                // tells of its announcement (§3.7): host senders' mailbox
                // beside it says the Station took this host's
                // announcement, which lists both.
                if self.native_mail {
                    if !self.feed.socket_ended() {
                        self.native_seen
                            .on_heads(mailboxes.native_mailbox.is_some(), taken, stamp);
                    }
                    self.native.on_heads(mailboxes.native_mailbox);
                }
                // Another identity's association: nothing fetched, no head
                // announced for the gate.
                let moved = self.feed.socket_ended();
                let fetch = applied
                    .filter(|_| !moved)
                    .and_then(|applied| self.fetch.on_heads(&heads.membership, &applied, deferred));
                Inbound::Heads(heads, fetch)
            }
            Ok((ToHost::MembershipFetchResult(result), _)) => match self.fetch.on_result(result) {
                FetchApply::Carry(entries) => Inbound::Carry(entries),
                FetchApply::Unasked => Inbound::Nothing,
            },
            Ok((ToHost::MembershipFetchRefused(_), _)) => {
                self.refused(RefusedCall::MembershipFetch);
                self.fetch.on_refused();
                Inbound::Nothing
            }
            // The feed's messages with the feeds off (a link that runs for
            // unlock custody alone): none answers a call this host made.
            Ok((
                ToHost::ControlSyncRefused(_)
                | ToHost::ControlAckRefused(_)
                | ToHost::ControlSyncResult(_),
                _,
            )) if !self.feeds => {
                self.ignored += 1;
                Inbound::Nothing
            }
            Err(_) if !self.feeds && is_page(bytes) => {
                self.ignored += 1;
                Inbound::Nothing
            }
            Ok((ToHost::ControlSyncRefused(_), _)) => {
                self.refused(RefusedCall::ControlSync);
                Inbound::Nothing
            }
            Ok((ToHost::ControlAckRefused(_), _)) => {
                self.refused(RefusedCall::ControlAck);
                Inbound::AckRefused
            }
            Ok((ToHost::ControlSyncResult(page), _)) => Inbound::Page(Ok(page)),
            // Unlock custody's answers (#234), for its puts' client while
            // custody runs; otherwise one answers no put of this host's,
            // dropped as a message this link doesn't read.
            Ok((ToHost::CustodyPutResult(result), _)) if self.custody_on => {
                Inbound::Custody(self.custody.on_result(&result))
            }
            Ok((ToHost::CustodyPutResult(_), _)) => {
                self.unread(RelayError::WrongMessage);
                Inbound::Nothing
            }
            // A page the reader refused as a whole: a Station fault, for
            // the sync to answer (§11.4).
            Err(e) if is_page(bytes) => Inbound::Page(Err(e)),
            Err(e) => {
                self.unread(e);
                Inbound::Nothing
            }
        }
    }

    /// Which mailbox client `message` (`bytes` as received) is for
    /// ([`MailTo`] gives the rules).
    fn mail_to(&self, bytes: &str, message: &Result<MailboxToHost, RelayError>) -> MailTo {
        match (self.senders, self.native_mail) {
            (_, false) => return MailTo::Host,
            (false, true) => {
                // Only host senders put: a put's answer is their puts
                // client's, which counts it as unsolicited here.
                return match message {
                    Ok(MailboxToHost::Stored(_) | MailboxToHost::PutRefused(_)) => MailTo::Host,
                    _ => MailTo::Native,
                };
            }
            (true, true) => {}
        }
        // A refusal: to the client(s) with a call of its kind live on this
        // link generation; both with both or neither ([`MailTo`]).
        let refused = |native: bool, host: bool| match (native, host) {
            (true, false) => MailTo::Native,
            (false, true) => MailTo::Host,
            _ => MailTo::Both,
        };
        let by_ids = |request_id: Option<&str>, mailbox_id: Option<&str>, page: bool| {
            let asked = |c: &MailboxClient, id: &str| {
                if page {
                    c.asked_sync(id)
                } else {
                    c.asked_done(id)
                }
            };
            if let Some(id) = request_id {
                if asked(&self.native, id) {
                    return MailTo::Native;
                }
                if asked(&self.mailbox, id) {
                    return MailTo::Host;
                }
            }
            match mailbox_id {
                Some(id) if self.native.names(id) => MailTo::Native,
                Some(id) if self.mailbox.names(id) => MailTo::Host,
                // A page whose mailbox neither reads: a fault for both.
                _ if page => MailTo::Both,
                // An unsolicited done's answer is only counted.
                _ => MailTo::Host,
            }
        };
        // A refusal echoing the refused call's mailbox: the client whose
        // mailbox it names.
        let echoed = |mailbox_id: &Option<String>| match mailbox_id.as_deref() {
            Some(id) if self.native.names(id) => Some(MailTo::Native),
            Some(id) if self.mailbox.names(id) => Some(MailTo::Host),
            _ => None,
        };
        match message {
            Ok(MailboxToHost::SyncRefused { mailbox_id, .. }) => echoed(mailbox_id)
                .unwrap_or_else(|| refused(self.native.live_sync(), self.mailbox.live_sync())),
            // On a link whose refusals are echoed, one with no echo while a
            // retired store's done is live is about those (review I2). One
            // that was in fact the current mailbox's own done's holds only
            // the retired dones: the own done, unanswered, goes again after
            // 35 s (one extra round, re-review m1).
            Ok(MailboxToHost::DoneRefused { mailbox_id, .. }) => echoed(mailbox_id)
                .or_else(|| {
                    let (native, host) = (
                        self.native.retired_dones_live(),
                        self.mailbox.retired_dones_live(),
                    );
                    (native || host).then(|| refused(native, host))
                })
                .unwrap_or_else(|| refused(self.native.live_dones(), self.mailbox.live_dones())),
            Ok(MailboxToHost::Stored(_) | MailboxToHost::PutRefused(_)) => MailTo::Host,
            Ok(MailboxToHost::SyncResult(page)) => {
                by_ids(Some(&page.request_id), Some(&page.mailbox_id), true)
            }
            Ok(MailboxToHost::DoneResult(done)) => {
                by_ids(Some(&done.request_id), Some(&done.mailbox_id), false)
            }
            // A page the reader refused: its ids as a lenient read finds
            // them, if it can (else whose it was can't be told: both).
            Err(_) => {
                let value = serde_json::from_str::<Value>(bytes).ok();
                let text = |key: &str| {
                    value
                        .as_ref()
                        .and_then(|v| v.get(key))
                        .and_then(Value::as_str)
                };
                by_ids(text("request_id"), text("mailbox_id"), true)
            }
        }
    }

    /// A message the reader refused: counted, never its content.
    fn unread(&mut self, e: RelayError) {
        self.unread += 1;
        if self.unread.is_power_of_two() {
            eprintln!(
                "atem runtime: {} Station message(s) the reader refused were dropped (the last: {})",
                self.unread,
                e.code()
            );
        }
    }

    /// The host's identity now, before every Station step (host-work-v1
    /// §11.4, "An identity change"): one other than the link's socket was
    /// authenticated under ends that association ([`FeedSync::on_identity`]),
    /// and with it the device list's fetch in flight (a result that comes
    /// is carried nowhere; its pacing kept): nothing more is fetched on
    /// that socket, and the gate's device-list part is closed until a link
    /// on a new socket has its `heads`.
    pub fn on_identity(&mut self, identity: super::sync::HostIdentity) {
        if self.feed.on_identity(identity) {
            self.fetch = self.fetch.next_generation();
            // Every live mailbox call too (host-work-v1 §11.5 rule 8), the
            // native mailbox's included.
            self.mailbox.on_identity_moved();
            self.native.on_identity_moved();
            self.puts.on_identity_moved();
            self.custody.on_identity_moved();
        }
    }

    /// The Station suspended this host's service on the link (III.5; the
    /// module docs): a relay or routed link's socket ends its association,
    /// Astation's local link takes it as a refusal of every call kind.
    /// Whether there was a link to apply it to.
    pub fn on_suspended(&mut self, text: &str) -> bool {
        let Some(link) = self.link.clone() else {
            return false;
        };
        self.suspensions += 1;
        let socket_ends = link.kind != LinkKind::Local;
        self.feed.on_suspended(text, socket_ends);
        self.mailbox.on_suspended(socket_ends);
        self.native.on_suspended(socket_ends);
        self.puts.on_suspended(socket_ends);
        self.custody.on_suspended(socket_ends);
        if socket_ends {
            // The fetch in flight is carried nowhere; its pacing kept.
            self.fetch = self.fetch.next_generation();
            self.suspended = Some(link.socket);
        } else {
            self.fetch.on_refused();
        }
        true
    }

    /// For the state dump.
    pub fn dump(&self) -> Value {
        json!({
            "link": self.link.as_ref().map(|l| json!({
                "gen": l.link_gen, "kind": l.kind.as_str(), "origin": l.origin})),
            "fetch": self.fetch.dump(),
            "heads": self.heads,
            "refusals": {
                "control_sync": self.refusals[0],
                "membership_fetch": self.refusals[1],
                "control_ack": self.refusals[2],
            },
            "unread": self.unread,
            "suspensions": self.suspensions,
            "after_suspension": self.after_suspension,
            "feed": self.feed.dump(),
            "mailbox": self.senders.then(|| self.mailbox.dump()),
            "native_mailbox": self.native_mail.then(|| self.native.dump()),
            "native_known": self.native_mail.then(|| format!("{:?}", self.native_known())),
            "puts": self.senders.then(|| self.puts.dump()),
            "feeds": self.feeds,
            "ignored": self.ignored,
            "custody": self.custody_on.then(|| self.custody.dump()),
        })
    }

    /// A refusal of `call` on this link (Decision 20): counted, every gate
    /// the link serves closes (the feed sync's part, whatever the call),
    /// and a runtime.log line at most once an hour per kind. It names no
    /// request and completes none.
    fn refused(&mut self, call: RefusedCall) {
        self.feed.on_refused(call);
        let i = slot(call);
        self.refusals[i] += 1;
        let due = self.logged[i]
            .is_none_or(|at| self.now < at || self.now >= at.saturating_add(REFUSAL_LOG_EVERY_MS));
        if due {
            self.logged[i] = Some(self.now);
            eprintln!(
                "atem runtime: the Station refused this host's {} (forbidden); retrying",
                call_name(call)
            );
        }
    }
}

/// The first top-level `op` of `bytes` that `is_op` takes, its names read
/// with no tree (as [`is_page`]).
fn top_level_op(bytes: &str, is_op: impl Fn(&str) -> bool) -> Option<String> {
    crate::session_protocol::r9::peek::top_level_strings(bytes, "op")
        .into_iter()
        .find(|op| is_op(op))
}

/// Whether `bytes` is a `control_sync_result`, its top-level names read
/// with no tree (`peek`: any `op` occurrence, whatever else it holds: a
/// lone surrogate, a fraction, a duplicate key, nesting past a parser's
/// depth, a page cut short), so a page the strict reader refuses is still
/// known as a page (Task 30 review 5, Task 33 review m2).
fn is_page(bytes: &str) -> bool {
    crate::session_protocol::r9::peek::top_level_strings(bytes, "op")
        .iter()
        .any(|op| op == atem_client::control::relay::op::CONTROL_SYNC_RESULT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::delegated::fetch::{HEADS_PACE_MS, STALL_PAUSE_MS};
    use crate::runtime::delegated::mailbox::MailboxKind;
    use atem_client::control::{CallRefused, Heads, MembershipFetchResult, RefusalCode};
    use atem_client::encoding::Hash32;

    fn head(seq: u64) -> Head {
        Head {
            seq,
            hash: Hash32([seq as u8; 32]),
        }
    }

    fn heads(seq: u64) -> String {
        Heads {
            feeds: Vec::new(),
            membership: head(seq),
        }
        .to_json()
        .unwrap()
        .to_string()
    }

    fn refused(call: RefusedCall) -> String {
        CallRefused {
            call,
            code: RefusalCode::Forbidden,
        }
        .to_json()
        .unwrap()
        .to_string()
    }

    /// What a `heads` gave the fetch: its call, if one went.
    fn fetched(inbound: Inbound) -> Option<MembershipFetch> {
        match inbound {
            Inbound::Heads(_, call) => call,
            Inbound::Nothing => None,
            other => panic!("not a heads: {other:?}"),
        }
    }

    fn up(station: &mut Station, link_gen: u64) {
        station.sync_link(
            Some(link_gen),
            1,
            || LinkKind::Routed,
            || Some("https://s.test".into()),
        );
    }

    /// The link: a new generation starts afresh, the kind is followed,
    /// the origin taken once; with no link, nothing is read.
    #[test]
    fn a_new_link_generation_starts_afresh() {
        let mut s = Station::new();
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), None);
        up(&mut s, 1);
        assert_eq!(
            fetched(s.receive(&heads(5), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
        s.sync_link(Some(1), 1, || LinkKind::Relay, || panic!("not asked again"));
        assert_eq!(s.link().unwrap().kind, LinkKind::Relay);
        assert_eq!(s.dump()["fetch"]["in_flight"], 3, "the same generation");
        up(&mut s, 2);
        assert_eq!(s.dump()["fetch"]["in_flight"], Value::Null);
        assert_eq!(s.link().unwrap().origin.as_deref(), Some("https://s.test"));
        s.sync_link(None, 0, || LinkKind::Relay, || None);
        assert!(s.link().is_none());
    }

    const TEXT: &str = "service suspended: account disabled at Agora.Build";

    /// The delegated host-work design III.5 (Atem's proposal, #120 7207832274,
    /// agreed with Astation, #120 7212501350 and 7213560895): the Station's
    /// `service_suspended` on a routed (or relay) link retires the fetch in
    /// flight (its result is carried nowhere), and nothing read on that socket
    /// counts any more (a `heads` asks nothing, announces nothing); a link on a
    /// new socket fetches again. With no link nothing applies.
    #[test]
    fn a_suspension_ends_a_relay_sockets_calls() {
        let mut s = Station::new();
        assert!(!s.on_suspended(TEXT), "no link");
        up(&mut s, 1);
        assert_eq!(
            fetched(s.receive(&heads(5), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
        assert!(s.on_suspended(TEXT));
        assert_eq!(s.dump()["fetch"]["in_flight"], Value::Null);
        assert!(s.feed.socket_ended());
        let result = MembershipFetchResult {
            head: head(5),
            entries: Vec::new(),
        }
        .to_json()
        .unwrap()
        .to_string();
        assert_eq!(s.receive(&result, Some(head(3)), None), Inbound::Nothing);
        assert_eq!(s.receive(&heads(6), Some(head(3)), None), Inbound::Nothing);
        assert_eq!(s.dump()["after_suspension"], 2);
        assert_eq!(s.fetch.part().announced, None);
        assert_eq!(s.tick(100_000, Some(head(3)), None), None);
        // A new socket: fetched again.
        s.sync_link(
            Some(2),
            2,
            || LinkKind::Routed,
            || Some("https://s.test".into()),
        );
        assert!(!s.feed.socket_ended());
        s.tick(101_000, Some(head(3)), None);
        assert_eq!(
            fetched(s.receive(&heads(6), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
        assert_eq!(s.dump()["suspensions"], 1);
    }

    /// III.5 on Astation's local link (which stays): as a refusal of every
    /// call kind; the fetch in flight retired, none asked before the
    /// backoff ends, then fetched again on the same link.
    #[test]
    fn a_suspension_on_the_local_link_is_a_refusal() {
        let mut s = Station::new();
        s.sync_link(
            Some(1),
            1,
            || LinkKind::Local,
            || Some("https://s.test".into()),
        );
        s.tick(1_000, Some(head(3)), None);
        assert_eq!(
            fetched(s.receive(&heads(5), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
        assert!(s.on_suspended(TEXT));
        assert_eq!(s.dump()["fetch"]["in_flight"], Value::Null);
        assert!(!s.feed.socket_ended());
        s.tick(2_000, Some(head(3)), None);
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), None);
        s.tick(1_000 + 31_000, Some(head(3)), None);
        assert_eq!(
            fetched(s.receive(&heads(5), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
    }

    /// The host identity in trust generation `host_trust_gen`.
    fn identity(host_trust_gen: u64) -> crate::runtime::delegated::sync::HostIdentity {
        crate::runtime::delegated::sync::HostIdentity {
            host: atem_client::session::host_work::HostTarget {
                account_id: "acct".into(),
                atem_device_id: "host".into(),
                host_trust_gen,
            },
            genesis: Some(Hash32([9; 32])),
            host_key: None,
        }
    }

    /// Astation's item 15 (#120): the host's identity changes on the live
    /// link (a re-verify). Its device-list fetch in flight is dropped (a
    /// result that comes is carried nowhere), nothing more is fetched on
    /// that socket (neither at a `heads` nor at a tick), and the gate's
    /// device-list part is closed with no head announced; the link's socket
    /// is the one to reconnect. A link on a new socket fetches again.
    #[test]
    fn an_identity_change_ends_the_links_fetch() {
        let mut s = Station::new();
        s.on_identity(identity(1));
        up(&mut s, 1);
        s.tick(1_000, Some(head(3)), None);
        assert_eq!(
            fetched(s.receive(&heads(5), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
        s.on_identity(identity(2));
        assert_eq!(s.feed.moved_socket(), Some(1));
        assert_eq!(s.dump()["fetch"]["in_flight"], Value::Null);
        assert_eq!(s.fetch.part().announced, None);
        let result = MembershipFetchResult {
            head: head(5),
            entries: Vec::new(),
        }
        .to_json()
        .unwrap()
        .to_string();
        assert_eq!(s.receive(&result, Some(head(3)), None), Inbound::Nothing);
        s.tick(
            1_000 + 2 * HEADS_PACE_MS + STALL_PAUSE_MS,
            Some(head(3)),
            None,
        );
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), None);
        assert_eq!(s.fetch.part().announced, None);
        assert_eq!(
            s.tick(
                1_000 + 3 * HEADS_PACE_MS + STALL_PAUSE_MS,
                Some(head(3)),
                None
            ),
            None
        );
        // A new socket: fetched again.
        s.sync_link(
            Some(2),
            2,
            || LinkKind::Relay,
            || Some("https://s.test".into()),
        );
        assert_eq!(s.feed.moved_socket(), None);
        s.tick(
            1_000 + 4 * HEADS_PACE_MS + STALL_PAUSE_MS,
            Some(head(3)),
            None,
        );
        assert_eq!(
            fetched(s.receive(&heads(5), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
    }

    /// `heads` with the host's own mailbox head (host-work-v1 §11.5 rule 6).
    fn heads_with_mailbox(seq: u64, mailbox: Option<(&str, u64)>) -> String {
        heads_with_mailboxes(seq, mailbox, None)
    }

    /// `heads` with the host's own mailbox head and its native mailbox
    /// head (designs/offline-tasks.md §2.4).
    fn heads_with_mailboxes(
        seq: u64,
        mailbox: Option<(&str, u64)>,
        native: Option<(&str, u64)>,
    ) -> String {
        let head_of = |(id, head): (&str, u64)| atem_client::control::MailboxHead {
            mailbox_id: id.into(),
            head,
        };
        atem_client::control::HeadsWithMailbox {
            heads: Heads {
                feeds: Vec::new(),
                membership: head(seq),
            },
            mailbox: mailbox.map(head_of),
            native_mailbox: native.map(head_of),
        }
        .to_json()
        .unwrap()
        .to_string()
    }

    const NATIVE_MAILBOX: &str = "4c1b8a2e-7d3f-4e6a-9b5c-1d2e3f4a5b6c";

    /// designs/offline-tasks.md §2.4, §3.2: a host that announces
    /// `host.native_mail` reads a `heads` carrying its native mailbox head
    /// (the Station sends it on such a connection) as `heads`, the head
    /// announced to the native mailbox's client; host senders' mailbox is
    /// read as before beside it, and only with `host.senders`, each head
    /// for its own client. Without `host.native_mail` such a `heads` is
    /// refused, counted and dropped, as on main.
    #[test]
    fn heads_carry_the_native_mailbox_head_only_with_native_mail() {
        let native = Some((NATIVE_MAILBOX, 3));
        // Native mail alone (`[delegated]`).
        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        assert!(matches!(
            s.receive(&heads_with_mailboxes(5, None, native), None, None),
            Inbound::Heads(..)
        ));
        let announced = s.native.announced().unwrap();
        assert_eq!(
            (announced.mailbox_id.as_str(), announced.head),
            (NATIVE_MAILBOX, 3)
        );
        assert_eq!(s.native.kind(), MailboxKind::Native);
        assert!(matches!(
            s.receive(&heads_with_mailbox(5, None), None, None),
            Inbound::Heads(..)
        ));
        assert_eq!(s.native.announced(), None, "a heads naming none");
        assert_eq!(
            (s.dump()["heads"].clone(), s.dump()["unread"].clone()),
            (2.into(), 0.into())
        );
        // Host senders' mailbox head: still only with `host.senders`.
        assert_eq!(
            s.receive(
                &heads_with_mailboxes(5, Some((MAILBOX, 12)), native),
                None,
                None
            ),
            Inbound::Nothing
        );
        assert_eq!(s.dump()["unread"], 1);
        assert_eq!(s.mailbox.announced(), None);

        // Both: each read, host senders' mailbox announced.
        let mut s = Station::with_features(true, true);
        up(&mut s, 1);
        assert!(matches!(
            s.receive(
                &heads_with_mailboxes(5, Some((MAILBOX, 12)), native),
                None,
                None
            ),
            Inbound::Heads(..)
        ));
        let announced = s.mailbox.announced().unwrap();
        assert_eq!(
            (announced.mailbox_id.as_str(), announced.head),
            (MAILBOX, 12)
        );
        let announced = s.native.announced().unwrap();
        assert_eq!(
            (announced.mailbox_id.as_str(), announced.head),
            (NATIVE_MAILBOX, 3)
        );
        assert_eq!(s.dump()["unread"], 0);

        // Without `host.native_mail` (senders alone, or neither): refused.
        for mut s in [Station::with_features(true, false), Station::new()] {
            up(&mut s, 1);
            assert_eq!(
                s.receive(&heads_with_mailboxes(5, None, native), None, None),
                Inbound::Nothing
            );
            assert_eq!(s.dump()["unread"], 1);
            assert_eq!(s.dump()["heads"], 0);
        }
    }

    /// Unlock custody's answer (#234) has no client on a link where custody
    /// doesn't run (its gate off, or no list pinned): one is dropped and
    /// counted as a message the link doesn't read, whatever else the host
    /// runs; nothing else moves.
    #[test]
    fn a_custody_answer_is_dropped_unless_custody_runs() {
        let answer = r#"{"op":"custody_put_result","outcome":"head_unknown","request_id":"5d6c7b8a-9e0f-4a1b-8c2d-3e4f5a6b7c8d","type":"relay"}"#;
        let mut off = Station::new();
        off.set_custody(true);
        off.set_custody(false);
        for mut s in [Station::with_features(true, true), Station::new(), off] {
            up(&mut s, 1);
            assert_eq!(s.receive(answer, None, None), Inbound::Nothing);
            assert_eq!(s.dump()["unread"], 1);
            assert_eq!(s.dump()["heads"], 0);
            assert!(s.dump()["custody"].is_null());
        }
    }

    /// The custody plan's row 7(c): with custody running, the link's puts
    /// go once its `heads` came, and their answers reach the custody client
    /// (`Inbound::Custody`), matched by `request_id`. The link's identity
    /// change and the Station's suspension retire them (their late answers
    /// drained), a new link generation starts afresh.
    #[test]
    fn custody_puts_ride_the_station_link_when_custody_runs() {
        use crate::runtime::custody::puts::Answered;
        use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
        use atem_client::control::CustodyPutResult;
        use atem_client::custody::Outcome;
        let mut log = TestLog::genesis("acct-custody", &secret("station custody astation"));
        log.add_host("host-c", 1, &secret("station custody host"));
        let copy = log.custody_copy("host-c", 1, &secret("station custody host"), MAC, 1);
        let mut s = Station::new();
        s.set_custody(true);
        up(&mut s, 1);
        s.custody.put(&copy).unwrap();
        assert!(s.custody.outgoing().is_empty(), "no heads yet");
        assert!(matches!(
            s.receive(&heads(1), Some(head(1)), None),
            Inbound::Heads(..)
        ));
        let put = s.custody.outgoing().remove(0);
        let stored = String::from_utf8(put.object_bytes().to_vec()).unwrap();
        let result = CustodyPutResult::new(put.request_id.clone(), Outcome::Stored, Some(stored));
        let text = result.to_text().unwrap();
        assert_eq!(
            s.receive(&text, None, None),
            Inbound::Custody(Answered::Put {
                slot: atem_client::custody::Slot {
                    host_id: "host-c".into(),
                    device_id: MAC.into(),
                },
                put: put.clone(),
                result,
            })
        );
        assert_eq!(
            s.receive(&text, None, None),
            Inbound::Custody(Answered::Drained)
        );
        assert_eq!(s.dump()["unread"], 0);
        assert_eq!(s.dump()["custody"]["answered"], 1);
        // A suspension on the (routed) link retires the put; nothing more on
        // that socket, a `heads` there included.
        s.custody.put(&copy).unwrap();
        let put = s.custody.outgoing().remove(0);
        assert!(s.on_suspended(TEXT));
        s.receive(&heads(1), Some(head(1)), None);
        assert!(s.custody.outgoing().is_empty());
        let late = CustodyPutResult::new(
            put.request_id.clone(),
            Outcome::Unchanged,
            Some(String::from_utf8(put.object_bytes().to_vec()).unwrap()),
        );
        // Read on the suspended socket: nothing counts there.
        assert_eq!(
            s.receive(&late.to_text().unwrap(), None, None),
            Inbound::Nothing
        );
        // A new socket: afresh, after its `heads`; the retired put lapsed
        // to the driver, which seals it again (R32) and hands it in.
        s.sync_link(
            Some(2),
            2,
            || LinkKind::Routed,
            || Some("https://s.test".into()),
        );
        assert!(s.custody.outgoing().is_empty());
        assert_eq!(s.custody.take_lapsed().len(), 1);
        s.custody.put(&copy).unwrap();
        assert!(s.custody.outgoing().is_empty());
        s.receive(&heads(1), Some(head(1)), None);
        assert_eq!(s.custody.outgoing().len(), 1);
        // Custody stopping (its list unpinned): the client drops everything.
        s.set_custody(false);
        assert!(s.custody.outgoing().is_empty());
    }

    /// Custody turned on while the link is up (a list pinned on a host whose
    /// control feeds' link runs): its puts take that link, after its next
    /// `heads`.
    #[test]
    fn custody_turned_on_takes_the_live_link() {
        use crate::session_protocol::membership::r9log::{MAC, TestLog, secret};
        let mut log = TestLog::genesis("acct-custody", &secret("station custody astation"));
        log.add_host("host-c", 1, &secret("station custody host"));
        let copy = log.custody_copy("host-c", 1, &secret("station custody host"), MAC, 1);
        let mut s = Station::new();
        up(&mut s, 1);
        s.set_custody(true);
        s.custody.put(&copy).unwrap();
        assert!(
            s.custody.outgoing().is_empty(),
            "the link's next heads first"
        );
        s.receive(&heads(1), Some(head(1)), None);
        assert_eq!(s.custody.outgoing().len(), 1);
    }

    /// The custody plan's row 7(c): a Station link that runs for custody
    /// alone (the control feeds off) reads its `heads` and fetches the
    /// device list as with them, but takes no feed message: a page, a
    /// `control_sync_refused` or a `control_ack_refused` (none it asked for)
    /// is ignored, counted, no gate or refusal moved, no line written.
    #[test]
    fn without_the_feeds_the_link_reads_no_feed_message() {
        let mut s = Station::new();
        s.set_feeds(false);
        s.set_custody(true);
        up(&mut s, 1);
        assert_eq!(
            fetched(s.receive(&heads(5), Some(head(3)), None)),
            Some(MembershipFetch { after: 3 })
        );
        let page = r#"{"type":"relay","op":"control_sync_result","request_id":"87b0db11-7508-437c-82de-658f0edace06","origin":"https://s.test","feed_id":"6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b","after":0,"head":0,"station_time":1793620940000,"records":[]}"#;
        assert_eq!(s.receive(page, Some(head(3)), None), Inbound::Nothing);
        assert_eq!(
            s.receive(
                "{\"type\":\"relay\",\"op\":\"control_sync_result\",",
                Some(head(3)),
                None
            ),
            Inbound::Nothing,
            "nor one the reader refuses"
        );
        for call in [RefusedCall::ControlSync, RefusedCall::ControlAck] {
            assert_eq!(
                s.receive(&refused(call), Some(head(3)), None),
                Inbound::Nothing
            );
        }
        assert_eq!(s.dump()["ignored"], 4);
        assert_eq!(s.dump()["refusals"]["control_sync"], 0);
        assert_eq!(s.dump()["refusals"]["control_ack"], 0);
        assert_eq!(s.dump()["unread"], 0);
        // The device list's own refusal still counts: the fetch runs.
        s.receive(&refused(RefusedCall::MembershipFetch), Some(head(3)), None);
        assert_eq!(s.dump()["refusals"]["membership_fetch"], 1);
        assert!(s.dump()["fetch"]["in_flight"].is_null());
    }

    const MAILBOX: &str = "9d2f6c1e-3b4a-4c5d-8e6f-7a8b9c0d1e2f";
    /// A mailbox neither of the host's clients names.
    const OTHER_MAILBOX: &str = "3e9fd05f-183e-4b70-be0e-3ffa66120f48";

    /// The route on the link's socket: `announced` announcements, each after
    /// a challenge and a proof of its own (at least one of each), none
    /// since the latest.
    fn contact(announced: u64) -> RouteContact {
        RouteContact {
            station_seen: true,
            proofs: announced.max(1),
            retirements: announced.max(1),
            announced,
            announced_proof: announced,
            announced_retirements: announced,
        }
    }

    /// The pass's clocks at `mono` ms (no boot-time counter).
    fn at(mono: u64) -> Clocks {
        Clocks {
            mono_ms: mono,
            boot_ms: None,
        }
    }

    /// designs/offline-tasks.md §3.7 (and the gate's ruling): a native
    /// mailbox counts as not announced only with no Station on the link, or
    /// once the live link's `heads`, read after this host's announcement on
    /// its socket, tell none: the second such `heads` (the first may have
    /// crossed the announcement), or one carrying host senders' mailbox
    /// (the same announcement taken). Everything else is not known yet,
    /// never "none": before the first `heads` on a link generation, `heads`
    /// with no announcement of this host's on the socket, the first after
    /// one, and the first after a dropped native mailbox (rule (b) again
    /// from the drop: the second tells, so a drop never holds natives for
    /// good). A new announcement starts the count again; a new link
    /// generation on the same socket waits for its own `heads`; a new
    /// socket starts afresh.
    #[test]
    fn the_native_mailbox_is_not_announced_only_when_the_host_can_tell() {
        let native = Some((NATIVE_MAILBOX, 3));
        // A routed link: a Station from the start.
        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_HEADS));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_UNANNOUNCED));
        s.on_route(contact(1));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        s.receive(&heads(5), None, None);
        assert_eq!(
            s.native_known(),
            NativeKnown::Unknown(NATIVE_AWAITING),
            "the first may have crossed it"
        );
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        // A new generation on the same socket: its own heads first.
        up(&mut s, 2);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_HEADS));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        // Announced: whatever came before.
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        assert_eq!(s.native_known(), NativeKnown::Announced);
        // Dropped: not known at the drop, none at the next `heads` without
        // it (never held for good).
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_DROPPED));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        // Announced again, dropped, then this host's next announcement: the
        // count starts again from it.
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        s.receive(&heads(5), None, None);
        s.on_route(contact(2));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        assert_eq!(s.native_known(), NativeKnown::Announced);
        // The link down, the channel layer down too: no Station link at all.
        s.sync_link(None, 0, || LinkKind::Routed, || None);
        assert_eq!(s.native_known(), NativeKnown::NoStation);
        // A new socket starts afresh.
        s.sync_link(
            Some(3),
            2,
            || LinkKind::Routed,
            || Some("https://s.test".into()),
        );
        s.on_route(contact(1));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_HEADS));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));

        // With host senders: their mailbox in the same heads tells, and a
        // drop with it beside tells at once too.
        let mut s = Station::with_features(true, true);
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 1)), None),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 1)), native),
            None,
            None,
        );
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 1)), None),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
    }

    /// The review's C1: with no Station link while the channel layer is up
    /// (Astation authenticating the link again over its open socket, its
    /// channels served), the Station is still there: not known, never "no
    /// Station". Only with the channel layer down too is there none. The
    /// link back on the same socket reads its own `heads` again.
    #[test]
    fn re_authentication_never_reads_as_no_station() {
        let mut s = Station::with_features(false, true);
        s.on_channels(true);
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        // Astation authenticates the link again: no Station link, channels
        // up.
        s.sync_link(None, 1, || LinkKind::Relay, || None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_REAUTH));
        // Back on the same socket: its heads first.
        s.sync_link(
            Some(2),
            1,
            || LinkKind::Relay,
            || Some("https://s.test".into()),
        );
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_HEADS));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        // The same on the local link, whose socket showed a Station.
        let mut s = Station::with_features(false, true);
        s.on_channels(true);
        s.on_clocks(at(1_000));
        s.sync_link(
            Some(1),
            1,
            || LinkKind::Local,
            || Some("https://s.test".into()),
        );
        s.on_route(contact(1));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        s.sync_link(None, 1, || LinkKind::Local, || None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_REAUTH));
        // Far past the local grace: the socket showed a Station, so its own
        // heads first, never "no Station".
        s.on_clocks(at(1_000 + 10 * NO_STATION_SIGN_MS));
        s.sync_link(
            Some(2),
            1,
            || LinkKind::Local,
            || Some("https://s.test".into()),
        );
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_HEADS));
        // The channel layer down too: none.
        s.sync_link(None, 1, || LinkKind::Local, || None);
        s.on_channels(false);
        assert_eq!(s.native_known(), NativeKnown::NoStation);
    }

    /// The re-review's R1: a fresh proof retires the socket's announcement
    /// (host-work-v1 §11.5 rule 6), so the `heads` after it lack the native
    /// mailbox though the Station still holds it: never read as the Station
    /// dropping it (rule (b) from a drop), whatever was told before, until
    /// this host's next announcement; a verdict that comes late or never
    /// (no announcement follows) keeps it so. A suspension on Astation's
    /// local link (which stays) retires it the same way. Rule (b) from a
    /// drop applies only with no proof or retirement since the latest
    /// announcement.
    #[test]
    fn a_fresh_proof_or_a_suspension_retires_the_announcement() {
        let native = Some((NATIVE_MAILBOX, 3));
        let retired = RouteContact {
            proofs: 2,
            ..contact(1)
        };
        // Announced and carried, then a fresh proof: two `heads` without the
        // native mailbox stay not known (the old rule read them as a drop,
        // then "none").
        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        assert_eq!(s.native_known(), NativeKnown::Announced);
        s.on_route(retired);
        // F1: at once, before any `heads` after it: the head read before
        // the proof no longer opens.
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        for _ in 0..3 {
            s.receive(&heads(5), None, None);
            assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        }
        // The fresh proof's announcement: counted from it, rule (b) again;
        // the native mailbox announced before it isn't "announced" until a
        // `heads` after it carries it (F1).
        s.on_route(contact(2));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        // A "none" told before the proof is overridden by it too.
        s.on_route(RouteContact {
            proofs: 3,
            ..contact(2)
        });
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        // Host senders' mailbox in the `heads` says nothing of this host's
        // newer announcement either.
        let mut s = Station::with_features(true, true);
        up(&mut s, 1);
        s.on_route(retired);
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 1)), None),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        // F2: a fresh challenge the host didn't answer (too early, ignored,
        // another room's) retires it too, as the Station does at it.
        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        assert_eq!(s.native_known(), NativeKnown::Announced);
        s.on_route(RouteContact {
            retirements: 2,
            ..contact(1)
        });
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        // F3: a suspension on the local link, read by the App after an
        // announcement the bridge's last copy didn't have yet (both in one
        // App read): the live contact, its retirement after that
        // announcement, keeps it retired, whatever the stale copy said.
        let mut s = Station::with_features(false, true);
        s.sync_link(
            Some(1),
            1,
            || LinkKind::Local,
            || Some("https://s.test".into()),
        );
        s.on_route(contact(1));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        assert!(s.on_suspended(TEXT));
        s.on_route(RouteContact {
            retirements: 3,
            ..contact(2)
        });
        // Its hold ends with the link generation (here); still retired.
        s.sync_link(
            Some(2),
            1,
            || LinkKind::Local,
            || Some("https://s.test".into()),
        );
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        s.on_route(contact(3));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
    }

    /// The re-review's F4: a `heads` is judged by the route counts it was
    /// read under (its stamp), never by the counts at the pass that judges
    /// it. A store `heads` sent while a fresh proof is verified (the
    /// announcement retired), then the proof's ok, this host's next
    /// announcement and the Station's association `heads`, all read before
    /// one pass: only the association `heads` is after the announcement,
    /// so the native mailbox isn't known yet (rule (b)'s first `heads`),
    /// never "none". A `heads` carrying the native mailbox read before the
    /// retirement says nothing after the next announcement either.
    #[test]
    fn a_heads_is_judged_by_the_route_counts_it_was_read_under() {
        let native = Some((NATIVE_MAILBOX, 3));
        // Retired by the fresh challenge and its proof, A1 still the latest.
        let retired = RouteContact {
            proofs: 2,
            retirements: 2,
            ..contact(1)
        };
        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive_stamped(
            &heads_with_mailboxes(5, None, native),
            Some(contact(1)),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::Announced);
        // The pass after: the route reads A2 (the ok and the announcement
        // counted), then the store `heads` X read while retired, then the
        // association `heads` Y read after A2, neither with the native
        // mailbox.
        s.on_route(contact(2));
        s.receive_stamped(&heads(5), Some(retired), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        s.receive_stamped(&heads(5), Some(contact(2)), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        // The Station's `heads` once it took A2: told.
        s.receive_stamped(
            &heads_with_mailboxes(5, None, native),
            Some(contact(2)),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::Announced);
        // A `heads` read at A1, before the retirement, judged in a pass
        // that already counted A2: nothing told, carried or not.
        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        s.on_route(contact(2));
        s.receive_stamped(
            &heads_with_mailboxes(5, None, native),
            Some(contact(1)),
            None,
            None,
        );
        s.receive_stamped(&heads(5), Some(contact(1)), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        // Host senders' mailbox in a `heads` read while retired says
        // nothing of the next announcement taken either.
        let mut s = Station::with_features(true, true);
        up(&mut s, 1);
        s.on_route(contact(2));
        s.receive_stamped(
            &heads_with_mailboxes(5, Some((MAILBOX, 1)), None),
            Some(retired),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_AWAITING));
        // Read at A2 (no stamp: read as now, the tests that drive the link
        // by hand): told, as before.
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 1)), None),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
    }

    /// The re-review's F5 (F1's order): a `heads` carrying the native
    /// mailbox on a socket where this host announced nothing tells nothing
    /// (the Station sends it only on a connection that announced it: this
    /// one's is unknown to the host), so the native mailbox isn't known,
    /// however many such `heads` come; never "announced".
    #[test]
    fn a_native_mailbox_on_a_socket_with_no_announcement_is_not_known() {
        let native = Some((NATIVE_MAILBOX, 3));
        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        for _ in 0..2 {
            assert!(matches!(
                s.receive(&heads_with_mailboxes(5, None, native), None, None),
                Inbound::Heads(..)
            ));
            // The head reaches the native mailbox's client all the same.
            assert!(s.native.announced().is_some());
            assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_UNANNOUNCED));
        }
        // A proof with no announcement after it: still none on the socket.
        s.on_route(RouteContact {
            station_seen: true,
            proofs: 1,
            retirements: 1,
            ..RouteContact::default()
        });
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_UNANNOUNCED));
    }

    /// The review's I1: on a fresh local link (a connect, or Astation
    /// authenticating it again) with no sign of a Station on its socket,
    /// the native mailbox isn't known for its first [`NO_STATION_SIGN_MS`]
    /// (on the monotonic clock alone: a suspend doesn't count, R2), then
    /// there is no Station behind it (VII.A test 20); any sign of one (its
    /// challenge or verdict, a proof, an announcement, a message) makes it
    /// a Station's link, read from its `heads`. Without the pass's clocks,
    /// never "no Station".
    #[test]
    fn a_fresh_local_link_waits_for_a_sign_of_a_station() {
        let local = |s: &mut Station, link_gen: u64, socket: u64| {
            s.sync_link(
                Some(link_gen),
                socket,
                || LinkKind::Local,
                || Some("https://s.test".into()),
            )
        };
        // No Station behind it.
        let mut s = Station::with_features(false, true);
        s.on_channels(true);
        local(&mut s, 1, 1);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_SIGN));
        s.on_clocks(at(5_000));
        s.on_route(RouteContact::default());
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_SIGN));
        s.on_clocks(at(5_000 + NO_STATION_SIGN_MS - 1));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_SIGN));
        s.on_clocks(at(5_000 + NO_STATION_SIGN_MS));
        assert_eq!(s.native_known(), NativeKnown::NoStation);
        // A fresh authentication of it: the grace again, from then.
        local(&mut s, 2, 1);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_SIGN));
        s.on_clocks(at(5_000 + 2 * NO_STATION_SIGN_MS));
        assert_eq!(s.native_known(), NativeKnown::NoStation);
        // A suspend doesn't count (R2): the boot-time counter moved on, the
        // monotonic clock didn't, so the grace goes on.
        let mut s = Station::with_features(false, true);
        s.on_clocks(Clocks {
            mono_ms: 0,
            boot_ms: Some(0),
        });
        local(&mut s, 1, 1);
        s.on_clocks(Clocks {
            mono_ms: 1,
            boot_ms: Some(10 * NO_STATION_SIGN_MS),
        });
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_SIGN));
        s.on_clocks(Clocks {
            mono_ms: NO_STATION_SIGN_MS,
            boot_ms: Some(11 * NO_STATION_SIGN_MS),
        });
        assert_eq!(s.native_known(), NativeKnown::NoStation);
        // Each sign of a Station on the socket, before the grace ends.
        for (sign, contact) in [
            (
                "a challenge or verdict",
                RouteContact {
                    station_seen: true,
                    ..RouteContact::default()
                },
            ),
            (
                "a proof",
                RouteContact {
                    proofs: 1,
                    ..RouteContact::default()
                },
            ),
            ("an announcement", contact(1)),
        ] {
            let mut s = Station::with_features(false, true);
            s.on_clocks(at(0));
            local(&mut s, 1, 1);
            s.on_route(contact);
            s.on_clocks(at(10 * NO_STATION_SIGN_MS));
            assert_eq!(
                s.native_known(),
                NativeKnown::Unknown(NATIVE_NO_HEADS),
                "{sign}"
            );
        }
        let mut s = Station::with_features(false, true);
        s.on_clocks(at(0));
        local(&mut s, 1, 1);
        s.receive(&heads(5), None, None);
        s.on_clocks(at(1_000));
        assert_eq!(
            s.native_known(),
            NativeKnown::Unknown(NATIVE_UNANNOUNCED),
            "a message"
        );
    }

    /// The review's M3: the native mailbox's reading needs a `heads` within
    /// 60 s on the live link, as the feed part does (a native behind its
    /// caught-up channel bypasses the feed part); the next `heads` reads it
    /// again.
    #[test]
    fn no_heads_for_60_s_leaves_the_native_mailbox_unknown() {
        let native = Some((NATIVE_MAILBOX, 3));
        let mut s = Station::with_features(false, true);
        s.on_clocks(at(0));
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        assert_eq!(s.native_known(), NativeKnown::Announced);
        s.on_clocks(at(super::super::sync::NO_HEADS_MS - 1));
        assert_eq!(s.native_known(), NativeKnown::Announced);
        s.on_clocks(at(super::super::sync::NO_HEADS_MS));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_HEADS_LATE));
        s.receive(&heads_with_mailboxes(5, None, native), None, None);
        assert_eq!(s.native_known(), NativeKnown::Announced);
        // None announced, the same.
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        s.on_clocks(at(3 * super::super::sync::NO_HEADS_MS));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_HEADS_LATE));
    }

    /// The gate's ruling (row 5's re-review): an identity change on the
    /// live link and a suspension (a relay socket's, or a local link's
    /// until its feed is read again: here, until its generation ends) leave
    /// the native mailbox not known, whatever was told before; a new socket
    /// (or, on the local link, generation) reads it again.
    #[test]
    fn an_identity_change_or_a_suspension_leaves_the_native_mailbox_unknown() {
        let mut s = Station::with_features(false, true);
        s.on_identity(identity(1));
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        s.on_identity(identity(2));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_MOVED));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_MOVED));

        let mut s = Station::with_features(false, true);
        up(&mut s, 1);
        s.on_route(contact(1));
        s.receive(
            &heads_with_mailboxes(5, None, Some((NATIVE_MAILBOX, 3))),
            None,
            None,
        );
        assert_eq!(s.native_known(), NativeKnown::Announced);
        assert!(s.on_suspended(TEXT));
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_SUSPENDED));
        s.sync_link(
            Some(2),
            2,
            || LinkKind::Routed,
            || Some("https://s.test".into()),
        );
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_NO_HEADS));

        let mut s = Station::with_features(false, true);
        s.sync_link(
            Some(1),
            1,
            || LinkKind::Local,
            || Some("https://s.test".into()),
        );
        s.on_route(contact(1));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
        assert!(s.on_suspended(TEXT));
        // The App counted the notice as a retirement in the route's cell
        // (F3).
        s.on_route(RouteContact {
            retirements: 2,
            ..contact(1)
        });
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_SUSPENDED));
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_SUSPENDED));
        s.sync_link(
            Some(2),
            1,
            || LinkKind::Local,
            || Some("https://s.test".into()),
        );
        s.receive(&heads(5), None, None);
        // The suspension retired the announcement (R1): this host's next
        // tells again.
        assert_eq!(s.native_known(), NativeKnown::Unknown(NATIVE_RETIRED));
        s.on_route(contact(2));
        s.receive(&heads(5), None, None);
        s.receive(&heads(5), None, None);
        assert_eq!(s.native_known(), NativeKnown::NotAnnounced);
    }

    /// host-work-v1 §11.5 rule 6: with `host.senders` on, `heads` is read
    /// with its optional mailbox head and the host records its own
    /// mailbox's `{mailbox_id, head}`; a `heads` without one announces
    /// none. Off (as on main), a `heads` naming a mailbox is refused by the
    /// strict reader, counted and dropped, and one without it reads as
    /// before.
    #[test]
    fn heads_carry_the_mailbox_head_only_with_host_senders() {
        let mut s = Station::with_features(true, false);
        up(&mut s, 1);
        assert!(matches!(
            s.receive(&heads_with_mailbox(5, Some((MAILBOX, 12))), None, None),
            Inbound::Heads(..)
        ));
        let announced = s.mailbox.announced().unwrap();
        assert_eq!(
            (announced.mailbox_id.as_str(), announced.head),
            (MAILBOX, 12)
        );
        assert!(matches!(
            s.receive(&heads_with_mailbox(5, None), None, None),
            Inbound::Heads(..)
        ));
        assert_eq!(s.mailbox.announced(), None);
        assert_eq!(s.dump()["unread"], 0);

        // Off: exactly main.
        let mut s = Station::new();
        up(&mut s, 1);
        assert_eq!(
            s.receive(&heads_with_mailbox(5, Some((MAILBOX, 12))), None, None),
            Inbound::Nothing
        );
        assert_eq!(s.dump()["unread"], 1);
        assert_eq!(s.mailbox.announced(), None);
        assert!(matches!(
            s.receive(&heads_with_mailbox(5, None), None, None),
            Inbound::Heads(..)
        ));
        assert_eq!(s.dump()["heads"], 1);
    }

    /// host-work-v1 §11.5: while a mailbox of the host's own runs
    /// (`host.senders`, or `host.native_mail` alone:
    /// designs/offline-tasks.md §3.2), the mailbox messages go to its
    /// client, read strictly; a `mailbox_sync_result` the reader refuses is
    /// still a page (a Station fault, for the client); any other the reader
    /// refuses is counted and dropped. With neither (as on main), every
    /// mailbox message is one the reader refuses.
    #[test]
    fn mailbox_messages_reach_their_client_only_with_a_mailbox() {
        use atem_client::host_mail::mailbox::{
            MailboxDoneResult, MailboxSyncResult, MailboxToHost,
        };
        let page = MailboxSyncResult {
            request_id: "55aa5bab-e253-4b6c-a83f-c86e6b028aa1".into(),
            mailbox_id: MAILBOX.into(),
            after: 0,
            head: 0,
            through: 0,
            objects: Vec::new(),
        };
        let wire = page.to_json().unwrap().to_string();
        let done = MailboxDoneResult {
            request_id: "55aa5bab-e253-4b6c-a83f-c86e6b028aa1".into(),
            mailbox_id: MAILBOX.into(),
            position: 1,
        }
        .to_json()
        .unwrap()
        .to_string();
        let not_strict = wire.replacen(r#""head":0"#, r#""head":0.5"#, 1);
        let extra = done.replacen('{', r#"{"extra":1,"#, 1);
        // With host senders' alone, or the native mailbox's alone
        // (`[delegated]`), each message is that client's.
        for (senders, native_mail, to) in
            [(true, false, MailTo::Host), (false, true, MailTo::Native)]
        {
            let mut s = Station::with_features(senders, native_mail);
            up(&mut s, 1);
            assert_eq!(
                s.receive(&wire, None, None),
                Inbound::Mailbox(to, Ok(MailboxToHost::SyncResult(page.clone())))
            );
            assert!(matches!(
                s.receive(&done, None, None),
                Inbound::Mailbox(t, Ok(MailboxToHost::DoneResult(_))) if t == to
            ));
            assert_eq!(
                s.receive(&not_strict, None, None),
                Inbound::Mailbox(to, Err(RelayError::NotStrict))
            );
            assert_eq!(s.receive(&extra, None, None), Inbound::Nothing);
            assert_eq!(s.dump()["unread"], 1);
        }

        let mut s = Station::new();
        up(&mut s, 1);
        for bytes in [&wire, &done, &not_strict] {
            assert_eq!(s.receive(bytes, None, None), Inbound::Nothing);
        }
        assert_eq!(s.dump()["unread"], 3);
    }

    /// [`MailTo`]'s refusals with both mailboxes on one link: a
    /// `mailbox_sync_refused` or `mailbox_done_refused` goes to the client
    /// with a call of its kind live on the link (handed to it, unanswered),
    /// to both when both have one, and to both when neither has (fail
    /// closed); a call built and not yet handed to the link isn't live.
    #[test]
    fn refusals_go_to_the_clients_with_a_live_call() {
        use crate::runtime::delegated::mailbox::Observed;
        use atem_client::host_mail::mailbox::{MailboxCallRefused, MailboxRefusedCall};
        let observed = |owed: bool| Observed {
            identity: identity(1),
            cursor: Some(("x".into(), 0)),
            inbox: 0,
            owed: if owed { vec![1] } else { vec![] },
            owed_count: u64::from(owed),
            skipped: false,
            skipped_inbox: false,
            read_to: 0,
            waiting_for_room: 0,
            rewind_due: false,
            skip_expires: None,
            undecided: Default::default(),
        };
        let never_read = || Observed {
            cursor: None,
            ..observed(false)
        };
        let with_cursor = |mailbox: &str, owed: bool| Observed {
            cursor: Some((mailbox.to_string(), 0)),
            ..observed(owed)
        };
        let refusal = |call, mailbox_id: Option<&str>| {
            MailboxCallRefused {
                call,
                code: RefusalCode::Forbidden,
                mailbox_id: mailbox_id.map(str::to_owned),
            }
            .to_json()
            .unwrap()
            .to_string()
        };
        let to_echo = |s: &mut Station, call, echo: Option<&str>| match s.receive(
            &refusal(call, echo),
            None,
            None,
        ) {
            Inbound::Mailbox(to, _) => to,
            other => panic!("not a mailbox message: {other:?}"),
        };
        let to = |s: &mut Station, call| to_echo(s, call, None);
        let sync = MailboxRefusedCall::Sync;
        let done = MailboxRefusedCall::Done;
        let fresh = || {
            let mut s = Station::with_features(true, true);
            s.on_identity(identity(1));
            up(&mut s, 1);
            s
        };
        // Neither has a call live: both.
        let mut s = fresh();
        assert_eq!(to(&mut s, sync), MailTo::Both);
        assert_eq!(to(&mut s, done), MailTo::Both);
        // The native mailbox's done alone live: a done refusal is its own;
        // a sync refusal (no sync live) both.
        let mut s = fresh();
        s.mailbox.observe(Some(with_cursor(MAILBOX, false)));
        s.native.observe(Some(with_cursor(NATIVE_MAILBOX, true)));
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 0)), Some((NATIVE_MAILBOX, 1))),
            None,
            None,
        );
        assert_eq!(s.native.take_outgoing().dones.len(), 1);
        assert!(s.mailbox.take_outgoing().dones.is_empty());
        assert_eq!(to(&mut s, done), MailTo::Native);
        // Host senders' sync alone live (handed to the link): its own; a
        // native sync built but not handed to the link isn't live.
        let mut s = fresh();
        for c in [&mut s.mailbox, &mut s.native] {
            c.observe(Some(never_read()));
            c.tick(10_000);
        }
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 2)), Some((NATIVE_MAILBOX, 2))),
            None,
            None,
        );
        assert_eq!(s.mailbox.take_outgoing().sync.len(), 1);
        assert!(!s.native.live_dones() && !s.native.live_sync());
        assert_eq!(to(&mut s, sync), MailTo::Host);
        // Both live: both.
        assert_eq!(s.native.take_outgoing().sync.len(), 1);
        let mut s2 = fresh();
        for c in [&mut s2.mailbox, &mut s2.native] {
            c.observe(Some(never_read()));
            c.tick(10_000);
        }
        s2.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 2)), Some((NATIVE_MAILBOX, 2))),
            None,
            None,
        );
        s2.mailbox.take_outgoing();
        s2.native.take_outgoing();
        assert_eq!(to(&mut s2, sync), MailTo::Both);

        // Atem's proposal 1, agreed by Astation (#120 7808168877): a
        // refusal echoing the refused call's `mailbox_id` goes to the
        // client whose mailbox it names, both syncs live or none; one
        // echoing a mailbox neither names falls back to the live calls.
        for call in [sync, done] {
            assert_eq!(to_echo(&mut s2, call, Some(NATIVE_MAILBOX)), MailTo::Native);
            assert_eq!(to_echo(&mut s2, call, Some(MAILBOX)), MailTo::Host);
        }
        assert_eq!(to_echo(&mut s2, sync, Some(OTHER_MAILBOX)), MailTo::Both);
        let mut s = fresh();
        s.mailbox.observe(Some(with_cursor(MAILBOX, false)));
        s.native.observe(Some(with_cursor(NATIVE_MAILBOX, false)));
        assert_eq!(to_echo(&mut s, done, Some(MAILBOX)), MailTo::Host);
        assert_eq!(to_echo(&mut s, sync, Some(NATIVE_MAILBOX)), MailTo::Native);
        assert_eq!(to_echo(&mut s, done, Some(OTHER_MAILBOX)), MailTo::Both);
    }

    /// designs/offline-tasks.md §3.2 ([`MailTo`]): with both mailboxes on
    /// one link, a page goes to the client that asked its `request_id`
    /// (live or retired), else to the one whose mailbox its `mailbox_id`
    /// names, else (and a refused page whose ids can't be read) to both;
    /// a done's answer to the client that sent it; a refusal with both
    /// clients' calls of its kind live to both; a put's answer to host
    /// senders'. Each client's sync is its own.
    #[test]
    fn both_mailboxes_route_each_message_to_its_client() {
        use crate::runtime::delegated::mailbox::Observed;
        use atem_client::host_mail::mailbox::{
            MailboxCallRefused, MailboxDoneResult, MailboxRefusedCall, MailboxStored,
            MailboxSyncResult, MailboxToHost,
        };
        let observed = |cursor: Option<(&str, u64)>| Observed {
            identity: identity(1),
            cursor: cursor.map(|(id, at)| (id.to_string(), at)),
            inbox: 0,
            owed: cursor.map(|_| vec![1]).unwrap_or_default(),
            owed_count: u64::from(cursor.is_some()),
            skipped: false,
            skipped_inbox: false,
            read_to: cursor.map_or(0, |(_, at)| at),
            waiting_for_room: 0,
            rewind_due: false,
            skip_expires: None,
            undecided: Default::default(),
        };
        let mut s = Station::with_features(true, true);
        s.on_identity(identity(1));
        up(&mut s, 1);
        s.mailbox.observe(Some(observed(None)));
        s.native.observe(Some(observed(None)));
        s.mailbox.tick(10_000);
        s.native.tick(10_000);
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 2)), Some((NATIVE_MAILBOX, 3))),
            None,
            None,
        );
        // Each client asks its own mailbox, with its own id.
        let host_sync = s.mailbox.take_outgoing().sync.remove(0);
        let native_sync = s.native.take_outgoing().sync.remove(0);
        assert_eq!(host_sync.mailbox_id, MAILBOX);
        assert_eq!(native_sync.mailbox_id, NATIVE_MAILBOX);
        assert_ne!(host_sync.request_id, native_sync.request_id);
        let page = |call: &atem_client::host_mail::mailbox::MailboxSync, head| MailboxSyncResult {
            request_id: call.request_id.clone(),
            mailbox_id: call.mailbox_id.clone(),
            after: 0,
            head,
            through: head,
            objects: Vec::new(),
        };
        let wire = |p: &MailboxSyncResult| p.to_json().unwrap().to_string();
        let to = |s: &mut Station, text: &str| match s.receive(text, None, None) {
            Inbound::Mailbox(to, _) => to,
            other => panic!("not a mailbox message: {other:?}"),
        };
        assert_eq!(to(&mut s, &wire(&page(&native_sync, 3))), MailTo::Native);
        assert_eq!(to(&mut s, &wire(&page(&host_sync, 2))), MailTo::Host);
        // An id neither asked: by its mailbox, else both.
        let mut stranger = page(&native_sync, 3);
        stranger.request_id = "b06daa5d-9f48-4512-8a98-c6d98b159d8e".into();
        assert_eq!(to(&mut s, &wire(&stranger)), MailTo::Native);
        stranger.mailbox_id = MAILBOX.into();
        assert_eq!(to(&mut s, &wire(&stranger)), MailTo::Host);
        stranger.mailbox_id = "0f0e0d0c-0b0a-4908-8706-050403020100".into();
        assert_eq!(to(&mut s, &wire(&stranger)), MailTo::Both);
        // A page the reader refuses: its ids read leniently, else both.
        let refused_page = wire(&page(&native_sync, 3)).replacen(r#""head":3"#, r#""head":3.5"#, 1);
        assert_eq!(to(&mut s, &refused_page), MailTo::Native);
        assert_eq!(
            to(
                &mut s,
                r#"{"type":"relay","op":"mailbox_sync_result","mailbox_id":"\ud800"}"#
            ),
            MailTo::Both
        );
        // A retired call's page is still its client's (drained there).
        s.native.on_page(Ok(page(&native_sync, 3)));
        assert!(s.native.asked_sync(&native_sync.request_id));
        assert_eq!(to(&mut s, &wire(&page(&native_sync, 3))), MailTo::Native);
        // Dones: each client's own, by `request_id`.
        let mut s = Station::with_features(true, true);
        s.on_identity(identity(1));
        up(&mut s, 1);
        s.mailbox.observe(Some(observed(Some((MAILBOX, 1)))));
        s.native.observe(Some(observed(Some((NATIVE_MAILBOX, 1)))));
        s.receive(
            &heads_with_mailboxes(5, Some((MAILBOX, 1)), Some((NATIVE_MAILBOX, 1))),
            None,
            None,
        );
        let host_done = s.mailbox.take_outgoing().dones.remove(0);
        let native_done = s.native.take_outgoing().dones.remove(0);
        let answer = |d: &atem_client::host_mail::mailbox::MailboxDone| {
            MailboxDoneResult {
                request_id: d.request_id.clone(),
                mailbox_id: d.mailbox_id.clone(),
                position: d.position,
            }
            .to_json()
            .unwrap()
            .to_string()
        };
        assert_eq!(to(&mut s, &answer(&native_done)), MailTo::Native);
        assert_eq!(to(&mut s, &answer(&host_done)), MailTo::Host);
        // Refusals, each client's done live: both. A put's answer: host
        // senders'.
        for call in [MailboxRefusedCall::Sync, MailboxRefusedCall::Done] {
            let refusal = MailboxCallRefused {
                call,
                code: atem_client::control::RefusalCode::Forbidden,
                mailbox_id: None,
            }
            .to_json()
            .unwrap()
            .to_string();
            assert_eq!(to(&mut s, &refusal), MailTo::Both);
        }
        let stored = MailboxStored {
            request_id: "55aa5bab-e253-4b6c-a83f-c86e6b028aa1".into(),
            id: "6f1c2a4e-3b7d-4e8a-9c01-2d5f7a9b3c4e".into(),
        };
        assert!(matches!(
            s.receive(&stored.to_json().unwrap().to_string(), None, None),
            Inbound::Mailbox(MailTo::Host, Ok(MailboxToHost::Stored(_)))
        ));
    }

    /// host-work-v1 §11.5 rule 8, "An identity change": the host's
    /// identity changing on the live link retires its mailbox calls too
    /// (the live sync's page is drained) and nothing more is synced on
    /// that socket; a link on a new socket syncs again. The native
    /// mailbox's client the same (designs/offline-tasks.md §3.2).
    #[test]
    fn an_identity_change_retires_the_mailbox_calls() {
        use crate::runtime::delegated::mailbox::{Observed, PageCheck};
        let mut s = Station::with_features(true, true);
        s.on_identity(identity(1));
        up(&mut s, 1);
        let observed = |generation| Observed {
            identity: identity(generation),
            cursor: None,
            inbox: 0,
            owed: Vec::new(),
            owed_count: 0,
            skipped: false,
            skipped_inbox: false,
            read_to: 0,
            waiting_for_room: 0,
            rewind_due: false,
            skip_expires: None,
            undecided: Default::default(),
        };
        let heads = heads_with_mailboxes(5, Some((MAILBOX, 2)), Some((NATIVE_MAILBOX, 2)));
        for c in [&mut s.mailbox, &mut s.native] {
            c.observe(Some(observed(1)));
            c.tick(10_000);
        }
        s.receive(&heads, None, None);
        let call = s.mailbox.take_outgoing().sync.remove(0);
        let native_call = s.native.take_outgoing().sync.remove(0);
        s.on_identity(identity(2));
        for (c, call) in [(&mut s.mailbox, call), (&mut s.native, native_call)] {
            c.observe(Some(observed(2)));
            let page = atem_client::host_mail::mailbox::MailboxSyncResult {
                request_id: call.request_id,
                mailbox_id: call.mailbox_id,
                after: 0,
                head: 2,
                through: 2,
                objects: Vec::new(),
            };
            assert_eq!(c.on_page(Ok(page)), PageCheck::Drained);
            c.tick(20_000);
        }
        s.receive(&heads, None, None);
        assert!(s.mailbox.take_outgoing().sync.is_empty(), "that socket");
        assert!(s.native.take_outgoing().sync.is_empty(), "that socket");
        s.sync_link(
            Some(2),
            2,
            || LinkKind::Relay,
            || Some("https://s.test".into()),
        );
        s.mailbox.tick(30_000);
        s.native.tick(30_000);
        s.receive(&heads, None, None);
        assert_eq!(s.mailbox.take_outgoing().sync.len(), 1, "a new socket");
        assert_eq!(s.native.take_outgoing().sync.len(), 1, "a new socket");
    }

    /// Without a device list nothing is fetched; a result is carried only
    /// for the fetch asked; what the reader refuses is counted, dropped.
    #[test]
    fn messages_are_read_strictly() {
        let mut s = Station::new();
        up(&mut s, 1);
        assert_eq!(fetched(s.receive(&heads(5), None, None)), None);
        assert_eq!(s.dump()["heads"], 1);
        let result = MembershipFetchResult {
            head: head(5),
            entries: Vec::new(),
        }
        .to_json()
        .unwrap()
        .to_string();
        assert_eq!(s.receive(&result, Some(head(3)), None), Inbound::Nothing);
        fetched(s.receive(&heads(5), Some(head(3)), None));
        assert_eq!(
            s.receive(&result, Some(head(3)), None),
            Inbound::Carry(Vec::new())
        );
        let duplicate = r#"{"type":"relay","op":"heads","feeds":[],"feeds":[],"membership":{"seq":5,"hash":"00"}}"#;
        assert_eq!(s.receive(duplicate, Some(head(3)), None), Inbound::Nothing);
        assert_eq!(s.dump()["unread"], 1);
    }

    /// Decision 20: each refusal counted per kind; a membership_fetch
    /// refusal ends the fetch in flight; nothing else changes.
    #[test]
    fn refusals_are_counted_per_kind() {
        let mut s = Station::new();
        up(&mut s, 1);
        s.tick(1_000, Some(head(3)), None);
        fetched(s.receive(&heads(5), Some(head(3)), None));
        for call in [
            RefusedCall::ControlSync,
            RefusedCall::ControlAck,
            RefusedCall::MembershipFetch,
            RefusedCall::MembershipFetch,
        ] {
            // An ack's refusal is for the acknowledgments' book too.
            let expected = match call {
                RefusedCall::ControlAck => Inbound::AckRefused,
                _ => Inbound::Nothing,
            };
            assert_eq!(s.receive(&refused(call), Some(head(3)), None), expected);
        }
        let dump = s.dump();
        assert_eq!(dump["refusals"]["control_sync"], 1);
        assert_eq!(dump["refusals"]["control_ack"], 1);
        assert_eq!(dump["refusals"]["membership_fetch"], 2);
        assert_eq!(dump["fetch"]["in_flight"], Value::Null);
        assert_eq!(dump["fetch"]["backoff"], true);
        // Logged once per kind within the hour, again after it.
        assert_eq!(s.logged, [Some(1_000); 3]);
        s.tick(1_000 + REFUSAL_LOG_EVERY_MS, Some(head(3)), None);
        s.receive(&refused(RefusedCall::ControlAck), None, None);
        assert_eq!(s.logged[2], Some(1_000 + REFUSAL_LOG_EVERY_MS));
        assert_eq!(s.logged[0], Some(1_000));
    }

    /// Task 30 re-review N1: a new link generation (or the link dropping
    /// and coming back) keeps the fetch's pacing: after a carriage that
    /// moved nothing, no fetch at a `heads` for 30 s whatever the
    /// generation; and at most one a second a `heads` starts.
    #[test]
    fn a_new_link_generation_keeps_the_fetch_pacing() {
        let mut s = Station::new();
        up(&mut s, 1);
        s.tick(10_000, Some(head(3)), None);
        let fetch = |after| Some(MembershipFetch { after });
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), fetch(3));
        let junk = MembershipFetchResult {
            head: head(5),
            entries: Vec::new(),
        }
        .to_json()
        .unwrap()
        .to_string();
        assert_eq!(
            s.receive(&junk, Some(head(3)), None),
            Inbound::Carry(Vec::new())
        );
        assert_eq!(s.fetch.carried(&head(3), &head(3), None), None, "a stall");
        up(&mut s, 2);
        s.tick(10_000 + STALL_PAUSE_MS - 1, Some(head(3)), None);
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), None);
        s.tick(10_000 + STALL_PAUSE_MS, Some(head(3)), None);
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), fetch(3));
        // Down and up again at once: nothing in flight, the pace kept.
        s.sync_link(None, 0, || LinkKind::Relay, || None);
        up(&mut s, 3);
        assert_eq!(s.dump()["fetch"]["in_flight"], Value::Null);
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), None);
        s.tick(10_000 + STALL_PAUSE_MS + HEADS_PACE_MS, Some(head(3)), None);
        assert_eq!(fetched(s.receive(&heads(5), Some(head(3)), None)), fetch(3));
    }

    /// I1: a Station that sends `heads` and junk results, many in one pass
    /// (the host's clock still), gets at most one carriage applied.
    #[test]
    fn heads_and_junk_results_in_one_pass_carry_at_most_once() {
        let mut s = Station::new();
        up(&mut s, 1);
        s.tick(5_000, Some(head(3)), None);
        let junk = MembershipFetchResult {
            head: head(9),
            entries: Vec::new(),
        }
        .to_json()
        .unwrap()
        .to_string();
        let mut carriages = 0;
        for _ in 0..32 {
            fetched(s.receive(&heads(9), Some(head(3)), None));
            if let Inbound::Carry(_) = s.receive(&junk, Some(head(3)), None) {
                carriages += 1;
                s.fetch.carried(&head(3), &head(3), None);
            }
        }
        assert_eq!(carriages, 1);
    }

    /// Decision 20: a refusal of any kind closes the gates the link serves
    /// (the feed sync's part), and a `membership_fetch_refused` leaves the
    /// fetch's announced head and stop as they were (Task 31 review).
    #[test]
    fn every_refusal_closes_the_links_feed_gate() {
        for call in [
            RefusedCall::ControlSync,
            RefusedCall::MembershipFetch,
            RefusedCall::ControlAck,
        ] {
            let mut s = Station::new();
            up(&mut s, 1);
            s.tick(1_000, Some(head(3)), None);
            fetched(s.receive(&heads(5), Some(head(3)), None));
            let part = s.fetch.part();
            s.receive(&refused(call), Some(head(3)), None);
            assert_eq!(
                s.feed.closed(),
                Some(crate::runtime::delegated::sync::Closed::Refused),
                "{call:?}"
            );
            assert_eq!(s.fetch.part(), part, "{call:?}");
        }
    }

    /// §11.4: a `control_sync_result` the reader refuses as a whole (here a
    /// lone surrogate, a duplicate key) is still known as a page, for the
    /// sync to answer as a Station fault; any other message it refuses is
    /// counted and dropped.
    #[test]
    fn a_page_the_reader_refuses_is_still_a_page() {
        let mut s = Station::new();
        up(&mut s, 1);
        for bytes in [
            r#"{"type":"relay","op":"control_sync_result","origin":"https://s.test","feed_id":"\ud800","head":0,"station_time":1,"records":[]}"#,
            r#"{"type":"relay","op":"control_sync_result","origin":"https://s.test","origin":"https://s.test","feed_id":"6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b","head":0,"station_time":1,"records":[]}"#,
            r#"{"type":"relay","op":"control_sync_result","origin":"https://s.test","feed_id":"6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b","head":0.5,"station_time":1,"records":[]}"#,
        ] {
            assert_eq!(
                s.receive(bytes, Some(head(3)), None),
                Inbound::Page(Err(RelayError::NotStrict)),
                "{bytes}"
            );
        }
        // Task 33 review m2: nesting past the parsers' depth, and a
        // duplicate `op` key, are pages too.
        let deep = format!(
            r#"{{"type":"relay","op":"control_sync_result","records":[{{"feed_seq":1,"record":{}1{}}}]}}"#,
            "[".repeat(300),
            "]".repeat(300)
        );
        let twice = r#"{"type":"relay","op":"heads","op":"control_sync_result","records":[]}"#;
        for bytes in [deep.as_str(), twice] {
            assert_eq!(
                s.receive(bytes, Some(head(3)), None),
                Inbound::Page(Err(RelayError::NotStrict)),
                "{bytes}"
            );
        }
        assert_eq!(s.dump()["unread"], 0);
        let page = r#"{"type":"relay","op":"control_sync_result","origin":"https://s.test","feed_id":"6f1c2b3a-4d5e-4f60-8a7b-9c0d1e2f3a4b","head":0,"station_time":1,"records":[],"extra":1}"#;
        assert_eq!(
            s.receive(page, Some(head(3)), None),
            Inbound::Page(Err(RelayError::UnknownField))
        );
    }
}
