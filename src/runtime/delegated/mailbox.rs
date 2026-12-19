//! The receiving host's mailbox client (host-work-v1 §11.5, "The mailbox
//! calls"; the delegated host-work design II.4.2, II.4.3, II.5), behind
//! `host.senders` (the `[host_senders]` opt-in, or the debug-only hook; with
//! `host.delegated`): the host's own mailbox on its Station, read over the
//! host's Station link (relay, local `:8080` or routed: [`super::station`]),
//! as the feed's sync reads the control feed ([`super::sync`]). Pure: the
//! store's committed cursor is handed in ([`MailboxClient::observe`]) and
//! its writes are the bridge's (`mail_pass.rs`, [`super::mailbox_store`]).
//!
//! - **Heads** (rule 6). Each `heads` on the link announces the host's own
//!   mailbox `{mailbox_id, head}`, or none (then nothing is synced and the
//!   gate's mailbox part stays closed).
//! - **One live sync** (rule 8). `mailbox_sync` names the announced
//!   mailbox and the host's committed cursor; at most one is live per link
//!   generation, each call with a fresh lowercase UUID v4 from the OS
//!   CSPRNG. A page applies only as the live call's answer
//!   ([`MailboxSyncResult::answers`]: the same `request_id`, `mailbox_id`
//!   and `after`), on the link generation and socket it went on and under
//!   the host identity it was asked under ([`PageCheck::Apply`]); the
//!   bridge then commits it from the store's own cursor (a continuation
//!   from another cursor is drained there). A page of a retired call (one
//!   answered, refused, unanswered for 35 s, of an earlier link generation,
//!   or asked before the host's identity changed) is drained: it advances
//!   nothing and opens nothing. A page with an id the host never sent (or
//!   no longer keeps: the latest [`RETIRED_KEPT`]), one with the live id
//!   that doesn't answer the live call, and one the reader refused (its id
//!   unread: taken as the live call's answer) are Station faults: the gate
//!   stays closed until a page asked after the fault reads.
//! - **Resets** (rule 7). An announced `mailbox_id` other than the one the
//!   host read, or a head below the furthest position it read (its cursor,
//!   or more while a rewind's re-read runs; in a `heads` or a page), is a
//!   reset: nothing is asked until the bridge
//!   marks it durably ([`MailboxClient::reset_due`]: the store's cursor
//!   rewritten to the announced mailbox at 0, the dones owed to the old one
//!   dropped), then the mailbox is read from 0; the gate stays closed until
//!   it is read to the announced head.
//! - **Pacing** (rule 8, as the feed's). A sync a `heads` or the pass
//!   starts goes at most once a second; the next goes at once after a page
//!   that moved the cursor while the host is still behind; none for 30 s
//!   after a page that moved nothing while it is (or a fault). A call
//!   unanswered for 35 s is retired and asked again with a fresh id.
//! - **Refusals** (rule 8). A `mailbox_sync_refused` retires the live sync
//!   and keeps the gate's mailbox part closed until a page asked after it
//!   reads; nothing is asked before a `heads` 30 s or more later (or the
//!   next link generation).
//! - **Dones** (rules 5 and 8). A done goes only for a position the store
//!   owes, written with its page's commit ([`Observed::owed`]): never
//!   before that commit. Only in the mailbox this link generation's `heads`
//!   announced and the store has read (none to a mailbox being reset); at
//!   most [`MAX_LIVE_DONES`] live, each with a fresh id; one answered
//!   (`request_id`, `mailbox_id` and `position`) is freed for the bridge to
//!   remove; one unanswered for 35 s goes again with a fresh id; a
//!   `mailbox_done_refused` retires every live done and none goes again on
//!   that link generation. Owed dones survive a restart in the store. While
//!   more than [`MAX_OWED_DONES`] are owed, no page is asked.
//! - **A retired store's owed dones** (Astation's answer (b), #120
//!   7808168877; the bridge's `retired_dones`, handed in with
//!   [`MailboxClient::set_retired_owed`]): the dones a store moved aside at
//!   a new host identity still owed, naming this host's mailbox at an
//!   earlier trust generation, go as the store's own do (fresh ids, 35 s
//!   retirement, at most [`MAX_LIVE_DONES`] live in all), only on a link
//!   whose refusals are echoed (it announced `host.native_mail`:
//!   [`MailboxClient::set_refusals_echoed`]; review I2), once this link
//!   generation's `heads` announced this mailbox and while the store's own
//!   owes none and has none live, never naming the mailbox announced as
//!   current; each [`RETIRED_TRIES`] times freely, then at most every
//!   [`RETIRED_BACKOFF_MS`] (review M3). They count toward the link's
//!   budget only while they can go (review M1). A `mailbox_done_refused`
//!   echoing their mailbox, or one with no echo while one of them is live,
//!   holds them alone for the link generation, never the current
//!   mailbox's dones. An answer says whose by the live call's own mark
//!   (review M4).
//! - **A rewind** (ruling R31): an object the store left on the Station for
//!   want of room is read again once room frees: the store's cursor is
//!   rewound to just before it, the live call retired and the re-read asked
//!   at once ([`MailboxClient::cursor_rewound`]); the furthest position
//!   read stays ([`Observed::read_to`]).
//! - **An identity change** on the live link (§11.4): every live mailbox
//!   call retired, nothing more synced or marked done on that socket.
//! - **The gate's mailbox part** (design II.5; [`MailboxClient::open`]):
//!   the link up, a mailbox announced on this generation and read up to its
//!   head (the furthest position read: a rewind's re-read closes nothing on
//!   its own), no refusal, fault or reset waiting, and no request, cancel
//!   or complete left on the Station, or waiting in the store, for want of
//!   room ([`Observed::waiting_for_room`]): until then nobody can say whose
//!   objects wait, so every host sender waits. Objects waiting for a newer
//!   sender generation don't hold it (ruling R39: design II.5 exempts only
//!   those), nor do results, kept or left on the Station (ruling R35: they
//!   start no work, and a flood of them must not hold task admission). Only
//!   host senders wait for it.
//! - **The inbox's senders** ([`MailboxClient::undecided`]): a request,
//!   cancel or complete committed with the cursor and not yet admitted
//!   holds its own sender's task starts only, never another sender's
//!   (final readings item 6's proviso, #120 comment 7028723996), read from
//!   the store's rows each time it is observed, so a restart, or a store
//!   fault that keeps a row undecided, still holds them.
//!
//! **The native mailbox** (designs/offline-tasks.md §3.2, `host.native_mail`):
//! a second client on the same Station link ([`MailboxClient::native`]),
//! with its own sync, cursor, dones, resets, pacing, rewinds and refusals,
//! every rule above as is, within rule 8's link budget, which the two
//! share (the bridge's `mail_outgoing`, [`MailboxClient::take_outgoing_with`]:
//! one sync live on the link, 4 dones each while both owe dones, all 8 for
//! one owing alone). It reads the mailbox
//! `heads.native_mailbox` announces, and its store is the native mailbox's
//! tables (`mailbox_store`, [`MailboxKind::Native`]). Its gate part and its
//! inbox's senders (natives' `device_id`s) are the gate's inputs for natives
//! (§3.7); only natives are to wait for them, as only host senders wait for
//! host senders'. Which client a Station's message is for is the Station
//! link's routing (`station.rs`).
use super::fetch::{HEADS_PACE_MS, REFUSAL_BACKOFF_MS, STALL_PAUSE_MS};
use super::station::StationLink;
use super::sync::{ALERT_EVERY_MS, HostIdentity, RETIRED_KEPT, SYNC_TIMEOUT_MS};
use atem_client::control::{MailboxHead, RelayError};
use atem_client::host_mail::mailbox::{
    MailboxDone, MailboxDoneResult, MailboxMismatch, MailboxSync, MailboxSyncResult,
};
pub use atem_client::host_mail::reference::MailboxKind;
use serde_json::{Value, json};
use std::collections::VecDeque;

/// What the store holds, as the bridge reads it for the host's current
/// identity: the committed cursor `(mailbox_id, cursor)` (none: never
/// read) and how many inbox rows wait for admission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observed {
    pub identity: HostIdentity,
    pub cursor: Option<(String, u64)>,
    /// The inbox rows waiting for admission (a request, cancel or complete
    /// committed with the cursor, not yet decided; held ones included).
    pub inbox: u64,
    /// The dones owed to the cursor's mailbox (positions, the first 64),
    /// each written with its page's commit, and how many in all.
    pub owed: Vec<u64>,
    pub owed_count: u64,
    /// An object was left on the Station for want of room (ruling R31):
    /// not committed yet.
    pub skipped: bool,
    /// One of them is a request, cancel or complete, not read again since:
    /// the gate's mailbox part stays closed (ruling R35: a result left there
    /// holds no gate).
    pub skipped_inbox: bool,
    /// The furthest position read in the cursor's mailbox (at least the
    /// cursor; beyond it while a rewind's re-read runs).
    pub read_to: u64,
    /// Waiting objects that decided to open with no room in the inbox
    /// (review finding 2, ruling R39): they hold the gate's mailbox part.
    pub waiting_for_room: u64,
    /// Room freed since: the store's cursor is to be rewound to just before
    /// it (`mailbox_store::rewind_if_room_in`).
    pub rewind_due: bool,
    /// When every object left on the Station has expired (the Station drops
    /// them then): the rewind is due once `D` passes it, whatever the room.
    pub skip_expires: Option<u64>,
    /// The senders of those rows (host senders' `host_id`s; in the native
    /// mailbox, natives' `device_id`s, the claimed devices of its waiting
    /// objects too, final review M1): each row holds its own sender's
    /// task starts only, never the gate's mailbox part (final readings item
    /// 6's proviso, #120 comment 7028723996; ruling R47 for a stop
    /// admission holds for room; designs/offline-tasks.md §3.7).
    pub undecided: std::collections::BTreeSet<String>,
}

/// What a page is to the live call ([`MailboxClient::on_page`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PageCheck {
    /// It answers the live call: the bridge commits it from the store's
    /// cursor, then calls [`MailboxClient::committed`] (or
    /// [`MailboxClient::failed`]).
    Apply(Applying),
    /// A retired call's, or one asked on another link or under another
    /// identity: nothing applies.
    Drained,
    /// A Station fault (its code): nothing applies.
    Fault(&'static str),
    /// The page's head is below the furthest position read (the cursor, or
    /// more while a rewind's re-read runs): a reset, to be marked.
    Reset,
    /// No link: nothing arrives.
    Nothing,
}

/// A page that answers the live call, to commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applying {
    pub page: MailboxSyncResult,
    /// The sync's epoch when the call was asked: a page asked before the
    /// latest refusal or fault ends no resynchronization.
    epoch: u64,
}

/// The host's calls to send now ([`MailboxClient::take_outgoing`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outgoing {
    pub sync: Vec<MailboxSync>,
    pub dones: Vec<MailboxDone>,
}

/// Why a fresh page is needed before the gate opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resync {
    Refused,
    Fault(&'static str),
    /// The Station suspended this host's service on Astation's local link
    /// (the delegated host-work design III.5): as a refusal.
    Suspended,
}

/// The live `mailbox_sync`, and what it was captured with.
#[derive(Debug, Clone)]
struct Ask {
    call: MailboxSync,
    link_gen: u64,
    socket: u64,
    identity: HostIdentity,
    sent_at: u64,
    epoch: u64,
    /// Handed to the link ([`MailboxClient::take_outgoing`]).
    sent: bool,
}

/// A live `mailbox_done`.
#[derive(Debug, Clone)]
struct DoneAsk {
    call: MailboxDone,
    sent_at: u64,
    /// A retired store's owed done ([`MailboxClient::set_retired_owed`]).
    retired_store: bool,
}

/// §11.4's refusal lines, for the mailbox's two calls (rule 8), host
/// senders' mailbox's and the native mailbox's.
const REFUSED_SYNC: &str = "the Station refused this host's mailbox_sync (forbidden); retrying";
const REFUSED_DONE: &str = "the Station refused this host's mailbox_done (forbidden); retrying";
const REFUSED_NATIVE_SYNC: &str =
    "the Station refused this host's mailbox_sync of its native mailbox (forbidden); retrying";
const REFUSED_NATIVE_DONE: &str =
    "the Station refused this host's mailbox_done of its native mailbox (forbidden); retrying";
/// A refusal of a retired store's owed done (it echoes that mailbox).
const REFUSED_RETIRED_DONE: &str = "the Station refused this host's mailbox_done of a retired store's mailbox (forbidden); retrying on the next link";

/// While more dones than this are owed, no page is asked (review O5): a
/// Station that serves pages but never answers dones can't grow them
/// without end. An honest Station drains 8 a round trip against at most
/// one object a page.
pub const MAX_OWED_DONES: u64 = 256;

/// The most dones live per link generation (rule 8).
pub const MAX_LIVE_DONES: usize = 8;

/// A retired store's done is sent this many times freely (each 35 s
/// unanswered, or on a new link generation) ...
pub const RETIRED_TRIES: u32 = 3;

/// ... then at most once every 10 minutes (review M3: a Station that never
/// answers them isn't asked every 35 s for the whole bound).
pub const RETIRED_BACKOFF_MS: u64 = 10 * 60 * 1000;

/// The host's side of its own mailbox on its Station link (the module
/// docs give the rules).
#[derive(Debug, Default)]
pub struct MailboxClient {
    /// The native mailbox's client ([`MailboxClient::native`]); else host
    /// senders'.
    native: bool,
    link_gen: Option<u64>,
    socket: Option<u64>,
    /// The host's identity moved since the link's socket was authenticated:
    /// nothing more is asked or applied on that socket.
    moved: bool,
    /// The Station suspended this host's service on the link's socket, a
    /// relay or routed one (III.5): as `moved`, nothing more on it.
    suspended: bool,
    suspensions: u64,
    /// `dones_refused` is a local link's suspension's, which ends with its
    /// resynchronization (review M2); a refusal's holds for the link
    /// generation.
    dones_held_by_suspension: bool,
    /// A suspension on Astation's local link is in effect on this link
    /// generation: its end is owed whatever refusal or fault comes
    /// meanwhile (review N1), at the first page asked after the latest of
    /// them that commits.
    suspension_hold: bool,
    /// The host's monotonic clock at the last tick (ms).
    now: u64,
    announced: Option<MailboxHead>,
    /// The store as last observed (none: not loaded for this identity).
    observed: Option<Observed>,
    in_flight: Option<Ask>,
    retired: VecDeque<String>,
    /// The live dones, and the ids of those retired (their answers
    /// drained), the latest [`RETIRED_KEPT`].
    dones: Vec<DoneAsk>,
    retired_dones: VecDeque<String>,
    /// A `mailbox_done_refused` on this link generation: no more dones.
    dones_refused: bool,
    /// A retired store's owed dones of this mailbox, by `(mailbox_id,
    /// position)` (the bridge's, `retired_dones`; Astation's answer (b),
    /// #120 7808168877): sent as the store's own are, once those are all
    /// answered.
    retired_owed: Vec<(String, u64)>,
    /// A refusal echoing a retired store's mailbox on this link
    /// generation, or one with no echo while a retired done was live:
    /// none of those dones goes again on it.
    retired_refused: bool,
    /// The link announced `host.native_mail` and the Station took it (its
    /// `heads` carry the native mailbox on this link generation): the one
    /// kind of link where Astation's Station echoes a refusal's
    /// `mailbox_id` (#120 7808168877). Set by the bridge
    /// ([`MailboxClient::set_refusals_echoed`]); a retired store's dones go
    /// only there (review I2).
    refusals_echoed: bool,
    /// Each retired store's done's sends in this run: how many, and when
    /// the last went (the monotonic clock): after [`RETIRED_TRIES`] sends,
    /// at most one every [`RETIRED_BACKOFF_MS`] (review M3).
    retired_sends: std::collections::HashMap<(String, u64), (u32, u64)>,
    resync: Option<Resync>,
    epoch: u64,
    refused_at: Option<u64>,
    paced_at: Option<u64>,
    stalled_at: Option<u64>,
    /// A reset found and not marked yet.
    reset: bool,
    // Counts, for the state dump and the log.
    pages: u64,
    drained: u64,
    faults: u64,
    resets: u64,
    refusals: u64,
    timeouts: u64,
    dones_sent: u64,
    dones_answered: u64,
    unsolicited: u64,
    /// The alerts (rule 8: §11.4's hourly alerts and refusals), per
    /// [`Alert`] kind, the runtime.log lines not taken yet, and the run's
    /// count and latest text (`atem status`).
    alerts: [Hourly; 3],
    lines: Vec<String>,
    alerts_in_run: u64,
    last_alert: Option<String>,
}

/// One kind of alert's hourly line: when it last went, and how many came
/// since without one.
#[derive(Debug, Default, Clone)]
struct Hourly {
    last: Option<u64>,
    counted: u64,
}

/// The kinds of the mailbox's alerts.
#[derive(Debug, Clone, Copy)]
enum Alert {
    Fault = 0,
    SyncRefused = 1,
    DoneRefused = 2,
}

/// A fresh `request_id` (rule 8): a lowercase UUID v4 from the operating
/// system's CSPRNG.
pub(crate) fn fresh_request_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .hyphenated()
        .to_string()
}

impl MailboxClient {
    /// The client of the host's native mailbox (designs/offline-tasks.md
    /// §3.2): the same rules, its own state; `MailboxClient::default()` is
    /// host senders'.
    pub fn native() -> MailboxClient {
        MailboxClient {
            native: true,
            ..MailboxClient::default()
        }
    }

    /// Which of the host's two mailboxes this client reads (tests).
    #[cfg(test)]
    pub fn kind(&self) -> MailboxKind {
        if self.native {
            MailboxKind::Native
        } else {
            MailboxKind::Host
        }
    }

    /// Whether `request_id` is a sync this client asked: live, or retired
    /// and still kept (the latest [`RETIRED_KEPT`]). The Station link's
    /// routing of a page between the host's two mailboxes.
    pub fn asked_sync(&self, request_id: &str) -> bool {
        self.in_flight
            .as_ref()
            .is_some_and(|ask| ask.call.request_id == request_id)
            || self.retired.iter().any(|id| id == request_id)
    }

    /// Whether `request_id` is a done this client sent: live, or retired
    /// and still kept.
    pub fn asked_done(&self, request_id: &str) -> bool {
        self.dones.iter().any(|d| d.call.request_id == request_id)
            || self.retired_dones.iter().any(|id| id == request_id)
    }

    /// Whether a sync of this client is live on the link (handed to it, not
    /// yet answered, retired or timed out): a `mailbox_sync_refused` on
    /// the link may answer it.
    pub fn live_sync(&self) -> bool {
        self.in_flight.as_ref().is_some_and(|ask| ask.sent)
    }

    /// Whether this client has a sync asked and not yet handed to the link
    /// (waiting for the link's one live sync, `mail_outgoing`).
    pub fn sync_waits(&self) -> bool {
        self.in_flight.as_ref().is_some_and(|ask| !ask.sent)
    }

    /// Its dones live on the link now.
    pub fn live_done_count(&self) -> usize {
        self.dones.len()
    }

    /// Whether it has dones to send or answers to wait for: one live, or a
    /// position its store owes (the link's dones are split between the
    /// host's two mailboxes only while both have, `mail_outgoing`).
    pub fn owes_dones(&self) -> bool {
        !self.dones.is_empty()
            || self.observed.as_ref().is_some_and(|o| o.owed_count > 0)
            || (self.retired_may_go() && self.retired_due().next().is_some())
    }

    /// Whether this link generation may carry a retired store's dones: an
    /// echoing link (`refusals_echoed`), its mailbox announced, no refusal
    /// holding them or every done, no identity change, suspension or reset
    /// (review M1: only then do they count toward the link's budget).
    fn retired_may_go(&self) -> bool {
        self.refusals_echoed
            && !self.retired_refused
            && self.link_gen.is_some()
            && !self.moved
            && !self.suspended
            && !self.dones_refused
            && !self.reset
            && self.announced.is_some()
    }

    /// The retired store's dones that may go now by the resend backoff
    /// (review M3): sent fewer than [`RETIRED_TRIES`] times, or the last
    /// [`RETIRED_BACKOFF_MS`] ago or more.
    fn retired_due(&self) -> impl Iterator<Item = &(String, u64)> {
        self.retired_owed.iter().filter(|key| {
            self.retired_sends.get(*key).is_none_or(|(tries, last)| {
                *tries < RETIRED_TRIES || self.now >= last.saturating_add(RETIRED_BACKOFF_MS)
            })
        })
    }

    /// Whether the link announced `host.native_mail` and the Station took
    /// it (its `heads` carry the native mailbox), the bridge's reading each
    /// pass: refusals are echoed there, and only there do a retired
    /// store's dones go (review I2).
    pub fn set_refusals_echoed(&mut self, echoed: bool) {
        self.refusals_echoed = echoed;
    }

    /// A retired store's owed dones of this mailbox (`(mailbox_id,
    /// position)`, an earlier generation's mailbox of the same host), as
    /// the bridge holds them now (`retired_dones`): they go as the store's
    /// own do, in the same budget, once this link generation's `heads`
    /// announced this mailbox and while the store's own owes none and has
    /// none live, never naming the mailbox announced as current.
    pub fn set_retired_owed(&mut self, owed: Vec<(String, u64)>) {
        self.retired_sends.retain(|key, _| owed.contains(key));
        self.retired_owed = owed;
    }

    /// Whether a done of this client is live on the link: a
    /// `mailbox_done_refused` on the link may answer it.
    pub fn live_dones(&self) -> bool {
        !self.dones.is_empty()
    }

    /// Whether a retired store's done of this client is live on a link
    /// whose refusals are echoed: a `mailbox_done_refused` with no echo
    /// there is about it (review I2).
    pub fn retired_dones_live(&self) -> bool {
        self.refusals_echoed && self.dones.iter().any(|d| d.retired_store)
    }

    /// Whether `mailbox_id` is this client's mailbox: the one announced on
    /// this link generation, or the one its store read.
    pub fn names(&self, mailbox_id: &str) -> bool {
        self.current(mailbox_id) || self.retired_store_mailbox(mailbox_id)
    }

    /// Whether `mailbox_id` is the mailbox announced on this link
    /// generation, or the one the store read.
    fn current(&self, mailbox_id: &str) -> bool {
        self.announced
            .as_ref()
            .is_some_and(|a| a.mailbox_id == mailbox_id)
            || self
                .observed
                .as_ref()
                .and_then(|o| o.cursor.as_ref())
                .is_some_and(|(id, _)| id == mailbox_id)
    }

    /// Whether `mailbox_id` is a retired store's mailbox this client owes
    /// dones to, or has one live in.
    fn retired_store_mailbox(&self, mailbox_id: &str) -> bool {
        self.retired_owed.iter().any(|(id, _)| id == mailbox_id)
            || self
                .dones
                .iter()
                .any(|d| d.retired_store && d.call.mailbox_id == mailbox_id)
    }

    /// The link as the Station link has it (`None`: down). A new generation
    /// starts afresh: every live call retired, nothing announced, no
    /// refusal's backoff or resynchronization (a page asked on it reads
    /// anew); a new socket is authenticated under the identity now.
    pub fn on_link(&mut self, link: Option<&StationLink>) {
        let now = link.map(|l| (l.link_gen, l.socket));
        if now == self.link_gen.zip(self.socket) {
            return;
        }
        self.retire_all();
        self.announced = None;
        self.resync = None;
        self.refused_at = None;
        self.dones_refused = false;
        self.retired_refused = false;
        self.refusals_echoed = false;
        self.dones_held_by_suspension = false;
        self.suspension_hold = false;
        if now.map(|(_, socket)| socket) != self.socket {
            self.moved = false;
            self.suspended = false;
        }
        self.link_gen = now.map(|(link_gen, _)| link_gen);
        self.socket = now.map(|(_, socket)| socket);
    }

    /// The host's identity changed on the live link (host-work-v1 §11.4,
    /// "An identity change"; rule 8): every live mailbox call is retired and
    /// nothing more is synced or marked done on that socket.
    pub fn on_identity_moved(&mut self) {
        self.retire_all();
        self.announced = None;
        self.moved = true;
    }

    /// The Station suspended this host's service on the link (the
    /// delegated host-work design III.5): every live sync and done is
    /// retired (the owed dones go again on the next link). `socket_ends`
    /// (a relay or routed link): nothing more is synced or marked done on
    /// that socket, as after an identity change. Else (Astation's local
    /// link) as a refusal of both calls: no sync before a `heads` past the
    /// backoff, and no done until the page asked after it reads (the
    /// Station serving the link again).
    pub fn on_suspended(&mut self, socket_ends: bool) {
        if self.link_gen.is_none() {
            return;
        }
        self.suspensions += 1;
        self.retire_all();
        if socket_ends {
            self.announced = None;
            self.suspended = true;
        } else {
            self.resync = Some(Resync::Suspended);
            self.refused_at = Some(self.now);
            self.epoch += 1;
            self.suspension_hold = true;
            if !self.dones_refused {
                self.dones_refused = true;
                self.dones_held_by_suspension = true;
            }
        }
    }

    /// The pass's monotonic time: a live call unanswered for 35 s is
    /// retired, and a sync due now is asked (none after a refusal: only a
    /// `heads` past its backoff asks then).
    pub fn tick(&mut self, now: u64) {
        self.now = now;
        // A sync waiting for its turn on the link (unsent) isn't unanswered.
        if let Some(ask) = &self.in_flight
            && ask.sent
            && now >= ask.sent_at.saturating_add(SYNC_TIMEOUT_MS)
        {
            self.timeouts += 1;
            self.retire_live();
        }
        // A done unanswered for 35 s goes again, with a fresh id.
        let late: Vec<String> = self
            .dones
            .iter()
            .filter(|d| now >= d.sent_at.saturating_add(SYNC_TIMEOUT_MS))
            .map(|d| d.call.request_id.clone())
            .collect();
        for id in late {
            self.retire_done(&id);
        }
        if !matches!(self.resync, Some(Resync::Refused | Resync::Suspended)) {
            self.ask(true);
        }
    }

    /// The senders whose task starts their own inbox rows hold, as the
    /// store was last observed (none while it isn't loaded: the gate's
    /// mailbox part is closed for every host sender then).
    pub fn undecided(&self) -> std::collections::BTreeSet<String> {
        self.observed
            .as_ref()
            .map(|o| o.undecided.clone())
            .unwrap_or_default()
    }

    /// The store as it is now for the host's current identity (`None`: not
    /// loaded). A reset found against the announcement waits for its mark.
    pub fn observe(&mut self, observed: Option<Observed>) {
        self.observed = observed;
        self.check_reset();
    }

    /// A `heads` on the link: the host's own mailbox, or none (rule 6). A
    /// sync, if one is due.
    pub fn on_heads(&mut self, mailbox: Option<MailboxHead>) {
        if self.link_gen.is_none() || self.moved || self.suspended {
            return;
        }
        self.announced = mailbox;
        // The live call's mailbox is no longer the announced one: a page
        // for it applies nothing more.
        self.check_reset();
        self.ask(true);
    }

    /// The mailbox to mark a reset for, durably (the store's cursor at its
    /// position 0, the old mailbox's owed dones dropped), before anything
    /// is asked for it.
    pub fn reset_due(&self) -> Option<String> {
        self.reset
            .then(|| self.announced.as_ref().map(|a| a.mailbox_id.clone()))
            .flatten()
    }

    /// The reset is marked (the bridge observed the store since): the
    /// announced mailbox is read from 0.
    pub fn reset_written(&mut self) {
        self.reset = false;
        self.resets += 1;
        self.ask(false);
    }

    /// A `mailbox_sync_result` on the link, or a message that was one and
    /// the reader refused (`Err`), matched to the live call (rule 8).
    pub fn on_page(&mut self, page: Result<MailboxSyncResult, RelayError>) -> PageCheck {
        if self.link_gen.is_none() {
            return PageCheck::Nothing;
        }
        let page = match page {
            Ok(page) => page,
            Err(e) => {
                // Its id can't be read: taken as the live call's answer.
                self.retire_live();
                return self.fault(e.code());
            }
        };
        let live = self
            .in_flight
            .as_ref()
            .is_some_and(|ask| ask.call.request_id == page.request_id);
        if !live {
            if self.retired.contains(&page.request_id) {
                self.drained += 1;
                return PageCheck::Drained;
            }
            return self.fault("unsolicited");
        }
        let Some(ask) = self.in_flight.take() else {
            return PageCheck::Nothing;
        };
        self.retire(ask.call.request_id.clone());
        if let Err(m) = page.answers(&ask.call) {
            return self.fault(match m {
                MailboxMismatch::MailboxId => "mismatched_mailbox_id",
                MailboxMismatch::After => "mismatched_after",
                _ => "unsolicited",
            });
        }
        let identity = self.observed.as_ref().map(|o| &o.identity);
        if self.link_gen.zip(self.socket) != Some((ask.link_gen, ask.socket))
            || identity != Some(&ask.identity)
            || self.moved
            || self.suspended
        {
            self.drained += 1;
            return PageCheck::Drained;
        }
        // Its head below the cursor, or below the furthest position read
        // (a rewind's re-read): the mailbox went back.
        let read_to = self
            .observed
            .as_ref()
            .filter(|o| {
                o.cursor
                    .as_ref()
                    .is_some_and(|(id, _)| *id == page.mailbox_id)
            })
            .map_or(0, |o| o.read_to);
        if page.is_reset() || page.head < read_to {
            self.reset = true;
            return PageCheck::Reset;
        }
        // Its head is the Station's word, as fresh as a `heads`'s: the gate
        // needs that much read, and a cursor moved past the head the last
        // `heads` named is no reset.
        if let Some(a) = self
            .announced
            .as_mut()
            .filter(|a| a.mailbox_id == page.mailbox_id)
        {
            a.head = a.head.max(page.head);
        }
        PageCheck::Apply(Applying {
            page,
            epoch: ask.epoch,
        })
    }

    /// `applying` committed (the bridge observed the store since). A
    /// refusal's or a fault's resynchronization ends only with a page
    /// asked after its cause. The next page is asked at once when this one
    /// moved the cursor and the host is still behind; after one that moved
    /// nothing while it is, none for 30 s.
    pub fn committed(&mut self, applying: Applying) {
        self.pages += 1;
        let page = applying.page;
        if applying.epoch == self.epoch {
            // A local link's suspension ends with its resynchronization,
            // whatever refusals or faults came meanwhile (review N1): the
            // dones it held go (review M2).
            if std::mem::take(&mut self.suspension_hold) && self.dones_held_by_suspension {
                self.dones_refused = false;
                self.dones_held_by_suspension = false;
            }
            self.resync = None;
        }
        if page.through > page.after {
            self.ask(false);
        } else if self.behind() {
            self.stalled_at = Some(self.now);
        }
    }

    /// The page couldn't be committed (nothing of it applied): asked again
    /// after the pause.
    pub fn failed(&mut self) {
        self.stalled_at = Some(self.now);
    }

    /// `mailbox_sync_refused` (rule 8): the live sync retired, the gate
    /// closed until a page asked after it reads.
    pub fn on_sync_refused(&mut self) {
        if self.link_gen.is_none() {
            return;
        }
        self.refusals += 1;
        let text = if self.native {
            REFUSED_NATIVE_SYNC
        } else {
            REFUSED_SYNC
        };
        self.alert(Alert::SyncRefused, text.into());
        self.retire_live();
        self.resync = Some(Resync::Refused);
        self.refused_at = Some(self.now);
        self.epoch += 1;
    }

    /// A `mailbox_done_result` (rule 8): it applies only to a live done
    /// with its `request_id`, `mailbox_id` and `position`, which is then
    /// retired; the position it frees (`(mailbox_id, position)`), for the
    /// bridge to remove from the dones owed. Anything else changes nothing
    /// (an unsolicited one counted, no Station fault).
    pub fn on_done_result(&mut self, result: MailboxDoneResult) -> Option<(String, u64, bool)> {
        let live = self
            .dones
            .iter()
            .find(|d| d.call.request_id == result.request_id);
        match live {
            Some(done) if result.answers(&done.call).is_ok() => {
                // Whose it was by the live call itself (review M4).
                let freed = (
                    done.call.mailbox_id.clone(),
                    done.call.position,
                    done.retired_store,
                );
                self.retire_done(&result.request_id);
                self.retired_sends.remove(&(freed.0.clone(), freed.1));
                self.dones_answered += 1;
                Some(freed)
            }
            _ => {
                if !self.retired_dones.contains(&result.request_id) {
                    self.unsolicited += 1;
                }
                None
            }
        }
    }

    /// `mailbox_done_refused` (rule 8): every live done retired; they go
    /// again on the next link generation. One echoing a retired store's
    /// mailbox (`mailbox_id`, never the current one) is about those dones
    /// alone: they are retired and held for the link generation, the
    /// current mailbox's going on.
    pub fn on_done_refused(&mut self, mailbox_id: Option<&str>) {
        // Echoing a retired store's mailbox; or, on an echoing link, with no
        // echo while a retired done is live (review I2: so the current
        // mailbox's dones are never held for a retired one's).
        let retired = match mailbox_id {
            Some(id) => self.retired_store_mailbox(id) && !self.current(id),
            None => self.retired_dones_live(),
        };
        if retired {
            self.refusals += 1;
            self.alert(Alert::DoneRefused, REFUSED_RETIRED_DONE.into());
            self.retired_refused = true;
            let live: Vec<String> = self
                .dones
                .iter()
                .filter(|d| d.retired_store)
                .map(|d| d.call.request_id.clone())
                .collect();
            for id in live {
                self.retire_done(&id);
            }
            return;
        }
        self.refusals += 1;
        let text = if self.native {
            REFUSED_NATIVE_DONE
        } else {
            REFUSED_DONE
        };
        self.alert(Alert::DoneRefused, text.into());
        self.dones_refused = true;
        // One while a suspension is in effect is the suspension's (the
        // suspended Station refuses the link's calls): its hold stays the
        // suspension's, ending with it (review N1).
        if !self.suspension_hold {
            self.dones_held_by_suspension = false;
        }
        for id in self.live_done_ids() {
            self.retire_done(&id);
        }
    }

    /// Room freed since an object was left on the Station: the store's
    /// cursor is due to be rewound to it (ruling R31).
    pub fn rewind_due(&self) -> bool {
        self.observed.as_ref().is_some_and(|o| o.rewind_due)
    }

    /// When every object left on the Station has expired (none: none left).
    pub fn skip_expires(&self) -> Option<u64> {
        self.observed.as_ref().and_then(|o| o.skip_expires)
    }

    /// The store's cursor was rewound to re-read an object left on the
    /// Station for want of room (ruling R31; the bridge observed it since):
    /// the live call is retired and the re-read asked at once.
    pub fn cursor_rewound(&mut self) {
        self.retire_live();
        self.stalled_at = None;
        self.ask(false);
    }

    /// The calls to send now, marked sent: the live sync if it wasn't yet,
    /// and a done for each owed position not live (at most
    /// [`MAX_LIVE_DONES`] live), only in the mailbox this link generation's
    /// `heads` announced and the store has read (never to one being reset).
    /// (Tests: the bridge shares the link's budget, `take_outgoing_with`.)
    #[cfg(test)]
    pub fn take_outgoing(&mut self) -> Outgoing {
        self.take_outgoing_with(true, MAX_LIVE_DONES)
    }

    /// [`MailboxClient::take_outgoing`] within a share of the link's rule 8
    /// budget, which the host's two mailboxes share (the Station link,
    /// `mail_outgoing`): its sync only when `sync_ok` (none of the other
    /// mailbox is live: it waits, unsent, and its 35 s count from its
    /// hand-off), at most `max_dones` dones live.
    pub fn take_outgoing_with(&mut self, sync_ok: bool, max_dones: usize) -> Outgoing {
        let mut out = Outgoing::default();
        let now = self.now;
        if let Some(ask) = self.in_flight.as_mut().filter(|ask| sync_ok && !ask.sent) {
            ask.sent = true;
            ask.sent_at = now;
            out.sync.push(ask.call.clone());
        }
        if self.link_gen.is_none()
            || self.moved
            || self.suspended
            || self.dones_refused
            || self.reset
        {
            return out;
        }
        let (Some(announced), Some(observed)) = (&self.announced, &self.observed) else {
            return out;
        };
        let max = max_dones.min(MAX_LIVE_DONES);
        if let Some((mailbox_id, _)) = observed
            .cursor
            .as_ref()
            .filter(|(id, _)| *id == announced.mailbox_id)
        {
            for &position in &observed.owed {
                if self.dones.len() >= max {
                    break;
                }
                if self
                    .dones
                    .iter()
                    .any(|d| d.call.mailbox_id == *mailbox_id && d.call.position == position)
                {
                    continue;
                }
                let call = MailboxDone {
                    request_id: fresh_request_id(),
                    mailbox_id: mailbox_id.clone(),
                    position,
                };
                self.dones.push(DoneAsk {
                    call: call.clone(),
                    sent_at: self.now,
                    retired_store: false,
                });
                self.dones_sent += 1;
                out.dones.push(call);
            }
        }
        // A retired store's owed dones (Astation's answer (b), #120
        // 7808168877), only on an echoing link (review I2), once the
        // store's own owes none and has none live, within the resend
        // backoff (review M3); never to the current mailbox.
        let own_clear = observed.owed_count == 0 && self.dones.iter().all(|d| d.retired_store);
        if own_clear && self.retired_may_go() {
            let announced_id = announced.mailbox_id.clone();
            let due: Vec<(String, u64)> = self.retired_due().cloned().collect();
            for (mailbox_id, position) in due {
                if self.dones.len() >= max {
                    break;
                }
                if mailbox_id == announced_id
                    || self
                        .dones
                        .iter()
                        .any(|d| d.call.mailbox_id == mailbox_id && d.call.position == position)
                {
                    continue;
                }
                let call = MailboxDone {
                    request_id: fresh_request_id(),
                    mailbox_id: mailbox_id.clone(),
                    position,
                };
                self.dones.push(DoneAsk {
                    call: call.clone(),
                    sent_at: self.now,
                    retired_store: true,
                });
                let sends = self
                    .retired_sends
                    .entry((mailbox_id, position))
                    .or_default();
                *sends = (sends.0 + 1, self.now);
                self.dones_sent += 1;
                out.dones.push(call);
            }
        }
        out
    }

    /// The done `request_id` wasn't handed to the link: no longer live (it
    /// goes again), and its id never one an answer may carry.
    pub fn done_unsent(&mut self, request_id: &str) {
        self.dones.retain(|d| d.call.request_id != request_id);
    }

    /// The call `request_id` wasn't handed to the link: none is live (it
    /// is asked again), and its id is never one a page may carry.
    pub fn unsent(&mut self, request_id: &str) {
        if self
            .in_flight
            .as_ref()
            .is_some_and(|ask| ask.call.request_id == request_id)
        {
            self.in_flight = None;
        }
    }

    /// Why the gate's part is closed while the store isn't loaded for the
    /// host's identity ([`MailboxClient::closed`]).
    pub const UNLOADED: &'static str = "the mailbox state isn't loaded";

    /// Whether the store is loaded for the host's identity (its rows, and
    /// so [`MailboxClient::undecided`], read).
    pub fn loaded(&self) -> bool {
        self.observed.is_some()
    }

    /// The gate's mailbox part (design II.5; the module docs).
    pub fn open(&self) -> bool {
        self.closed().is_none()
    }

    /// Why the gate's mailbox part is closed (`None`: open), as `atem
    /// status` says it.
    pub fn closed(&self) -> Option<String> {
        if self.link_gen.is_none() {
            return Some("no Station link".into());
        }
        if self.moved {
            return Some("this host's identity changed".into());
        }
        if self.suspended {
            return Some("the Station suspended this host's service".into());
        }
        let Some(observed) = &self.observed else {
            return Some(Self::UNLOADED.into());
        };
        match self.resync {
            Some(Resync::Refused) => {
                return Some("Station refused mailbox access (forbidden); retrying".into());
            }
            Some(Resync::Fault(code)) => {
                return Some(format!("Station sent a mailbox page it shouldn't ({code})"));
            }
            Some(Resync::Suspended) => {
                return Some("the Station suspended this host's service; retrying".into());
            }
            None => {}
        }
        let Some(announced) = &self.announced else {
            return Some(if self.native {
                "the Station announced no native mailbox for this host".into()
            } else {
                "the Station announced no mailbox for this host".into()
            });
        };
        if self.reset {
            return Some("the mailbox was reset; reading it again from position 0".into());
        }
        // Read to the furthest position read (ruling R35: a rewind's
        // re-read closes nothing on its own).
        let read = observed
            .cursor
            .as_ref()
            .filter(|(id, _)| *id == announced.mailbox_id)
            .map(|(_, at)| (*at).max(observed.read_to));
        if read.is_none_or(|at| at < announced.head) {
            return Some(format!(
                "reading the mailbox ({} of {})",
                read.unwrap_or(0),
                announced.head
            ));
        }
        // Only a request, cancel or complete left on the Station holds it
        // (ruling R35): a result starts no work.
        if observed.skipped_inbox {
            return Some(
                "a mailbox object waits on the Station for room in this host's inbox".into(),
            );
        }
        // So does a waiting one that decided to open with no room (review
        // finding 2, ruling R39).
        if observed.waiting_for_room > 0 {
            return Some(format!(
                "{} waiting mailbox object(s) wait for room in this host's inbox",
                observed.waiting_for_room
            ));
        }
        // An inbox row waiting for admission is committed, its sender known:
        // it holds that sender's task starts only ([`Self::undecided`]).
        None
    }

    /// The inbox rows waiting for admission and the senders whose task
    /// starts they hold, as `atem status` says it (`None`: none, or the
    /// store isn't loaded).
    pub fn holding(&self) -> Option<String> {
        let observed = self.observed.as_ref().filter(|o| o.inbox > 0)?;
        // Their principals: `host:<host_id>`, or a native's
        // `member:<device_id>`.
        let senders: Vec<String> = observed
            .undecided
            .iter()
            .map(|sender| {
                if self.native {
                    format!("member:{sender}")
                } else {
                    format!("host:{sender}")
                }
            })
            .collect();
        Some(format!(
            "{} mailbox object(s) wait for admission, holding the tasks of {} only",
            observed.inbox,
            senders.join(", ")
        ))
    }

    /// The positions of the live dones (tests).
    #[cfg(test)]
    pub fn live_done_positions(&self) -> Vec<u64> {
        self.dones.iter().map(|d| d.call.position).collect()
    }

    /// The runtime.log lines not taken yet (alerts).
    pub fn take_lines(&mut self) -> Vec<String> {
        std::mem::take(&mut self.lines)
    }

    /// The alerts in this run: how many, and the latest's text.
    pub fn alerts(&self) -> (u64, Option<&str>) {
        (self.alerts_in_run, self.last_alert.as_deref())
    }

    /// The host's own mailbox as last announced on this link generation
    /// (none: none announced, or not since the link's last change, an
    /// identity change or a suspension).
    pub fn announced(&self) -> Option<&MailboxHead> {
        self.announced.as_ref()
    }

    /// For the state dump.
    pub fn dump(&self) -> Value {
        json!({
            "kind": if self.native { "native" } else { "host" },
            "announced": self.announced.as_ref().map(|a| json!({"mailbox_id": a.mailbox_id, "head": a.head})),
            "cursor": self.observed.as_ref().and_then(|o| o.cursor.as_ref()).map(|(id, at)| json!({"mailbox_id": id, "cursor": at})),
            "inbox": self.observed.as_ref().map(|o| o.inbox),
            "undecided": self.observed.as_ref().map(|o| o.undecided.iter().collect::<Vec<_>>()),
            "holding": self.holding(),
            "in_flight": self.in_flight.as_ref().map(|a| json!({"request_id": a.call.request_id, "after": a.call.after})),
            "sync_waits": self.sync_waits(),
            "open": self.open(),
            "closed": self.closed(),
            "reset": self.reset,
            "pages": self.pages,
            "drained": self.drained,
            "faults": self.faults,
            "resets": self.resets,
            "refusals": self.refusals,
            "timeouts": self.timeouts,
            "dones": self.dones.iter().map(|d| d.call.position).collect::<Vec<_>>(),
            "owed": self.observed.as_ref().map(|o| o.owed.clone()),
            "dones_sent": self.dones_sent,
            "dones_answered": self.dones_answered,
            "dones_refused": self.dones_refused,
            "retired_owed": self.retired_owed.iter().map(|(id, at)| json!({"mailbox_id": id, "position": at})).collect::<Vec<_>>(),
            "retired_refused": self.retired_refused,
            "refusals_echoed": self.refusals_echoed,
            "unsolicited": self.unsolicited,
            "identity_moved": self.moved,
            "suspended": self.suspended,
            "suspensions": self.suspensions,
        })
    }

    // ------------------------------------------------------------ inside

    fn retire(&mut self, request_id: String) {
        if self.retired.len() >= RETIRED_KEPT {
            self.retired.pop_front();
        }
        self.retired.push_back(request_id);
    }

    fn retire_live(&mut self) {
        if let Some(ask) = self.in_flight.take() {
            self.retire(ask.call.request_id);
        }
    }

    fn retire_all(&mut self) {
        self.retire_live();
        for id in self.live_done_ids() {
            self.retire_done(&id);
        }
    }

    fn live_done_ids(&self) -> Vec<String> {
        self.dones
            .iter()
            .map(|d| d.call.request_id.clone())
            .collect()
    }

    fn retire_done(&mut self, request_id: &str) {
        self.dones.retain(|d| d.call.request_id != request_id);
        if self.retired_dones.len() >= RETIRED_KEPT {
            self.retired_dones.pop_front();
        }
        self.retired_dones.push_back(request_id.to_string());
    }

    /// A Station fault: the gate closed until a page asked after it reads.
    fn fault(&mut self, code: &'static str) -> PageCheck {
        self.faults += 1;
        self.epoch += 1;
        self.resync = Some(Resync::Fault(code));
        self.stalled_at = Some(self.now);
        let text = if self.native {
            format!(
                "Station sent a native mailbox page it shouldn't ({code}); the native mailbox's gate part stays closed and the page is asked again"
            )
        } else {
            format!(
                "Station sent a mailbox page it shouldn't ({code}); host senders' gate stays closed and the page is asked again"
            )
        };
        self.alert(Alert::Fault, text);
        PageCheck::Fault(code)
    }

    /// An alert: counted for `atem status`, and a runtime.log line now when
    /// its kind's hour passed (with how many came since the last), else
    /// counted for the next.
    fn alert(&mut self, kind: Alert, text: String) {
        self.alerts_in_run += 1;
        self.last_alert = Some(text.clone());
        let now = self.now;
        let h = &mut self.alerts[kind as usize];
        let due = h
            .last
            .is_none_or(|last| now < last || now >= last.saturating_add(ALERT_EVERY_MS));
        if !due {
            h.counted += 1;
            return;
        }
        let more = std::mem::take(&mut h.counted);
        h.last = Some(now);
        let more = if more > 0 {
            format!(" ({more} more since the last such line)")
        } else {
            String::new()
        };
        self.lines.push(format!(
            "atem runtime: {text}{more}; at most one such line an hour"
        ));
    }

    /// The announcement against the store's cursor: another mailbox, or a
    /// head of the same one below the furthest position read (the cursor,
    /// or more while a rewind's re-read runs), is a reset.
    fn check_reset(&mut self) {
        let Some(announced) = &self.announced else {
            return;
        };
        let Some((id, at, read_to)) = self
            .observed
            .as_ref()
            .and_then(|o| o.cursor.as_ref().map(|(id, at)| (id, *at, o.read_to)))
        else {
            return;
        };
        // A head below the furthest position read (the cursor, or more
        // while a rewind's re-read runs) is the mailbox gone back.
        if *id != announced.mailbox_id || announced.head < at.max(read_to) {
            if !self.reset {
                eprintln!(
                    "atem runtime: {} was reset; reading it again from position 0",
                    if self.native {
                        "the native mailbox"
                    } else {
                        "host senders' mailbox"
                    }
                );
            }
            self.reset = true;
            self.retire_all();
        }
    }

    /// The host's cursor in the announced mailbox (none: not read).
    fn read(&self) -> Option<u64> {
        let announced = self.announced.as_ref()?;
        self.observed
            .as_ref()?
            .cursor
            .as_ref()
            .filter(|(id, _)| *id == announced.mailbox_id)
            .map(|(_, at)| *at)
    }

    fn behind(&self) -> bool {
        self.announced
            .as_ref()
            .is_some_and(|a| self.read().is_none_or(|at| at < a.head))
    }

    /// The sync the announced mailbox needs now, if any (the module docs:
    /// one live, none before a reset's mark or in a refusal's backoff;
    /// `paced` at most one a second, none in a stall's 30 s).
    fn ask(&mut self, paced: bool) {
        if self.in_flight.is_some() || self.moved || self.suspended || self.reset {
            return;
        }
        let (Some(link_gen), Some(socket), Some(announced), Some(observed)) = (
            self.link_gen,
            self.socket,
            self.announced.clone(),
            self.observed.clone(),
        ) else {
            return;
        };
        if let Some(at) = self.refused_at {
            if self.now < at.saturating_add(REFUSAL_BACKOFF_MS) {
                return;
            }
            self.refused_at = None;
        }
        if !(self.behind() || self.resync.is_some()) {
            return;
        }
        // Too many dones owed: none more until they are answered (O5).
        if observed.owed_count > MAX_OWED_DONES {
            return;
        }
        if paced {
            let within =
                |at: Option<u64>, ms: u64| at.is_some_and(|at| self.now < at.saturating_add(ms));
            if within(self.paced_at, HEADS_PACE_MS) || within(self.stalled_at, STALL_PAUSE_MS) {
                return;
            }
            self.paced_at = Some(self.now);
        }
        self.in_flight = Some(Ask {
            call: MailboxSync {
                request_id: fresh_request_id(),
                mailbox_id: announced.mailbox_id,
                after: self.read().unwrap_or(0),
            },
            link_gen,
            socket,
            identity: observed.identity,
            sent_at: self.now,
            epoch: self.epoch,
            sent: false,
        });
    }
}

#[cfg(test)]
#[path = "mailbox_tests.rs"]
mod tests;
