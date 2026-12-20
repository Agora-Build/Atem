//! A fake Station on the fake Astation's links (host-work-v1 §11.4): an
//! account's control feed and its heads, the host's own device-list fetch
//! and the reference acknowledgment ledger, answered as the agreed contract
//! says. It speaks only the shared core: every message it sends is made by
//! a builder of `atem_client::control::relay` (or `ledger`), and every call
//! the host sends is read by its strict reader, from the bytes the host
//! sent; the fake writes no wire JSON of its own.
//!
//! The test drives it: the `FakeStation` itself runs nothing in the
//! background ([`Pump`] puts it online on a thread of its own, when a test
//! asks). Make it before the
//! runtime starts (it takes the host's calls from then on:
//! [`FakeAstation::station_calls`]), then [`FakeStation::serve`] the
//! host's link: on a link it hasn't served it announces `heads` (as on
//! every (re)connection), then it answers every call the host sent so far
//! on the link the call came on, and announces `heads` again once 30
//! seconds passed (the heartbeat). [`FakeStation::next_call`] waits for
//! the host's next call and answers it.
//!
//! The heartbeat runs on the real clock, whenever `serve` or `next_call`
//! is called: a test that reads the link message by message (a slow
//! runner can take 30 s between two steps) silences it
//! ([`FakeStation::silence_heads`]) or reads past `heads` to the message
//! it wants.
//!
//! What it answers (§11.4):
//! - `control_sync`: the records after `after` of the account's one feed at
//!   this Station, ascending, as many as fit in one message (at most 64,
//!   and the whole message within 256 KiB: the builder's own bounds), with
//!   the feed's head and the Station's time, the call's `request_id` and
//!   `after` echoed (wire rule 11). A call for a feed that isn't the
//!   account's at this Station (another origin, a `feed_id` the account
//!   never had here) is refused, `control_sync_refused` ("One feed per
//!   account").
//! - A `control_sync` naming the account's feed from before a reset is
//!   refused, `control_sync_refused` (wire rule 11, as Astation decided on
//!   #164): [`StaleFeed::Refuse`], the default. [`StaleFeed::ServeCurrent`]
//!   is a Station that breaks the rule, for the host's defences: the
//!   account's current feed from position 0 (`after: 0` echoed), its
//!   `feed_id` not the call's, a page the host takes for no answer.
//! - `membership_fetch`: the device list's entries after `after`, as many
//!   as fit (at most 64, within 256 KiB), and its head.
//! - `control_ack`: no answer when the reference [`AckLedger`] counts it;
//!   `control_ack_refused` when it refuses the ack for its association on
//!   this link ([`AckRefusal::reply`]); nothing for any other refusal. The
//!   link's verified association is the host the fake was made for, its
//!   connection `link-<n>`. An ack is counted as it comes, even while the
//!   test waits for another call to hold ([`FakeStation::hold_call`];
//!   [`FakeStation::hold_ack`] holds one).
//! - [`FakeStation::refuse`]: that call answered with its typed refusal,
//!   nothing served or counted.
//! - [`FakeStation::serve_other_account`]: a Station that serves another
//!   account's data on this link ([`OTHER_ACCOUNT`]): its heads, feed and
//!   device list, as if the link were that account's.
//! - Bytes the shared reader refuses get no answer (kept in
//!   [`FakeStation::sent`]).
//! - [`FakeStation::suspend`] and [`FakeStation::restore`]: a Station that
//!   suspends the account's service (the delegated host-work design III.5;
//!   the `text`, the disclosure order and the host's 10 s drop are Atem's
//!   proposal (#120 7207832274), agreed with Astation (#120 7212501350 and
//!   7213560895)), as the built-in Station does for a disabled or unowned
//!   account: on a relay fake each channel the test names is closed
//!   `service_suspended` (B-3), the host's link gets the `service_suspended`
//!   notice (B-2) and is closed, and every new host connection's proof is
//!   refused `service_suspended` with the text (B-1, the relay's own:
//!   `FakeAstation::suspension`); on Astation's local link the notice, the
//!   link kept. While suspended the Station still announces its `heads`,
//!   every call gets its typed refusal (a mailbox sync or done too; a put no
//!   answer), and a proof that verifies gets the suspension's refusal (one
//!   that doesn't its verifier code). Built from the shared core's builders.
//! - [`FakeStation::require_proof`]: a Station that requires the host's
//!   fresh route proof on each link before it serves the link's calls (the
//!   delegated host-work design I.5.8, "Which host is calling": session-v1
//!   R9.7b's challenge, carried through Astation's local `:8080` proxy
//!   unchanged). It challenges a link it hasn't served, verifies the host's
//!   `host_route` with the shared verifier of the proxy kind (a forwarded
//!   proof is never a relay route) against its own device list,
//!   answers the verdict, and only then serves the link's calls and
//!   announces its `heads` there; until then every call gets its typed
//!   refusal. Off (the default) it needs no proof, as before.
//!   [`FakeStation::challenge`] asks a fresh challenge on a link (as
//!   Astation's forwarder does 30 s after a verdict, agreed on #120
//!   7237859171), [`FakeStation::suspend_at_proof`] suspends the account
//!   at the proof only (B-1, no notice: a link that never proved), and
//!   [`FakeStation::lose_verdicts`] loses the next verdicts on their way
//!   (none reaches the host, and the link isn't served).
//!   [`FakeStation::require_relay_proof`] is the same on a relay link, for
//!   a relay proof: the link's first challenge is the relay's own at
//!   connect, its verdict the relay plan's (none with
//!   `Reply::AstationFirst { ok: None, .. }`: the Station's admission
//!   unavailable) or, with `Reply::Station`, the Station's (the relay hands
//!   it the challenge's nonce and the proof), and the Station challenges
//!   again on the same socket only when the test says (session-v1 R9.7b's
//!   fresh challenge, Astation PR #268). On Astation's local link the
//!   Station's first challenge goes once Astation authenticated the link.
//! - `host_features` (#120 7428460136, agreed with Astation): the host's
//!   announcement of what the connection supports, read with the shared
//!   strict reader (`atem_client::host_features`), taken only on a link
//!   whose latest proof verified (its `host_route_ok` sent); one before
//!   any proof, after a refused, suspended or lost one, or one the reader
//!   refuses is ignored, and kept as ignored
//!   ([`FakeStation::host_features`]). A new challenge or proof on the
//!   link, a refusal, a suspension and the link's end retire it. Once a
//!   suspended account is restored, a link the Station kept (Astation's
//!   local link) is challenged afresh 30 s after its last verdict (as
//!   Astation's forwarder does), and again every 5 s until the host
//!   proves: the host proves again and announces again. The nonces of the
//!   earlier of those challenges stay good until a proof comes, so a slow
//!   host's proof of one of them isn't refused (the host answers one at a
//!   time and ignores the others).
//!
//! Unlock custody's slots (e2e-encryption.md "Unlock custody (#234)", "The
//! Station"; the custody plan's row 7(d)), modelled by the shared core's
//! reference store (`atem_client::custody::ReferenceStore`, one atomic step
//! per slot):
//! - `custody_put`: judged by `custody::put_check` against the Station's
//!   own device list of the host's account, for the link's host (the host
//!   the fake was made for), and answered `custody_put_result` built by the
//!   shared builder (`CustodyPutResult::of_answer`), `stored` the slot's
//!   object verbatim. Only on a link the Station serves: with
//!   [`FakeStation::require_proof`], a link that hasn't proved its host
//!   gets no answer (no refusal frame for a put, plan ruling O20), and
//!   while suspended no put is answered. A frame the shared reader refuses
//!   gets no answer.
//! - The deletions (`custody::keeps`) at every change of the Station's
//!   list ([`FakeStation::set_log`]) and before each put.
//! - Switches: [`FakeStation::lose_custody_results`] (the next answers
//!   lost, their effect kept), [`FakeStation::restore_custody`] (a slot
//!   holding given bytes, no check: a Station restored from a backup, or an
//!   older core's store) and [`FakeStation::inject_custody`] (a copy put in
//!   the slot it names with no check: a forgery, or a copy the host never
//!   wrote).
//!
//! Host senders' mailboxes (host-work-v1 §11.5, "The mailbox calls"),
//! read and answered with `atem_client::host_mail::mailbox`'s readers and
//! builders only:
//! - One mailbox per receiving host and trust generation (rule 2), its
//!   `mailbox_id` a UUID v4 minted with it and never reused; `heads` carry
//!   the calling host's own only on a link whose `host_features` listing
//!   `host.senders` the Station took after the link's latest proof
//!   verified ([`FakeStation::announced`], per name), and go at once when
//!   the host announces it or an object is stored there (unless silenced).
//! - The host's native mailbox (designs/offline-tasks.md §2.4): one per
//!   receiving host and trust generation, its own `mailbox_id`; `heads`
//!   carry its head (`native_mailbox`) only on a link whose `host_features`
//!   listing `host.native_mail` the Station took, as for `host.senders`
//!   (both names in one message, each retired with it). The host's
//!   `mailbox_sync` and `mailbox_done` naming it are served as host
//!   senders' mailbox's are (rules 4 and 5; rule 1 extended to the host's
//!   own two mailboxes). Objects get there by a phone's put
//!   ([`FakeStation::put_native`], as over its HTTPS carrier, §2.2): the
//!   shared core's `native_put_check` on the Station's own list (the
//!   sender a current native holding `control` whose key signed it, to a
//!   current host; the times), then idempotency on `(device_id, id)` by
//!   `object_hash` while stored (`id_reused` for other bytes); natives'
//!   quotas aren't modelled. [`FakeStation::store_native`] stores an object
//!   with no intake check (a Station that skips its checks, §2.5).
//!   [`FakeStation::reset_native_mailbox`] mints a new `mailbox_id`. A
//!   native sync or done on a link that hasn't announced
//!   `host.native_mail` since its latest proof verified (judged as when
//!   it was sent: a link that ended had its announcement until its end) is
//!   answered as any (rule 1 authorizes the calls, not the announcement)
//!   and counted ([`FakeStation::native_calls_unannounced`]): a host
//!   learns its native mailbox only from `heads` that carry it, so it
//!   never makes one.
//! - Puts ([`FakeStation::put`], from a sending host the test plays, as
//!   over its own link): rule 1 (the object's sender is the calling host,
//!   a current host of the account at that generation; its account and
//!   genesis the link's), then rule 3 (the recipient a current host at that
//!   generation; the times; idempotency on `(calling host, body.id)` by
//!   `object_hash` while stored, `id_reused` for other bytes; the quotas,
//!   [`MailboxQuota`] per sending host, receiving host and account, on
//!   each object's bytes as received, or [`FakeStation::refuse_quota`]).
//!   A put it can't read gets no answer (dropped, counted). Capacity
//!   reserved for control objects isn't modelled.
//! - `mailbox_sync` (rule 4): the first stored object after `after`, the
//!   page's `through` covering every position up to the next stored one
//!   (done or expired positions included), or to the head; a reset's form
//!   when `after` is beyond the head. Objects expire on the Station's clock.
//! - `mailbox_done` (rule 5): only on the receiving host's own link (its
//!   association's mailbox); removes the object, its key freed, and is
//!   answered the same when nothing is there.
//! - A `mailbox_done` (never a sync) naming the host's own mailbox (host
//!   senders' or native) at an earlier trust generation than its link's
//!   association is served as any done, as Astation's Station does
//!   (Astation's answer (b) to the owed dones at a re-verify, #120
//!   7808168877), on a link of the same account; on a link the fake
//!   associates with another account ([`FakeStation::serve_other_account`])
//!   it is refused ([`FakeStation::earlier_dones`] lists them).
//! - Any other call naming another mailbox (another host's, or the host's
//!   own from before a reset or under its earlier trust generation) is refused
//!   (`mailbox_sync_refused`, `mailbox_done_refused`); so is every one while
//!   [`FakeStation::refuse_mailbox`] says. A refusal echoes the refused
//!   call's `mailbox_id` toward a link that announced `host.native_mail`
//!   (judged as when the call was sent), as Astation's Station does (#120
//!   7808168877), and toward no other.
//! - Switches: [`FakeStation::drop_stored`] and
//!   [`FakeStation::drop_done_results`] (the next answers lost, their
//!   effect kept), [`FakeStation::reset_mailbox`] (a new `mailbox_id`) and
//!   [`FakeStation::roll_back_mailbox`] (the head back under the same id, a
//!   Station fault); a page delivered late is a held call
//!   ([`FakeStation::hold_mailbox`]) answered later.
//!   [`FakeStation::store_unchecked`] stores an object with no intake check
//!   (a Station that misroutes).
//!
//! What a well-behaved Station never does, for the host's defences:
//! [`FakeStation::heads_with`] (heads naming any feeds, another origin's
//! included), [`FakeStation::heads_naming_the_mailbox`] (the host's mailbox
//! on a link that didn't announce `host.senders`: a Station that sends it
//! to every host), [`FakeStation::append_gap`] (positions left out, which §11.4
//! allows) and [`FakeStation::truncate`] (the feed rolled back under the
//! same `feed_id`: a head below the host's cursor). Messages outside the
//! contract (over 256 KiB, not strict JSON, a record the parser refuses)
//! the builders can't make: a test sends those bytes itself
//! ([`FakeAstation::send`]).
#![allow(dead_code)]

use super::astation::{FakeAstation, LinkSender, RelayNonces};
use super::r9log::{TestLog, auth, secret};
use atem_client::control::relay::{MAX_FEED_RECORDS, MAX_FETCH_ENTRIES};
use atem_client::control::{
    AckLedger, AckRefusal, CallRefused, ControlAbout, ControlAck, ControlAction, ControlBody,
    ControlFeed, ControlPrincipal, ControlRecord, ControlSigner, ControlSync, ControlSyncResult,
    FeedEntry, FeedHead, Heads, LinkAssociation, MembershipFetch, MembershipFetchResult,
    RefusalCode, RefusedCall, RelayError, ToStation, build_control, principal_key_of,
};
use atem_client::control::{CustodyPut, CustodyPutResult};
use atem_client::control::{HeadsWithMailbox, MailboxHead};
use atem_client::custody::{ReferenceStore, Slot, slot_of};
use atem_client::encoding::Hash32;
pub use atem_client::host_features::{HOST_NATIVE_MAIL, HOST_SENDERS};
use atem_client::host_features::{HostFeatures, is_host_features};
use atem_client::host_mail::MailBody;
use atem_client::host_mail::mailbox::{
    MailboxCallRefused, MailboxDone, MailboxDoneResult, MailboxEntry, MailboxPut,
    MailboxPutRefused, MailboxRefusedCall, MailboxStored, MailboxSync, MailboxSyncResult,
    MailboxToStation, PutRefusal, is_mailbox_op, object_hash,
};
use atem_client::host_route::{
    HostChallenge, HostRoute, HostRouteRefusal, RelayReply, RouteKind, verify_host_route_message_as,
};
use atem_client::membership::{Head, Membership};
use atem_client::{KeyProvider, SignedObject, SoftwareKeys};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The account whose data the fake serves when told to
/// ([`FakeStation::serve_other_account`]).
pub const OTHER_ACCOUNT: &str = "acct-fake-station-other";

/// The Station's heartbeat: `heads` every 30 seconds (§11.4).
const HEARTBEAT: Duration = Duration::from_secs(30);

/// The longest [`FakeStation::next_call`] waits; it only bounds a failure.
const WAIT: Duration = Duration::from_secs(60);

/// A fresh challenge on a link the Station kept through a suspension goes
/// this long after the link's last verdict (Astation's forwarder's 30 s,
/// #120 7237859171, and a margin), and again this often until the host
/// proves (one it takes as too early is ignored, never queued). The
/// nonces of the last [`KEPT_NONCES`] such challenges stay good until a
/// proof comes: a slow host's proof of an earlier one may still be on its
/// way (the host answers one challenge at a time and ignores the others).
const FRESH_CHALLENGE: Duration = Duration::from_secs(31);
const FRESH_CHALLENGE_AGAIN: Duration = Duration::from_secs(5);
const KEPT_NONCES: usize = 8;

/// What a `control_sync` naming the account's feed from before a reset
/// gets (the module docs).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleFeed {
    /// `control_sync_refused`: wire rule 11, as Astation decided on #164.
    Refuse,
    /// A Station that breaks the rule: the account's current feed from
    /// position 0 (`after: 0`: a cursor belongs to a feed), as for a call
    /// with no `feed_id`. The page names another feed than the call, so it
    /// doesn't answer it (`ControlSyncResult::answers`).
    ServeCurrent,
}

/// A call of the host's the fake took and hasn't answered
/// ([`FakeStation::hold_call`]).
#[derive(Debug)]
pub struct Held {
    link: u64,
    bytes: String,
}

impl Held {
    /// The call, as the shared reader reads it.
    pub fn call(&self) -> Result<ToStation, RelayError> {
        ToStation::decode(self.bytes.as_bytes())
    }

    /// The link it came on.
    pub fn link(&self) -> u64 {
        self.link
    }

    /// The call as the shared mailbox reader reads it (host-work-v1
    /// §11.5).
    pub fn mailbox(&self) -> Result<MailboxToStation, RelayError> {
        MailboxToStation::decode(self.bytes.as_bytes())
    }
}

/// The Station's limits on mailbox objects (design II.4.3's starting
/// limits, whichever comes first), on the encoded bytes of each object:
/// stored per sending host, per receiving host's mailbox and per account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MailboxQuota {
    pub per_sender: usize,
    pub per_sender_bytes: usize,
    pub per_mailbox: usize,
    pub per_mailbox_bytes: usize,
    pub per_account: usize,
    pub per_account_bytes: usize,
}

impl Default for MailboxQuota {
    /// 128 objects or 32 MiB per sending host, 256 objects or 64 MiB per
    /// receiving host, 1,024 objects or 256 MiB per account (design
    /// II.4.3).
    fn default() -> Self {
        MailboxQuota {
            per_sender: 128,
            per_sender_bytes: 32 << 20,
            per_mailbox: 256,
            per_mailbox_bytes: 64 << 20,
            per_account: 1024,
            per_account_bytes: 256 << 20,
        }
    }
}

/// A receiving host's mailbox at this Station (§11.5 rule 2).
#[derive(Debug, Clone)]
struct Mailbox {
    mailbox_id: String,
    /// The last position given (0: none).
    head: u64,
    /// The objects stored, by position.
    stored: BTreeMap<u64, Stored>,
}

/// An object stored in a mailbox.
#[derive(Debug, Clone)]
struct Stored {
    /// Its key (rule 3): the calling host and the body's `id`.
    sender: String,
    id: String,
    /// Its identity (`object_hash`).
    hash: Hash32,
    expires_at: u64,
    /// The encoded bytes charged.
    bytes: usize,
    object: SignedObject,
}

/// A host's `host_route` on a link ([`FakeStation::require_proof`]): the
/// challenge's nonce, the bytes the host sent and the shared verifier's
/// verdict.
#[derive(Debug, Clone)]
pub struct ProofSeen {
    pub link: u64,
    /// `None`: no challenge was open on the link.
    pub nonce: Option<[u8; 32]>,
    pub message: String,
    pub verdict: Result<HostRoute, HostRouteRefusal>,
}

/// A `host_features` the host sent ([`FakeStation::host_features`]): its
/// link, its bytes and what the Station did with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeaturesSeen {
    pub link: u64,
    pub message: String,
    pub taken: FeaturesTaken,
}

/// What the Station did with a `host_features` (#120 7428460136).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeaturesTaken {
    /// Taken: the link's latest proof verified. Its `heads` carry the
    /// host's mailbox once it announced `host.senders`, and its native
    /// mailbox once it announced `host.native_mail`, until a new challenge
    /// or proof, a refusal, a suspension or the link's end retires it.
    Recorded,
    /// Ignored: no verified proof on the link (none yet, its latest one
    /// refused, suspended or its verdict lost, or retired since by a new
    /// challenge, a suspension or the link's end).
    NotProved,
    /// Ignored: the shared reader refuses it (its error's code).
    Invalid(&'static str),
}

/// What a link's proof must name ([`FakeStation::require_proof`]), and
/// its kind: the proxy kind through Astation's local link, the relay kind
/// on a relay link ([`FakeStation::require_relay_proof`]).
struct ProofRule {
    room: String,
    atem_id: String,
    kind: RouteKind,
}

/// One account at this Station: its device list and its one control feed
/// (§11.4, "One feed per account").
struct Account {
    account_id: String,
    genesis_hash: Hash32,
    /// The device list from its genesis (`seq` n is `entries[n - 1]`).
    entries: Vec<SignedObject>,
    /// The same list, verified (a proof is checked against it, and the
    /// mailbox's puts: who is a current host; entries stored beyond it
    /// aren't in it).
    membership: Membership,
    head: Head,
    /// How many feeds the account had here (a reset mints the next): its
    /// `n`th `feed_id` is `feed_id(origin, account, n)`.
    feeds: u64,
    feed_id: String,
    /// The feed's records with their `feed_seq`, ascending.
    records: Vec<(u64, ControlRecord)>,
    /// Positions left out before the next record ([`FakeStation::append_gap`]).
    gap: u64,
}

impl Account {
    fn of(origin: &str, log: &TestLog) -> Account {
        let account_id = log.account.clone();
        Account {
            feed_id: feed_id(origin, &account_id, 1),
            account_id,
            genesis_hash: log.genesis_hash(),
            entries: log.entries.iter().map(|e| e.object().clone()).collect(),
            membership: log.log.clone(),
            head: log.log.head(),
            feeds: 1,
            records: Vec::new(),
            gap: 0,
        }
    }

    /// The feed's head: its last record's position (0: none).
    fn feed_head(&self) -> u64 {
        self.records.last().map_or(0, |(seq, _)| *seq)
    }
}

/// A UUID v4 from `parts` (deterministic: a run repeats).
fn uuid_v4(parts: &[&str]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(parts.join("\n"));
    let bytes: [u8; 16] = digest[..16].try_into().unwrap();
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

/// The `feed_id` of an account's `n`th feed at `origin`.
fn feed_id(origin: &str, account_id: &str, n: u64) -> String {
    uuid_v4(&["atem fake station feed", origin, account_id, &n.to_string()])
}

/// The key of `service:<service>` as [`TestLog`] makes it (Ed25519 from
/// `secret("<service> auth")`): a Station holds its integrations' keys.
fn service_key(service: &str) -> SoftwareKeys {
    let mut keys = SoftwareKeys::new();
    keys.insert_ed25519(auth(service), &secret(&format!("{service} auth")));
    keys
}

fn refusal(call: RefusedCall) -> Value {
    CallRefused {
        call,
        code: RefusalCode::Forbidden,
    }
    .to_json()
    .expect("a refusal")
}

fn slot(call: RefusedCall) -> usize {
    match call {
        RefusedCall::ControlSync => 0,
        RefusedCall::MembershipFetch => 1,
        RefusedCall::ControlAck => 2,
    }
}

/// The message of as many of `max` items as fit: `build(n)` for the
/// largest `n ≤ max` the builder accepts (it refuses a message over 256
/// KiB, `too_large`). Size grows with `n`, so a binary search finds it.
fn fit(max: usize, build: impl Fn(usize) -> Result<Value, RelayError>) -> Value {
    let fits = |n| match build(n) {
        Ok(_) => true,
        Err(RelayError::TooLarge) => false,
        Err(e) => panic!("the builder refuses the fake's message: {e}"),
    };
    let (mut lo, mut hi) = (0, max);
    if !fits(hi) {
        // `lo` fits (an empty page does), `hi` doesn't.
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            if fits(mid) {
                lo = mid;
            } else {
                hi = mid;
            }
        }
        hi = lo;
    }
    build(hi).expect("a message within the bound")
}

/// The fake Station (the module docs give its rules).
pub struct FakeStation {
    /// The Station's exact origin.
    origin: String,
    /// The host it serves: the link's verified association.
    host_id: String,
    host_trust_gen: u64,
    /// The host's calls, from the fake Astation, and where answers go.
    calls: mpsc::Receiver<(u64, String)>,
    out: LinkSender,
    /// The calling host's account, and the one served when told to.
    own: Account,
    other: Account,
    other_on: bool,
    /// The reference acknowledgment ledger of the host's account here.
    ledger: AckLedger,
    ack_refusals: Vec<AckRefusal>,
    refusing: [bool; 3],
    stale: StaleFeed,
    silent: bool,
    /// The Station's clock (ms): fixed by the test, else the wall clock.
    time: Option<u64>,
    /// The link served, and when it last got `heads`.
    link: Option<u64>,
    last_heads: Option<Instant>,
    /// Every call the host sent, as its bytes, and the link it came on.
    sent: Vec<String>,
    sent_on: Vec<u64>,
    /// Links before this one were associated with an identity of the host
    /// that has moved on ([`FakeStation::reassociate`]): their acks are
    /// refused.
    retired_below: u64,
    /// Records signed so far (their `record_id`s).
    minted: u64,
    /// While set, each link must prove its host first
    /// ([`FakeStation::require_proof`]): the challenges open, by link, the
    /// links where a proof ever verified (the Station's `heads` go there
    /// from then on, suspended or not; never retired, unlike `verified`
    /// below), and every proof the host sent.
    proof: Option<ProofRule>,
    /// Proofs that came while no proof was required (a relay identity
    /// room's at connect, `FakeAstation::start_with_relay`): unanswered,
    /// kept for a rule set later, which judges them then.
    unruled: Vec<(u64, String)>,
    challenges: HashMap<u64, [u8; 32]>,
    ever_verified: HashSet<u64>,
    proofs: Vec<ProofSeen>,
    /// The links the Station challenged itself, and the nonces of the
    /// relay's challenges at connect that are the Station's (a relay fake's
    /// `Reply::Station`).
    challenged: HashSet<u64>,
    relay_nonces: RelayNonces,
    /// The links whose latest proof verified (its `host_route_ok` sent),
    /// until a new challenge or proof there, a suspension or the link's
    /// end; the links among them whose `host_features` the Station took,
    /// with the names it listed that this build defines (`host.senders`:
    /// their `heads` carry the host's mailbox; `host.native_mail`: its
    /// native mailbox); and every `host_features` the host sent (#120
    /// 7428460136).
    verified: HashSet<u64>,
    announced: HashMap<u64, Vec<String>>,
    /// What each link that ended had announced until its end.
    announced_at_end: HashMap<u64, Vec<String>>,
    features: Vec<FeaturesSeen>,
    /// When the last verdict went on each link, and the fresh challenges
    /// owed on links the Station kept through a suspension, due then (once
    /// restored).
    verdict_at: HashMap<u64, Instant>,
    reprove: HashMap<u64, Instant>,
    /// The nonces of the earlier fresh challenges on a kept link, still
    /// good until a proof comes there ([`KEPT_NONCES`]).
    reprove_nonces: HashMap<u64, Vec<[u8; 32]>>,
    /// The host's trust generation its links below `retired_below` are
    /// associated with ([`FakeStation::reassociate`]): their mailbox calls
    /// name that generation's mailbox.
    prior_gen: u64,
    /// Host senders' mailboxes, by receiving `(host_id, host_trust_gen)`
    /// (§11.5 rule 2), and how many were minted (a new `mailbox_id` each).
    mailboxes: BTreeMap<(String, u64), Mailbox>,
    mailboxes_minted: u64,
    /// Native mailboxes (designs/offline-tasks.md §2.1), by receiving
    /// `(host_id, host_trust_gen)`, and how many were minted (a new
    /// `mailbox_id` each).
    native_mailboxes: BTreeMap<(String, u64), Mailbox>,
    native_minted: u64,
    /// Native syncs and dones on a link that hasn't announced
    /// `host.native_mail` since its latest proof verified.
    native_unannounced: u64,
    /// The dones naming this host's own mailbox at an earlier trust
    /// generation than their link's association (Astation's answer (b),
    /// #120 7808168877): `(link, mailbox_id, position, served)`.
    earlier_dones: Vec<(u64, String, u64, bool)>,
    quota: MailboxQuota,
    refuse_quota: bool,
    /// The mailbox calls refused while on: `mailbox_sync`, `mailbox_done`.
    refusing_mailbox: [bool; 2],
    /// How many of the next `mailbox_stored` and `mailbox_done_result` are
    /// lost (their effect kept).
    drop_stored: u64,
    drop_done_results: u64,
    /// Puts the Station couldn't read (dropped unanswered, rule 3).
    puts_dropped: u64,
    /// The account's service suspended here (III.5): the text, while it
    /// is; the relay's refusal of new host connections (a relay fake's),
    /// and whether the links are a relay's.
    suspended: Option<String>,
    relay_suspension: super::astation::Suspension,
    relay: bool,
    /// The verdicts on the host's next proofs lost on their way
    /// ([`FakeStation::lose_verdicts`]).
    lost_verdicts: u64,
    /// Unlock custody's slots of the host's account (#234), the shared
    /// core's reference store; how many of the next answers are lost; and
    /// every answer the Station made, by link (sent or lost).
    custody: ReferenceStore,
    lost_custody_results: u64,
    custody_answers: Vec<(u64, CustodyPutResult)>,
}

impl FakeStation {
    /// The Station at `origin` (exact, as `normalize_relay` writes it) of
    /// `log`'s account, serving the host `host_id` in `host_trust_gen` on
    /// `astation`'s links: its feed empty, its device list `log`'s. One per
    /// origin and account in a test (feed and record ids are derived from
    /// them, so a run repeats).
    pub fn new(
        astation: &FakeAstation,
        origin: &str,
        log: &TestLog,
        host_id: &str,
        host_trust_gen: u64,
    ) -> FakeStation {
        let own = Account::of(origin, log);
        let mut other_log = TestLog::genesis(OTHER_ACCOUNT, &secret("fake station other account"));
        other_log.add_host(host_id, host_trust_gen, &secret("fake station other host"));
        let ledger = AckLedger::new(origin, &own.account_id, own.genesis_hash)
            .expect("an exact origin and an account id");
        FakeStation {
            origin: origin.to_owned(),
            host_id: host_id.to_owned(),
            host_trust_gen,
            calls: astation.station_calls(),
            out: astation.sender(),
            other: Account::of(origin, &other_log),
            own,
            other_on: false,
            ledger,
            ack_refusals: Vec::new(),
            refusing: [false; 3],
            stale: StaleFeed::Refuse,
            silent: false,
            time: None,
            link: None,
            last_heads: None,
            sent: Vec::new(),
            sent_on: Vec::new(),
            retired_below: 0,
            minted: 0,
            proof: None,
            unruled: Vec::new(),
            challenges: HashMap::new(),
            ever_verified: HashSet::new(),
            proofs: Vec::new(),
            challenged: HashSet::new(),
            relay_nonces: astation.relay_nonces(),
            verified: HashSet::new(),
            announced: HashMap::new(),
            announced_at_end: HashMap::new(),
            features: Vec::new(),
            verdict_at: HashMap::new(),
            reprove: HashMap::new(),
            reprove_nonces: HashMap::new(),
            prior_gen: host_trust_gen,
            mailboxes: BTreeMap::new(),
            mailboxes_minted: 0,
            native_mailboxes: BTreeMap::new(),
            native_minted: 0,
            native_unannounced: 0,
            earlier_dones: Vec::new(),
            quota: MailboxQuota::default(),
            refuse_quota: false,
            refusing_mailbox: [false; 2],
            drop_stored: 0,
            drop_done_results: 0,
            puts_dropped: 0,
            suspended: None,
            relay_suspension: astation.suspension(),
            relay: astation.is_relay(),
            lost_verdicts: 0,
            custody: ReferenceStore::default(),
            lost_custody_results: 0,
            custody_answers: Vec::new(),
        }
    }

    /// The Station suspends the account's service (the module docs; III.5):
    /// on a relay fake the channels `channels` names are closed
    /// `service_suspended` (B-3), the host's link gets the notice (B-2) and
    /// is closed, and new host connections are refused at their proof
    /// (B-1); on Astation's local link the notice, the link kept. Until
    /// [`FakeStation::restore`].
    pub fn suspend(&mut self, text: &str, channels: &[&str]) {
        self.suspend_with(text, channels, true);
    }

    /// [`FakeStation::suspend`], but a relay link is left open after the
    /// notice: a Station that doesn't close it (the host drops it).
    pub fn suspend_leaving_the_link(&mut self, text: &str) {
        self.suspend_with(text, &[], false);
    }

    fn suspend_with(&mut self, text: &str, channels: &[&str], close: bool) {
        self.suspended = Some(text.to_owned());
        if self.relay {
            *self.relay_suspension.lock().unwrap() = Some(text.to_owned());
        }
        self.retire_suspended();
        // The link served, else the fake's newest (a host whose Station
        // calls it never served: the hook off).
        let Some(link) = self.link.or_else(|| self.out.latest()) else {
            return;
        };
        for channel in channels {
            let close = serde_json::json!({"type": "channel", "event": "close",
                "channel": channel, "reason": "service_suspended"});
            self.out.send(link, close.to_string());
        }
        let notice = atem_client::station_notice::ServiceSuspended::new(text)
            .expect("a valid text")
            .to_json()
            .to_string();
        self.out.send(link, notice);
        if self.relay && close {
            self.out.close(link);
            self.link = None;
        }
    }

    /// The account's service suspended at the route proof only (III.5,
    /// B-1): a proof that verifies is refused `service_suspended` with
    /// `text` and the links' calls are refused, with no notice and no link
    /// closed: an account suspended before the link proved its host (on
    /// Astation's local link, before its first proof). Until
    /// [`FakeStation::restore`].
    pub fn suspend_at_proof(&mut self, text: &str) {
        self.suspended = Some(text.to_owned());
        if self.relay {
            *self.relay_suspension.lock().unwrap() = Some(text.to_owned());
        }
        self.retire_suspended();
    }

    /// The verdicts on the host's next `n` proofs are lost on their way: the
    /// host gets none, and the link isn't served for them (a forwarding
    /// attempt held). Each proof is still checked and kept
    /// ([`FakeStation::proofs`]).
    pub fn lose_verdicts(&mut self, n: u64) {
        self.lost_verdicts = n;
    }

    /// The account's service again (III.5, "Re-enabling"): new host
    /// connections are routed on their proof again, and the links' calls
    /// served. A link the Station kept through the suspension whose proof
    /// had verified (Astation's local link) is challenged afresh 30 s after
    /// its last verdict (the module docs), as it is served.
    pub fn restore(&mut self) {
        self.suspended = None;
        *self.relay_suspension.lock().unwrap() = None;
    }

    /// The account's service is suspended here now.
    pub fn is_suspended(&self) -> bool {
        self.suspended.is_some()
    }

    /// From now on a link's calls are served only after the host proved on
    /// it which host it is (the module docs): on a link it hasn't served
    /// yet the Station sends `host_challenge` for `room` (instead of its
    /// `heads`) and expects the proof for `room` and `atem_id` (the host's
    /// relay room and `atem_id`, as a relay checks them).
    pub fn require_proof(&mut self, room: &str, atem_id: &str) {
        self.proof = Some(ProofRule {
            room: room.to_owned(),
            atem_id: atem_id.to_owned(),
            kind: RouteKind::Proxy,
        });
        self.judge_unruled();
    }

    /// On a relay fake: from now on a link's calls are served, and its
    /// `heads` announced, only once a relay proof for `room` and `atem_id`
    /// verified on it (session-v1 R9.7b). The link's first challenge is the
    /// relay's own, at connect. Its proof is answered by the relay fake's
    /// plan (`Reply::AstationFirst { ok: None, .. }`: no verdict, the
    /// Station's admission unavailable) or, with `Reply::Station`, by this
    /// Station: the relay hands it the challenge's nonce and the proof, and
    /// it checks the proof with the relay's verifier and answers the
    /// verdict, the relay sending none of its own. The Station asks a fresh
    /// challenge on the same socket only when the test says
    /// ([`FakeStation::challenge`], as the Station does 65 s after the
    /// failed attempt, Astation PR #268), and checks and answers its proof
    /// the same way.
    pub fn require_relay_proof(&mut self, room: &str, atem_id: &str) {
        self.proof = Some(ProofRule {
            room: room.to_owned(),
            atem_id: atem_id.to_owned(),
            kind: RouteKind::Relay,
        });
        self.judge_unruled();
    }

    /// The proofs kept while no proof was required, judged now under the
    /// rule just set (a relay identity room's proof at connect, the host's
    /// link still up).
    fn judge_unruled(&mut self) {
        for (link, message) in std::mem::take(&mut self.unruled) {
            if !self.out.ended(link) {
                self.on_proof(link, message);
            }
        }
    }

    /// A fresh `host_challenge` on `link` now, for the room
    /// [`FakeStation::require_proof`] named (the Station asking again).
    pub fn challenge(&mut self, link: u64) {
        let challenge = self.fresh_challenge(link);
        self.out.send(link, challenge.to_json().to_string());
    }

    /// `before` (Astation's own message, as its `authenticated`) and right
    /// behind it a fresh `host_challenge` on `link` (as
    /// [`FakeStation::challenge`]), in one write: the host reads them
    /// together, as a challenge Astation's proxy forwards right after
    /// Astation's reply.
    pub fn challenge_behind(&mut self, link: u64, before: String) {
        let challenge = self.fresh_challenge(link);
        self.out
            .send_all(link, vec![before, challenge.to_json().to_string()]);
    }

    /// A challenge on `link` for the required room, open from now: the
    /// link's announcement retired (#120 7428460136), and a relay's
    /// challenge at connect still open there superseded.
    fn fresh_challenge(&mut self, link: u64) -> HostChallenge {
        let room = &self.proof.as_ref().expect("require_proof first").room;
        let challenge = HostChallenge::new(room);
        self.retire(link);
        self.challenged.insert(link);
        self.relay_nonces.lock().unwrap().remove(&link);
        self.reprove_nonces.remove(&link);
        self.challenges.insert(link, challenge.nonce);
        challenge
    }

    /// Every `host_route` the host sent so far (read by
    /// [`FakeStation::serve`] and the others as they come), in order.
    pub fn proofs(&self) -> &[ProofSeen] {
        &self.proofs
    }

    /// Every `host_features` the host sent so far (read by
    /// [`FakeStation::serve`] and the others as they come), in order, with
    /// what the Station did with it.
    pub fn host_features(&self) -> &[FeaturesSeen] {
        &self.features
    }

    /// Whether `link`'s latest proof verified (its `host_route_ok` sent)
    /// and nothing retired it since: a new challenge or proof there, a
    /// suspension or the link's end.
    pub fn verified(&mut self, link: u64) -> bool {
        self.retire_if_ended(link);
        self.verified.contains(&link)
    }

    /// Whether `link` had announced `name` when a call of it now read was
    /// sent: [`FakeStation::announced`] for a live link; for one that
    /// ended (calls are read after they arrive, and a link's calls all
    /// arrive before its end), what it announced until its end.
    fn announced_when_sent(&mut self, link: u64, name: &str) -> bool {
        self.announced(link, name)
            || (self.out.ended(link)
                && self
                    .announced_at_end
                    .get(&link)
                    .is_some_and(|names| names.iter().any(|n| n == name)))
    }

    /// Whether `link` announced `name` (#120 7428460136;
    /// designs/offline-tasks.md §2.4): the latest `host_features` the
    /// Station took on it lists `name`, taken after the link's latest proof
    /// verified, and nothing retired it since. With `host.senders` its
    /// `heads` carry the host's mailbox, with `host.native_mail` its native
    /// mailbox.
    pub fn announced(&mut self, link: u64, name: &str) -> bool {
        self.retire_if_ended(link);
        self.announced
            .get(&link)
            .is_some_and(|names| names.iter().any(|n| n == name))
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The served account's current `feed_id`.
    pub fn feed_id(&self) -> &str {
        &self.served().feed_id
    }

    /// The served account's feed: each record with its `feed_seq`,
    /// ascending.
    pub fn records(&self) -> Vec<(u64, &ControlRecord)> {
        self.served()
            .records
            .iter()
            .map(|(seq, record)| (*seq, record))
            .collect()
    }

    /// The reference ledger of the host's account at this Station: what it
    /// counted of the host's acks.
    pub fn acks(&self) -> &AckLedger {
        &self.ledger
    }

    /// The acks the ledger refused, in order.
    pub fn ack_refusals(&self) -> &[AckRefusal] {
        &self.ack_refusals
    }

    /// Every Station call the fake has read so far (by
    /// [`FakeStation::serve`] or [`FakeStation::next_call`]), as the bytes
    /// the host sent, in order: a call that arrived but wasn't served yet
    /// isn't here, so serve before comparing. What reaches the fake is a
    /// text frame the fake Astation reads as JSON, or one that names a
    /// Station call (`"control_sync"`, `"control_ack"`,
    /// `"membership_fetch"`, or a mailbox call: `"mailbox_sync"`,
    /// `"mailbox_done"`, `"mailbox_put"`); a binary frame never does.
    pub fn sent(&self) -> Vec<String> {
        self.sent.clone()
    }

    /// [`FakeStation::sent`], only the calls that came on `link`.
    pub fn sent_on(&self, link: u64) -> Vec<String> {
        self.sent
            .iter()
            .zip(&self.sent_on)
            .filter(|(_, on)| **on == link)
            .map(|(bytes, _)| bytes.clone())
            .collect()
    }

    /// The host's identity moved on (a re-verify: its next trust
    /// generation in the device list, `host_trust_gen`), as a Station
    /// applies it (Astation's item 15 on #120): a link from `from_link` on
    /// is associated with the new identity; an older link's association is
    /// never relabelled, and its acks are refused for it from now on
    /// (`control_ack_refused`, metadata-free; [`FakeStation::ack_refusals`]
    /// says `NotTheLink`), nothing counted.
    /// Its mailbox calls are the new identity's too (§11.5 rule 1): a link
    /// from `from_link` on reads and marks the mailbox of the new trust
    /// generation (a new mailbox), an older one its old generation's.
    pub fn reassociate(&mut self, host_trust_gen: u64, from_link: u64) {
        self.prior_gen = self.host_trust_gen;
        self.host_trust_gen = host_trust_gen;
        self.retired_below = from_link;
    }

    /// Serves `link`: `heads` when it is a link not served yet, or when
    /// 30 seconds passed since the last (unless silenced), then an answer to
    /// every call the host sent so far. The calls answered, as the shared
    /// reader read them.
    pub fn serve(&mut self, link: u64) -> Vec<Result<ToStation, RelayError>> {
        self.attach(link);
        let mut served = Vec::new();
        while let Ok((from, bytes)) = self.calls.try_recv() {
            if is_host_route(&bytes) {
                self.on_proof(from, bytes);
                continue;
            }
            if is_host_features(&bytes) {
                self.on_features(from, bytes);
                continue;
            }
            served.push(self.answer(from, bytes));
        }
        served
    }

    /// Takes `link` as the host's link, answering nothing: `heads` there
    /// when it is a link not served yet (unless silenced), as
    /// [`FakeStation::serve`] would.
    pub fn on_link(&mut self, link: u64) {
        self.attach(link);
    }

    /// [`FakeStation::serve`] on the newest link of the fake Astation (a
    /// runtime started again connects anew), if it has one.
    pub fn serve_latest(&mut self) -> Vec<Result<ToStation, RelayError>> {
        match self.out.latest() {
            Some(link) => self.serve(link),
            None => Vec::new(),
        }
    }

    /// Serves `link` until the host's next call of any kind (a
    /// `control_ack` included; the native mailbox's calls, which a host
    /// with `host.native_mail` makes on its own, answered as they come)
    /// arrived (at most a minute) and answers it.
    pub fn next_call(&mut self, link: u64) -> Result<ToStation, RelayError> {
        let held = self.hold_next(link, |_| true, Some(&|_: &MailboxToStation| true));
        self.answer_held(held)
    }

    /// Serves `link` until the host's next call that isn't a `control_ack`
    /// or a mailbox call arrived (at most a minute) and keeps it unanswered (in
    /// [`FakeStation::sent`] from now): a Station slow to answer, or one
    /// whose answer the test writes itself. [`FakeStation::answer_held`]
    /// answers it later; a call never answered is one the Station never
    /// answers. The host's acks that come first are counted as they come,
    /// as a Station does (an ack has no answer): [`FakeStation::hold_ack`]
    /// holds one.
    pub fn hold_call(&mut self, link: u64) -> Held {
        self.hold_next(
            link,
            |call| !matches!(call, Ok(ToStation::ControlAck(_))),
            None,
        )
    }

    /// Serves `link` until the host's next `control_ack` arrived (at most
    /// a minute) and keeps it uncounted, as [`FakeStation::hold_call`]
    /// keeps a call; the calls that come first are answered as they come.
    pub fn hold_ack(&mut self, link: u64) -> Held {
        self.hold_next(
            link,
            |call| matches!(call, Ok(ToStation::ControlAck(_))),
            None,
        )
    }

    /// The host's next call on `link` that `held` takes (a mailbox call
    /// only when `mailbox` takes it), kept unanswered; the ones before it
    /// answered as they come.
    fn hold_next(
        &mut self,
        link: u64,
        held: impl Fn(&Result<ToStation, RelayError>) -> bool,
        mailbox: Option<&dyn Fn(&MailboxToStation) -> bool>,
    ) -> Held {
        self.hold_next_of(link, held, mailbox, false)
    }

    /// [`FakeStation::hold_next`], taking only the native mailbox's calls
    /// (`native_only`) or only host senders' mailbox's.
    fn hold_next_of(
        &mut self,
        link: u64,
        held: impl Fn(&Result<ToStation, RelayError>) -> bool,
        mailbox: Option<&dyn Fn(&MailboxToStation) -> bool>,
        native_only: bool,
    ) -> Held {
        self.attach(link);
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let (from, bytes) = self
                .calls
                .recv_timeout(left)
                .expect("the host sent no such Station call");
            if is_host_route(&bytes) {
                self.on_proof(from, bytes);
                continue;
            }
            if is_host_features(&bytes) {
                self.on_features(from, bytes);
                continue;
            }
            let take = if mailbox_call(&bytes) {
                // The native mailbox's calls only when asked for them
                // ([`FakeStation::hold_native`]); host senders' otherwise.
                let call = MailboxToStation::decode(bytes.as_bytes());
                let native = call.as_ref().is_ok_and(|call| self.names_native(call));
                native == native_only
                    && mailbox.is_some_and(|take| call.is_ok_and(|call| take(&call)))
            } else {
                held(&ToStation::decode(bytes.as_bytes()))
            };
            if take {
                self.sent.push(bytes.clone());
                self.sent_on.push(from);
                return Held { link: from, bytes };
            }
            let _ = self.answer(from, bytes);
        }
    }

    /// The host's `control_ack`s the fake read so far, as the shared reader
    /// reads them.
    pub fn acks_sent(&self) -> Vec<ControlAck> {
        self.sent
            .iter()
            .filter_map(|bytes| match ToStation::decode(bytes.as_bytes()) {
                Ok(ToStation::ControlAck(ack)) => Some(ack),
                _ => None,
            })
            .collect()
    }

    /// Answers `held` now, as [`FakeStation::serve`] would answer it then,
    /// on the link it came on (a link gone since gets nothing).
    pub fn answer_held(&mut self, held: Held) -> Result<ToStation, RelayError> {
        self.reply(held.link, &held.bytes)
    }

    /// The served account's device list from now on: `log`. A log of the
    /// served account (its account and genesis) is its list grown; one of
    /// another account replaces the served account (its list, a new empty
    /// feed and, for the host's own, a new ledger). Announced at the next
    /// heads ([`FakeStation::heads_now`]).
    pub fn set_log(&mut self, log: &TestLog) {
        let origin = self.origin.clone();
        let same = {
            let served = self.served();
            served.account_id == log.account && served.genesis_hash == log.genesis_hash()
        };
        if same {
            let served = self.served_mut();
            served.entries = log.entries.iter().map(|e| e.object().clone()).collect();
            served.membership = log.log.clone();
            served.head = log.log.head();
            self.custody_deletions();
            return;
        }
        *self.served_mut() = Account::of(&origin, log);
        if !self.other_on {
            self.ledger =
                AckLedger::new(&origin, &log.account, log.genesis_hash()).expect("an account id");
        }
        self.custody_deletions();
    }

    /// [`FakeStation::set_log`], then `beyond` after `log`'s head: signed
    /// entries `log` can't verify yet (one its subject signed while a
    /// recovery's wait runs, R9.5), stored as a Station stores what devices
    /// send it; the device list's head is the last one's. Announced at the
    /// next heads.
    pub fn set_log_beyond(&mut self, log: &TestLog, beyond: &[Value]) {
        self.set_log(log);
        let served = self.served_mut();
        for value in beyond {
            let entry = atem_client::membership::Entry::parse_bytes(value.to_string().as_bytes())
                .expect("a signed entry");
            assert_eq!(entry.seq, served.head.seq + 1, "contiguous");
            served.head = Head {
                seq: entry.seq,
                hash: entry.hash(),
            };
            served.entries.push(entry.object().clone());
        }
    }

    /// Stores `record` at the next position of the served account's feed
    /// (after any [`FakeStation::append_gap`]): the reference ledger sees
    /// it first (for the host's account), then the feed serves it and
    /// `heads` go at once (unless silenced). Its `feed_seq`. The fake
    /// stores what the test hands it: a record the ledger refuses at intake
    /// (another account's or Station's, a reused `record_id`) is served
    /// untracked, as by a Station that skipped its intake checks; one the
    /// control parser refuses can't be served (the shared builder takes
    /// only a parsed record).
    pub fn append(&mut self, record: SignedObject) -> u64 {
        let record = ControlRecord::from_signed(record).expect("a control record");
        self.store(record);
        if !self.silent {
            self.send_heads();
        }
        self.served().feed_head()
    }

    /// The next `n` positions of the served feed hold no record: the next
    /// [`FakeStation::append`] is `n` past the head (§11.4 rule 7 allows
    /// gaps; whether one is a hole the cursor waits at is the host's).
    pub fn append_gap(&mut self, n: u64) {
        self.served_mut().gap += n;
    }

    /// The served feed rolled back to its records at or before position
    /// `n`, under the same `feed_id` (a Station fault: a restore mints a
    /// new `feed_id`, I.5.2), then `heads` at once (unless silenced). A host
    /// whose cursor passed the new head reads it as a reset.
    pub fn truncate(&mut self, n: u64) {
        let served = self.served_mut();
        served.records.retain(|(seq, _)| *seq <= n);
        served.gap = 0;
        if !self.silent {
            self.send_heads();
        }
    }

    /// A record of the served account's feed about `service:<service>`,
    /// signed with that service's key as [`TestLog`] makes it: what a
    /// Station issues for its integration (`i-<service>`, `about.by`
    /// `owner`), at the Station's time. Not stored: [`FakeStation::append`].
    pub fn record_for(&mut self, service: &str, action: ControlAction) -> SignedObject {
        let keys = service_key(service);
        let public = keys.public_key(&auth(service)).unwrap();
        let record_id = self.mint();
        let served = self.served();
        let body = ControlBody {
            account_id: served.account_id.clone(),
            genesis_hash: served.genesis_hash,
            feed: Some(ControlFeed {
                origin: self.origin.clone(),
                feed_id: served.feed_id.clone(),
            }),
            principal: ControlPrincipal::Service(service.to_owned()),
            principal_key: Some(principal_key_of(&public).unwrap()),
            signer: ControlSigner::Principal,
            action,
            record_id,
            issued_at: self.now(),
            about: ControlAbout {
                integration_id: Some(format!("i-{service}")),
                by: "owner".into(),
            },
        };
        build_control(&keys, &auth(service), &body).expect("a record the parser reads")
    }

    /// `heads` on the served link now (silenced or not).
    pub fn heads_now(&mut self) {
        let feed = self.feed_head_now();
        self.heads_with(vec![feed]);
    }

    /// `heads` naming exactly `feeds` (any origins and feeds, none
    /// included) and the served device list's head, on the served link
    /// now (silenced or not). The builder's bounds apply (64 feeds, a feed
    /// once).
    pub fn heads_with(&mut self, feeds: Vec<FeedHead>) {
        let link = self.link.expect("serve the host's link first");
        // The calling host's own mailbox, only on a link that announced
        // `host.senders` after its latest proof verified (§11.5 rule 6;
        // #120 7428460136); its native mailbox, only on one that announced
        // `host.native_mail` (designs/offline-tasks.md §2.4).
        let mailbox = self.announced(link, HOST_SENDERS);
        let native = self.announced(link, HOST_NATIVE_MAIL);
        self.heads_on(link, feeds, mailbox, native);
    }

    /// [`FakeStation::heads_now`] naming the host's own mailbox whether or
    /// not the link announced `host.senders`: a Station that sends it to
    /// every host (never a well-behaved one; for the host's defences).
    pub fn heads_naming_the_mailbox(&mut self) {
        let link = self.link.expect("serve the host's link first");
        let feed = self.feed_head_now();
        self.heads_on(link, vec![feed], true, false);
    }

    /// [`FakeStation::heads_now`] naming the host's native mailbox whether
    /// or not the link announced `host.native_mail` (never a well-behaved
    /// Station; for the host's defences).
    pub fn heads_naming_the_native_mailbox(&mut self) {
        let link = self.link.expect("serve the host's link first");
        let feed = self.feed_head_now();
        let mailbox = self.announced(link, HOST_SENDERS);
        self.heads_on(link, vec![feed], mailbox, true);
    }

    /// The served account's feed's head, at the Station's time.
    fn feed_head_now(&self) -> FeedHead {
        let served = self.served();
        FeedHead {
            origin: self.origin.clone(),
            feed_id: served.feed_id.clone(),
            head: served.feed_head(),
            station_time: self.now(),
        }
    }

    /// `heads` naming `feeds` on `link` now, with the host's own mailbox
    /// when `mailbox`, and its native mailbox when `native`.
    fn heads_on(&mut self, link: u64, feeds: Vec<FeedHead>, mailbox: bool, native: bool) {
        let heads = Heads {
            feeds,
            membership: self.served().head,
        };
        let mailbox = mailbox.then(|| {
            let now = self.now();
            let mailbox = self.own_mailbox(link, now);
            MailboxHead {
                mailbox_id: mailbox.mailbox_id.clone(),
                head: mailbox.head,
            }
        });
        let native_mailbox = native.then(|| {
            let now = self.now();
            let mailbox = self.own_native_mailbox(link, now);
            MailboxHead {
                mailbox_id: mailbox.mailbox_id.clone(),
                head: mailbox.head,
            }
        });
        let heads = HeadsWithMailbox {
            heads,
            mailbox,
            native_mailbox,
        }
        .to_json()
        .expect("heads within the builder's bounds");
        self.out.send(link, heads.to_string());
        self.last_heads = Some(Instant::now());
    }

    /// No `heads` of its own while on: none for a new link, a stored
    /// record, a reset, a truncation or the heartbeat (the host's 60 s
    /// without heads). [`FakeStation::heads_now`] and
    /// [`FakeStation::heads_with`] still announce.
    pub fn silence_heads(&mut self, on: bool) {
        self.silent = on;
    }

    /// The served account's feed is reset (a Station restored from a
    /// backup, I.5.2): a new `feed_id`, never one used before, starting
    /// with the snapshot of the Station's current effective state, then
    /// `heads` at once (unless silenced). For each principal, in the order
    /// the old feed first named it: its latest `cover` and its latest
    /// `hold` or `release`, signed anew for the new feed with the service's
    /// key (newer than the old ones), then its `revoke` and
    /// `interrupt_running` records as they are. A record the Station can't
    /// sign anew (a host principal's, a key that isn't [`TestLog`]'s) is
    /// carried as it is. A `control_sync` naming the old feed gets what
    /// [`FakeStation::stale_feed`] says.
    pub fn reset(&mut self) {
        let origin = self.origin.clone();
        let served = self.served_mut();
        let old: Vec<ControlRecord> = std::mem::take(&mut served.records)
            .into_iter()
            .map(|(_, record)| record)
            .collect();
        served.gap = 0;
        served.feeds += 1;
        served.feed_id = feed_id(&origin, &served.account_id, served.feeds);
        for record in self.snapshot(&old) {
            self.store(record);
        }
        if !self.silent {
            self.send_heads();
        }
    }

    /// What a `control_sync` naming the account's feed from before a reset
    /// gets from now on (the default [`StaleFeed::Refuse`]).
    pub fn stale_feed(&mut self, mode: StaleFeed) {
        self.stale = mode;
    }

    /// The served account's feed, still empty, is named `feed_id` (a UUID
    /// v4) instead of the fake's own: a test comparing the host's calls
    /// with vectors that name a feed. A later [`FakeStation::reset`] mints
    /// the fake's own ids again (and a call naming this one then is refused
    /// as an unknown feed's, whatever [`FakeStation::stale_feed`] says).
    pub fn name_feed(&mut self, feed_id: &str) {
        let served = self.served_mut();
        assert!(
            served.records.is_empty(),
            "name the feed before it holds a record"
        );
        served.feed_id = feed_id.to_owned();
    }

    /// The Station's clock from now on, `ms` (`station_time` in heads and
    /// pages, the ledger's time, records' `issued_at`).
    pub fn station_time(&mut self, ms: u64) {
        self.time = Some(ms);
    }

    /// While on, `call` is answered with its typed refusal
    /// (`<call>_refused`, `forbidden`), and nothing is served or counted.
    pub fn refuse(&mut self, call: RefusedCall, on: bool) {
        self.refusing[slot(call)] = on;
    }

    /// While on, the fake serves another account's data on this link
    /// ([`OTHER_ACCOUNT`]: its device list, a genesis and this host, and
    /// its own feed): heads, pages and fetches are that account's, and
    /// [`FakeStation::append`], [`FakeStation::record_for`],
    /// [`FakeStation::reset`] and [`FakeStation::set_log`] act on it. Acks
    /// still count for the link's host, in its account's ledger.
    pub fn serve_other_account(&mut self, on: bool) {
        self.other_on = on;
    }

    // ------------------------------------------------------------ inside

    fn served(&self) -> &Account {
        if self.other_on {
            &self.other
        } else {
            &self.own
        }
    }

    fn served_mut(&mut self) -> &mut Account {
        if self.other_on {
            &mut self.other
        } else {
            &mut self.own
        }
    }

    fn now(&self) -> u64 {
        self.time.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64
        })
    }

    fn mint(&mut self) -> String {
        self.minted += 1;
        let account = self.served().account_id.clone();
        uuid_v4(&[
            "atem fake station record",
            &self.origin,
            &account,
            &self.minted.to_string(),
        ])
    }

    fn attach(&mut self, link: u64) {
        if self.link != Some(link) {
            self.link = Some(link);
            self.last_heads = None;
        }
        // Through Astation's local proxy the Station's first challenge on
        // a link, once Astation authenticated it (its forwarder's); a relay
        // link's first challenge was the relay's, at connect.
        if self
            .proof
            .as_ref()
            .is_some_and(|rule| rule.kind == RouteKind::Proxy)
            && !self.challenged.contains(&link)
            && !self.ever_verified.contains(&link)
            && !self.challenges.contains_key(&link)
            && self.out.authenticated(link)
        {
            self.challenge(link);
        }
        self.challenge_kept_links();
        // No `heads` before the link's proof, when one is required (while
        // suspended they go on: a suspended account's link still hears
        // the Station, which refuses its calls).
        if !self.announces(link) {
            return;
        }
        let due = self.last_heads.is_none_or(|at| at.elapsed() >= HEARTBEAT);
        if due && !self.silent {
            self.send_heads();
        }
    }

    /// The Station's own `heads`, on the served link if there is one (and
    /// it proved its host, when [`FakeStation::require_proof`] says so).
    fn send_heads(&mut self) {
        if self.link.is_some_and(|link| self.announces(link)) {
            self.heads_now();
        }
    }

    /// Whether the Station announces its `heads` on `link`: no proof
    /// required, or the link's verified (suspended or not).
    fn announces(&self, link: u64) -> bool {
        self.proof.is_none() || self.ever_verified.contains(&link)
    }

    /// Whether the Station serves `link`'s calls: not suspended, and it
    /// announces there.
    fn serves(&self, link: u64) -> bool {
        self.suspended.is_none() && self.announces(link)
    }

    /// The host's `host_route` on `link`, checked against the Station's own
    /// device list (the shared verifier of the required kind, the
    /// challenge's nonce and the required room and `atem_id`) and answered
    /// with the verdict; a proof
    /// that verifies lets the link's calls be served, and its `heads` go
    /// at once (unless silenced). A challenge takes one proof.
    fn on_proof(&mut self, link: u64, message: String) {
        // No proof required (yet): a relay identity room's proof at connect
        // (`FakeAstation::start_with_relay`) is kept unanswered, as a
        // Station that serves the link without it, for a rule set later.
        if self.proof.is_none() && self.relay_nonces.lock().unwrap().contains_key(&link) {
            self.unruled.push((link, message));
            return;
        }
        // A new proof retires the link's announcement (#120 7428460136).
        self.retire(link);
        self.reprove.remove(&link);
        let earlier = self.reprove_nonces.remove(&link).unwrap_or_default();
        let mut nonce = self
            .challenges
            .remove(&link)
            .or_else(|| self.relay_nonces.lock().unwrap().remove(&link));
        let verify = |nonce: &[u8; 32]| match &self.proof {
            Some(rule) => verify_host_route_message_as(
                rule.kind,
                &self.own.membership,
                message.as_bytes(),
                nonce,
                &rule.room,
                &rule.atem_id,
            ),
            None => Err(HostRouteRefusal::Malformed("no challenge on this link")),
        };
        let mut verdict = match &nonce {
            Some(nonce) => verify(nonce),
            None => Err(HostRouteRefusal::Malformed("no challenge on this link")),
        };
        // A slow host's proof of an earlier fresh challenge on a kept link
        // (the module docs: its nonce stays good until a proof comes).
        if verdict.is_err()
            && let Some((kept, route)) = earlier
                .iter()
                .rev()
                .find_map(|kept| verify(kept).ok().map(|route| (*kept, route)))
        {
            nonce = Some(kept);
            verdict = Ok(route);
        }
        // A suspended account's proof that verified gets the suspension
        // (III.5); one that doesn't its verifier code (least disclosure).
        let reply = match (&verdict, &self.suspended) {
            (Ok(_), Some(text)) => RelayReply::suspended(text).expect("a valid text"),
            (Ok(route), None) => RelayReply::ok(route),
            (Err(refusal), _) => RelayReply::refused(refusal),
        };
        let lost = self.lost_verdicts > 0;
        if lost {
            self.lost_verdicts -= 1;
        } else {
            self.out.send(link, reply.to_json().to_string());
            self.verdict_at.insert(link, Instant::now());
        }
        let verified = verdict.is_ok() && self.suspended.is_none() && !lost;
        self.proofs.push(ProofSeen {
            link,
            nonce,
            message,
            verdict,
        });
        if verified {
            self.ever_verified.insert(link);
            self.verified.insert(link);
            if self.link == Some(link) && !self.silent {
                self.send_heads();
            }
        }
    }

    /// The host's `host_features` on `link`, read with the shared strict
    /// reader (#120 7428460136): taken only when the link's latest proof
    /// verified, else ignored, and kept either way
    /// ([`FakeStation::host_features`]); taken, its names this build
    /// defines replace the link's (each name per link: `host.senders`,
    /// `host.native_mail`; designs/offline-tasks.md §2.4). A name newly
    /// announced gets `heads` with its mailbox at once on the served link
    /// (unless silenced).
    fn on_features(&mut self, link: u64, message: String) {
        self.retire_if_ended(link);
        let before = self.announced.get(&link).cloned().unwrap_or_default();
        let taken = match HostFeatures::parse(message.as_bytes()) {
            Err(e) => FeaturesTaken::Invalid(e.code()),
            Ok(_) if !self.verified.contains(&link) => FeaturesTaken::NotProved,
            Ok(features) => {
                let names: Vec<String> = features.known().into_iter().map(str::to_owned).collect();
                if names.is_empty() {
                    self.announced.remove(&link);
                } else {
                    self.announced.insert(link, names);
                }
                FeaturesTaken::Recorded
            }
        };
        self.features.push(FeaturesSeen {
            link,
            message,
            taken,
        });
        let now = self.announced.get(&link).cloned().unwrap_or_default();
        if now.iter().any(|name| !before.contains(name)) && self.link == Some(link) && !self.silent
        {
            self.send_heads();
        }
    }

    /// `link`'s announcement retired: its latest proof no longer counts.
    fn retire(&mut self, link: u64) {
        self.verified.remove(&link);
        self.announced.remove(&link);
    }

    /// [`FakeStation::retire`] for a link that ended (#120 7428460136: a
    /// disconnect retires it).
    fn retire_if_ended(&mut self, link: u64) {
        if self.out.ended(link) {
            // What it announced until its end: a call read from it later
            // was sent before the end ([`FakeStation::announced_when_sent`]).
            if let Some(names) = self.announced.get(&link).cloned() {
                self.announced_at_end.insert(link, names);
            }
            self.retire(link);
            self.reprove.remove(&link);
            self.reprove_nonces.remove(&link);
        }
    }

    /// A suspension retires every link's announcement (#120 7428460136);
    /// a link the Station keeps (Astation's local link: a relay fake's are
    /// closed or dropped) owes a fresh challenge once restored, 30 s after
    /// its last verdict.
    fn retire_suspended(&mut self) {
        for link in std::mem::take(&mut self.verified) {
            if !self.relay && !self.out.ended(link) {
                let due = self
                    .verdict_at
                    .get(&link)
                    .map_or_else(Instant::now, |at| *at + FRESH_CHALLENGE);
                self.reprove.insert(link, due);
            }
        }
        self.announced.clear();
    }

    /// Once restored, the fresh challenges due on links the Station kept
    /// through a suspension, each again every 5 s until the host proves.
    fn challenge_kept_links(&mut self) {
        if self.suspended.is_some() || self.reprove.is_empty() {
            return;
        }
        let now = Instant::now();
        let due: Vec<u64> = self
            .reprove
            .iter()
            .filter(|(_, at)| **at <= now)
            .map(|(link, _)| *link)
            .collect();
        for link in due {
            if self.out.ended(link) {
                self.reprove.remove(&link);
                self.reprove_nonces.remove(&link);
                continue;
            }
            // The challenge this one replaces stays good until a proof
            // comes ([`KEPT_NONCES`]).
            let mut earlier = self.reprove_nonces.remove(&link).unwrap_or_default();
            earlier.extend(self.challenges.get(&link).copied());
            let excess = earlier.len().saturating_sub(KEPT_NONCES);
            earlier.drain(..excess);
            self.challenge(link);
            self.reprove_nonces.insert(link, earlier);
            self.reprove.insert(link, now + FRESH_CHALLENGE_AGAIN);
        }
    }

    /// The reference ledger sees a record of the host's account before the
    /// feed serves it (`AckLedger::record`: a revoke's start is the
    /// Station's time, its covered host the one served).
    fn store(&mut self, record: ControlRecord) {
        if !self.other_on {
            let now = self.now();
            let covered = [self.host_id.clone()];
            if let Ok(t) = self.ledger.record(&record, Some(now), &covered, now) {
                self.ledger = t.next;
            }
        }
        let served = self.served_mut();
        let seq = served.feed_head() + served.gap + 1;
        served.gap = 0;
        served.records.push((seq, record));
    }

    fn snapshot(&mut self, old: &[ControlRecord]) -> Vec<ControlRecord> {
        let mut principals: Vec<&ControlPrincipal> = Vec::new();
        for record in old {
            if !principals.contains(&record.principal()) {
                principals.push(record.principal());
            }
        }
        let mut snapshot = Vec::new();
        for principal in principals {
            let of: Vec<&ControlRecord> =
                old.iter().filter(|r| r.principal() == principal).collect();
            let latest = |pick: fn(ControlAction) -> bool| {
                of.iter().rev().find(|r| pick(r.action())).copied()
            };
            if let Some(cover) = latest(|a| a == ControlAction::Cover) {
                snapshot.push(self.anew(cover));
            }
            if let Some(state) =
                latest(|a| matches!(a, ControlAction::Hold | ControlAction::Release))
            {
                snapshot.push(self.anew(state));
            }
            snapshot.extend(
                of.iter()
                    .filter(|r| {
                        matches!(
                            r.action(),
                            ControlAction::Revoke { .. } | ControlAction::InterruptRunning { .. }
                        )
                    })
                    .map(|r| (*r).clone()),
            );
        }
        snapshot
    }

    /// `record` signed anew for the served feed with its service's key,
    /// issued after it; as it is when the Station doesn't hold that key.
    fn anew(&mut self, record: &ControlRecord) -> ControlRecord {
        let ControlPrincipal::Service(service) = record.principal() else {
            return record.clone();
        };
        let keys = service_key(service);
        let public = keys.public_key(&auth(service)).unwrap();
        if principal_key_of(&public).ok() != record.principal_key() {
            return record.clone();
        }
        let mut body = record.body().clone();
        body.feed = Some(ControlFeed {
            origin: self.origin.clone(),
            feed_id: self.served().feed_id.clone(),
        });
        body.signer = ControlSigner::Principal;
        body.record_id = self.mint();
        body.issued_at = self.now().max(record.issued_at() + 1);
        let object = build_control(&keys, &auth(service), &body).expect("a record");
        ControlRecord::from_signed(object).unwrap()
    }

    /// Reads the host's call and answers it on its link.
    fn answer(&mut self, link: u64, bytes: String) -> Result<ToStation, RelayError> {
        self.sent.push(bytes.clone());
        self.sent_on.push(link);
        self.reply(link, &bytes)
    }

    /// Answers the host's call `bytes` (already in `sent`) on `link`.
    fn reply(&mut self, link: u64, bytes: &str) -> Result<ToStation, RelayError> {
        // Host senders' mailbox calls (§11.5), told by their `op`: read by
        // the shared mailbox reader (one it refuses gets no answer). While
        // suspended (III.5) a sync or a done gets its typed refusal and a
        // put no answer (`mailbox_reply`).
        if mailbox_call(bytes) {
            let reply = match MailboxToStation::decode(bytes.as_bytes()) {
                // The receiving host's own puts (its status objects back to
                // a sending host, design II.4.4): stored as any host's,
                // its link's association the calling host.
                Ok(MailboxToStation::Put(_)) if self.serves(link) => {
                    let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
                    self.put(&host_id, generation, bytes.as_bytes())
                }
                Ok(call) => self.mailbox_reply(link, call),
                Err(_) => None,
            };
            if let Some(reply) = reply {
                self.out.send(link, reply);
            }
            return ToStation::decode(bytes.as_bytes());
        }
        let call = ToStation::decode(bytes.as_bytes());
        // A link that hasn't proved its host, when one is required: every
        // call refused, nothing served or counted.
        if !self.serves(link) {
            let refused = match &call {
                Ok(ToStation::ControlSync(_)) => Some(RefusedCall::ControlSync),
                Ok(ToStation::MembershipFetch(_)) => Some(RefusedCall::MembershipFetch),
                Ok(ToStation::ControlAck(_)) => Some(RefusedCall::ControlAck),
                // Unlock custody's puts (#234): no refusal frame for a put
                // (plan ruling O20), so no answer; the host puts again after
                // its proof.
                Ok(ToStation::CustodyPut(_)) | Err(_) => None,
            };
            if let Some(refused) = refused {
                self.out.send(link, refusal(refused).to_string());
            }
            return call;
        }
        let reply = match &call {
            Ok(ToStation::ControlSync(sync)) => Some(self.page(sync)),
            Ok(ToStation::MembershipFetch(fetch)) => Some(self.fetched(*fetch)),
            Ok(ToStation::ControlAck(ack)) => self.counted(link, ack),
            Ok(ToStation::CustodyPut(put)) => {
                self.custody_put(link, put);
                None
            }
            Err(_) => None,
        };
        if let Some(reply) = reply {
            self.out.send(link, reply.to_string());
        }
        call
    }

    fn page(&self, sync: &ControlSync) -> Value {
        let served = self.served();
        let current = sync.feed_id.as_ref().is_none_or(|id| *id == served.feed_id);
        // The account's feed before a reset (an unknown id stays refused:
        // it may be another account's).
        let stale = sync.feed_id.as_ref().is_some_and(|id| {
            (1..served.feeds).any(|n| feed_id(&self.origin, &served.account_id, n) == *id)
        });
        let serve_current = stale && self.stale == StaleFeed::ServeCurrent;
        if self.refusing[slot(RefusedCall::ControlSync)]
            || sync.origin != self.origin
            || !(current || serve_current)
        {
            return refusal(RefusedCall::ControlSync);
        }
        // A cursor belongs to a feed: another feed's is no position here.
        let after = if current { sync.after } else { 0 };
        let entries: Vec<FeedEntry> = served
            .records
            .iter()
            .filter(|(seq, _)| *seq > after)
            .map(|(seq, record)| FeedEntry::new(*seq, record))
            .collect();
        let now = self.now();
        fit(entries.len().min(MAX_FEED_RECORDS), |n| {
            ControlSyncResult {
                // The call's id, and the `after` served from (the call's
                // own, but for another feed's: wire rule 11).
                request_id: sync.request_id.clone(),
                origin: self.origin.clone(),
                feed_id: served.feed_id.clone(),
                after,
                head: served.feed_head(),
                station_time: now,
                records: entries[..n].to_vec(),
            }
            .to_json()
        })
    }

    fn fetched(&self, fetch: MembershipFetch) -> Value {
        if self.refusing[slot(RefusedCall::MembershipFetch)] {
            return refusal(RefusedCall::MembershipFetch);
        }
        let served = self.served();
        let from = usize::try_from(fetch.after)
            .unwrap_or(usize::MAX)
            .min(served.entries.len());
        let entries = &served.entries[from..];
        fit(entries.len().min(MAX_FETCH_ENTRIES), |n| {
            MembershipFetchResult {
                head: served.head,
                entries: entries[..n].to_vec(),
            }
            .to_json()
        })
    }

    /// The ledger's verdict on an ack from `link`: no answer when counted.
    fn counted(&mut self, link: u64, ack: &ControlAck) -> Option<Value> {
        if self.refusing[slot(RefusedCall::ControlAck)] {
            return Some(refusal(RefusedCall::ControlAck));
        }
        if link < self.retired_below {
            // An association of the host's old identity: refused for it.
            let refused = AckRefusal::NotTheLink;
            let reply = refused.reply().map(|r| r.to_json().expect("a refusal"));
            self.ack_refusals.push(refused);
            return reply;
        }
        let association = LinkAssociation {
            account_id: self.own.account_id.clone(),
            genesis_hash: self.own.genesis_hash,
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
            connection_id: format!("link-{link}"),
        };
        match self.ledger.ack(&association, ack, self.now()) {
            Ok(t) => {
                self.ledger = t.next;
                None
            }
            Err(refused) => {
                let reply = refused.reply().map(|r| r.to_json().expect("a refusal"));
                self.ack_refusals.push(refused);
                reply
            }
        }
    }
}

// ------------------------------------------------ unlock custody (#234)

impl FakeStation {
    /// The next `n` answers to the host's custody puts are lost on their
    /// way: the slot moves as it would, the host gets nothing.
    pub fn lose_custody_results(&mut self, n: u64) {
        self.lost_custody_results = n;
    }

    /// `slot` holds `bytes` as they are, unchecked: a Station restored from
    /// a backup (or an older core's store; bytes that don't read as the
    /// slot's copy count as empty to a put, R7).
    pub fn restore_custody(&mut self, slot: Slot, bytes: Vec<u8>) {
        self.custody.restore(slot, bytes);
    }

    /// `object` (a custody copy's bytes) in the slot it names, unchecked:
    /// a forgery, or a copy the host never wrote, as a Station that skipped
    /// its checks holds it.
    pub fn inject_custody(&mut self, object: &[u8]) {
        let slot = slot_of(object).expect("a custody copy that reads");
        self.custody.restore(slot, object.to_vec());
    }

    /// The bytes the slot of `host_id` and `device_id` holds.
    pub fn custody_slot(&self, host_id: &str, device_id: &str) -> Option<Vec<u8>> {
        let slot = Slot {
            host_id: host_id.into(),
            device_id: device_id.into(),
        };
        self.custody.get(&slot).map(<[u8]>::to_vec)
    }

    /// The Station's custody store.
    pub fn custody_store(&self) -> &ReferenceStore {
        &self.custody
    }

    /// Every answer the Station made to a custody put, with the link it
    /// went on (or would have: a lost one too), in order.
    pub fn custody_answers(&self) -> &[(u64, CustodyPutResult)] {
        &self.custody_answers
    }

    /// The deletions at the Station's head now (`custody::keeps`).
    fn custody_deletions(&mut self) {
        self.custody.sync(&self.own.membership);
    }

    /// A custody put on `link` (a link the Station serves): one atomic step
    /// at the Station's head of the host's account, for the link's host,
    /// its answer built by the shared builder (or lost).
    fn custody_put(&mut self, link: u64, put: &CustodyPut) {
        let answer = self
            .custody
            .put(put.object_bytes(), &self.host_id, &self.own.membership);
        let result = CustodyPutResult::of_answer(put.request_id.clone(), &answer)
            .expect("the store's bytes are a put's text");
        self.custody_answers.push((link, result.clone()));
        if self.lost_custody_results > 0 {
            self.lost_custody_results -= 1;
            return;
        }
        let text = result.to_text().expect("the shared builder's answer");
        self.out.send(link, text);
    }
}

/// Whether `bytes` name a mailbox call by their top-level `op` (a scan to
/// dispatch: the shared mailbox reader reads them).
fn mailbox_call(bytes: &str) -> bool {
    serde_json::from_str::<Value>(bytes)
        .ok()
        .and_then(|v| v.get("op").and_then(Value::as_str).map(is_mailbox_op))
        .unwrap_or(false)
}

/// The length of a put's `object` as the call carried it (its exact text,
/// whitespace and escapes included).
fn received_object_len(bytes: &[u8]) -> Option<usize> {
    #[derive(serde::Deserialize)]
    struct Put<'a> {
        #[serde(borrow)]
        object: &'a serde_json::value::RawValue,
    }
    serde_json::from_slice::<Put>(bytes)
        .ok()
        .map(|put| put.object.get().len())
}

/// A mailbox's `mailbox_id`: the `n`th minted at `origin` for `account_id`
/// (deterministic: a run repeats; never reused within it).
fn mailbox_id(origin: &str, account_id: &str, n: u64) -> String {
    uuid_v4(&[
        "atem fake station mailbox",
        origin,
        account_id,
        &n.to_string(),
    ])
}

// ------------------------------------------- host senders' mailboxes (§11.5)

impl FakeStation {
    /// The Station's limits on mailbox objects from now on.
    pub fn set_mailbox_quota(&mut self, quota: MailboxQuota) {
        self.quota = quota;
    }

    /// While on, every put that would be stored is refused `quota`.
    pub fn refuse_quota(&mut self, on: bool) {
        self.refuse_quota = on;
    }

    /// While on, `call` (`mailbox_sync` or `mailbox_done`) is refused
    /// (`mailbox_sync_refused`, `mailbox_done_refused`: `forbidden`),
    /// nothing served or removed.
    pub fn refuse_mailbox(&mut self, call: MailboxRefusedCall, on: bool) {
        self.refusing_mailbox[mailbox_slot(call)] = on;
    }

    /// The next `n` `mailbox_stored` are lost: the object is stored, the
    /// answer never sent.
    pub fn drop_stored(&mut self, n: u64) {
        self.drop_stored = n;
    }

    /// The next `n` `mailbox_done_result` are lost: the object is removed,
    /// the answer never sent.
    pub fn drop_done_results(&mut self, n: u64) {
        self.drop_done_results = n;
    }

    /// The puts the Station couldn't read so far (dropped unanswered).
    pub fn puts_dropped(&self) -> u64 {
        self.puts_dropped
    }

    /// The `mailbox_id` of the host's own mailbox, as its newest link's
    /// association names it (its current trust generation).
    pub fn mailbox_id(&mut self) -> String {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.mailbox_of(&host_id, generation, now)
            .mailbox_id
            .clone()
    }

    /// The host's own mailbox's head (its current trust generation).
    pub fn mailbox_head(&mut self) -> u64 {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.mailbox_of(&host_id, generation, now).head
    }

    /// The positions of the objects the host's own mailbox stores now
    /// (its current trust generation), ascending.
    pub fn mailbox_positions(&mut self) -> Vec<u64> {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.mailbox_of(&host_id, generation, now)
            .stored
            .keys()
            .copied()
            .collect()
    }

    /// The position of the object `id` (its body's) in the host's own
    /// mailbox, while stored.
    pub fn position_of(&mut self, id: &str) -> Option<u64> {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.mailbox_of(&host_id, generation, now)
            .stored
            .iter()
            .find(|(_, stored)| stored.id == id)
            .map(|(position, _)| *position)
    }

    /// How many objects the mailbox of `host_id` in `host_trust_gen`
    /// stores now (another receiving host's, too).
    pub fn stored_for(&mut self, host_id: &str, host_trust_gen: u64) -> usize {
        let now = self.now();
        self.mailbox_of(host_id, host_trust_gen, now).stored.len()
    }

    /// The objects the mailbox of `host_id` in `host_trust_gen` stores now
    /// (another receiving host's too: what the runtime under test put
    /// there), by position.
    pub fn stored_objects(&mut self, host_id: &str, host_trust_gen: u64) -> Vec<SignedObject> {
        let now = self.now();
        self.mailbox_of(host_id, host_trust_gen, now)
            .stored
            .values()
            .map(|stored| stored.object.clone())
            .collect()
    }

    /// `mailbox_put` from the sending host `host_id` in `host_trust_gen`
    /// (its link's verified association; an account's host), `bytes` as
    /// sent, read by the shared reader: the answer's bytes, as the Station
    /// sends them on that host's link (rules 1 and 3), or none for a put it
    /// can't read (dropped, counted) and for a lost `mailbox_stored`. A
    /// native member's object on a host's link is answered `forbidden`, as
    /// the reference mailbox answers it (a phone puts one over HTTPS,
    /// designs/offline-tasks.md §2.2).
    pub fn put(&mut self, host_id: &str, host_trust_gen: u64, bytes: &[u8]) -> Option<String> {
        let Ok(MailboxToStation::Put(put)) = MailboxToStation::decode(bytes) else {
            self.puts_dropped += 1;
            return None;
        };
        let Ok((_, body)) = put.mail() else {
            // The reader took it, so it is a native's object.
            let id = put.object_id().expect("the reader read the body");
            return Some(
                MailboxPutRefused {
                    request_id: put.request_id.clone(),
                    id,
                    code: PutRefusal::Forbidden,
                }
                .to_json()
                .expect("a put refusal")
                .to_string(),
            );
        };
        let refused = |code| {
            MailboxPutRefused {
                request_id: put.request_id.clone(),
                id: body.id.clone(),
                code,
            }
            .to_json()
            .expect("a put refusal")
            .to_string()
        };
        // Rule 1: the object's own sender is the calling host, a current
        // host of the account at that generation, and the link's account.
        let own = &self.own;
        let current = |host: &str, generation: u64| {
            own.membership
                .host(host)
                .is_some_and(|h| h.host_trust_gen == generation)
        };
        if body.sender.host_id != host_id
            || body.account_id != own.account_id
            || body.genesis_hash != own.genesis_hash
            || !current(host_id, host_trust_gen)
            // Rule 3: the recipient is a current host at that generation.
            || !current(&body.recipient.host_id, body.recipient.host_trust_gen)
        {
            return Some(refused(PutRefusal::Forbidden));
        }
        // The times (rule 3, Atem's reading agreed 2026-11-16): not
        // expired, after `created_at`, at most 24 h after it.
        let now = self.now();
        if body.expires_at <= now
            || body.expires_at <= body.created_at
            || body.expires_at - body.created_at > 24 * 60 * 60 * 1000
        {
            return Some(refused(PutRefusal::Expired));
        }
        let hash = object_hash(put.object());
        // Its bytes as received (design II.4.3: limits on the encoded wire
        // bytes), never a serialization of the fake's own.
        let size = received_object_len(bytes).unwrap_or(bytes.len());
        let recipient = (
            body.recipient.host_id.clone(),
            body.recipient.host_trust_gen,
        );
        // Idempotency (rule 3): the key `(calling host, body.id)` while
        // stored; the same `object_hash` is stored (charged no second time).
        let held = self
            .mailbox_of(&recipient.0, recipient.1, now)
            .stored
            .values()
            .find(|s| s.sender == host_id && s.id == body.id)
            .map(|s| s.hash);
        match held {
            Some(h) if h == hash => return self.stored_answer(&put),
            Some(_) => return Some(refused(PutRefusal::IdReused)),
            None => {}
        }
        if self.refuse_quota || !self.within_quota(host_id, &recipient, size, now) {
            return Some(refused(PutRefusal::Quota));
        }
        self.store_at(
            &recipient,
            Stored {
                sender: host_id.to_owned(),
                id: body.id.clone(),
                hash,
                expires_at: body.expires_at,
                bytes: size,
                object: put.object().clone(),
            },
        );
        self.stored_answer(&put)
    }

    /// Stores `object` in the host's own mailbox (its current trust
    /// generation) with no intake check, as a Station that misroutes or
    /// skipped its checks does: its position. Its key is the body's sender
    /// and `id`, when the body reads.
    pub fn store_unchecked(&mut self, object: &SignedObject) -> u64 {
        let body = MailBody::from_object(object).ok().map(|(_, body)| body);
        let stored = Stored {
            sender: body
                .as_ref()
                .map_or(String::new(), |b| b.sender.host_id.clone()),
            id: body.as_ref().map_or(String::new(), |b| b.id.clone()),
            hash: object_hash(object),
            expires_at: body.map_or(u64::MAX, |b| b.expires_at),
            bytes: object.to_json().to_string().len(),
            object: object.clone(),
        };
        let recipient = (self.host_id.clone(), self.host_trust_gen);
        self.store_at(&recipient, stored)
    }

    /// The host's own mailbox is reset (a Station restored or its store
    /// lost, rule 2): a new `mailbox_id`, never used before; with `keep`,
    /// the objects it still stored are stored again in the new one, in
    /// their order, at new positions (as a restore and the senders'
    /// resends would); then `heads` at once (unless silenced).
    pub fn reset_mailbox(&mut self, keep: bool) {
        let now = self.now();
        let key = (self.host_id.clone(), self.host_trust_gen);
        let old = self.mailbox_of(&key.0, key.1, now).clone();
        self.mailboxes_minted += 1;
        let mut new = Mailbox {
            mailbox_id: mailbox_id(&self.origin, &self.own.account_id, self.mailboxes_minted),
            head: 0,
            stored: BTreeMap::new(),
        };
        if keep {
            for stored in old.stored.into_values() {
                new.head += 1;
                new.stored.insert(new.head, stored);
            }
        }
        self.mailboxes.insert(key, new);
        self.mailbox_heads();
    }

    /// The host's own mailbox went back under the same `mailbox_id` (a
    /// Station fault: a restore mints a new id, rule 2): the objects after
    /// position `to` are gone and the next object stored gets `to + 1`
    /// again; then `heads` at once (unless silenced).
    pub fn roll_back_mailbox(&mut self, to: u64) {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        let mailbox = self.mailbox_of(&host_id, generation, now);
        mailbox.stored.retain(|position, _| *position <= to);
        mailbox.head = to;
        self.mailbox_heads();
    }

    /// The host's next mailbox call on `link` that `held` takes, kept
    /// unanswered (in [`FakeStation::sent`] from now): a page or a done's
    /// answer delivered late, when the test answers it
    /// ([`FakeStation::answer_held`]). The calls that come first are
    /// answered as they come (at most a minute).
    pub fn hold_mailbox(&mut self, link: u64, held: impl Fn(&MailboxToStation) -> bool) -> Held {
        self.hold_next(link, |_| false, Some(&held))
    }

    /// [`FakeStation::hold_mailbox`] for the native mailbox's calls
    /// (designs/offline-tasks.md §3.2).
    pub fn hold_native(&mut self, link: u64, held: impl Fn(&MailboxToStation) -> bool) -> Held {
        self.hold_next_of(link, |_| false, Some(&held), true)
    }

    /// The host's calls of host senders' mailbox the fake read so far (by
    /// [`FakeStation::serve`] or a hold), with the link each came on, as
    /// the shared mailbox reader reads them; its puts included. The native
    /// mailbox's are [`FakeStation::native_calls`].
    pub fn mailbox_calls(&self) -> Vec<(u64, MailboxToStation)> {
        self.all_mailbox_calls()
            .into_iter()
            .filter(|(_, call)| !self.names_native(call))
            .collect()
    }

    /// The host's calls of its native mailbox the fake read so far
    /// (designs/offline-tasks.md §3.2), with the link each came on.
    pub fn native_calls(&self) -> Vec<(u64, MailboxToStation)> {
        self.all_mailbox_calls()
            .into_iter()
            .filter(|(_, call)| self.names_native(call))
            .collect()
    }

    fn all_mailbox_calls(&self) -> Vec<(u64, MailboxToStation)> {
        self.sent
            .iter()
            .zip(&self.sent_on)
            .filter(|(bytes, _)| mailbox_call(bytes))
            .map(|(bytes, on)| {
                let call = MailboxToStation::decode(bytes.as_bytes())
                    .expect("the host's mailbox call reads");
                (*on, call)
            })
            .collect()
    }

    /// Whether `call` names a native mailbox (any minted here).
    fn names_native(&self, call: &MailboxToStation) -> bool {
        let id = match call {
            MailboxToStation::Sync(sync) => &sync.mailbox_id,
            MailboxToStation::Done(done) => &done.mailbox_id,
            MailboxToStation::Put(_) => return false,
        };
        self.native_mailboxes.values().any(|m| m.mailbox_id == *id)
    }

    // ------------------------------------------------------------ inside

    /// The mailbox of `host_id` in `host_trust_gen` (minted at its first
    /// use), its expired objects gone (on the Station's clock `now`).
    fn mailbox_of(&mut self, host_id: &str, host_trust_gen: u64, now: u64) -> &mut Mailbox {
        let key = (host_id.to_owned(), host_trust_gen);
        if !self.mailboxes.contains_key(&key) {
            self.mailboxes_minted += 1;
            let id = mailbox_id(&self.origin, &self.own.account_id, self.mailboxes_minted);
            self.mailboxes.insert(
                key.clone(),
                Mailbox {
                    mailbox_id: id,
                    head: 0,
                    stored: BTreeMap::new(),
                },
            );
        }
        let mailbox = self.mailboxes.get_mut(&key).expect("minted");
        mailbox.stored.retain(|_, stored| stored.expires_at > now);
        mailbox
    }

    /// The native mailbox of `host_id` in `host_trust_gen`, minted at its
    /// first use with an id of its own (never a host senders' mailbox's),
    /// its expired objects gone (on the Station's clock `now`).
    fn native_mailbox_of(&mut self, host_id: &str, host_trust_gen: u64, now: u64) -> &mut Mailbox {
        let key = (host_id.to_owned(), host_trust_gen);
        if !self.native_mailboxes.contains_key(&key) {
            let mailbox = self.mint_native();
            self.native_mailboxes.insert(key.clone(), mailbox);
        }
        let mailbox = self.native_mailboxes.get_mut(&key).expect("minted");
        mailbox.stored.retain(|_, stored| stored.expires_at > now);
        mailbox
    }

    /// A new, empty native mailbox: a `mailbox_id` never minted here
    /// before (never a host senders' mailbox's).
    fn mint_native(&mut self) -> Mailbox {
        self.native_minted += 1;
        Mailbox {
            mailbox_id: uuid_v4(&[
                "atem fake station native mailbox",
                &self.origin,
                &self.own.account_id,
                &self.native_minted.to_string(),
            ]),
            head: 0,
            stored: BTreeMap::new(),
        }
    }

    /// The receiving host's own native mailbox as `link`'s association
    /// names it: its trust generation then.
    fn own_native_mailbox(&mut self, link: u64, now: u64) -> &mut Mailbox {
        let generation = if link < self.retired_below {
            self.prior_gen
        } else {
            self.host_trust_gen
        };
        let host_id = self.host_id.clone();
        self.native_mailbox_of(&host_id, generation, now)
    }

    /// The `mailbox_id` of the host's own native mailbox (its current trust
    /// generation; designs/offline-tasks.md §2.4).
    pub fn native_mailbox_id(&mut self) -> String {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.native_mailbox_of(&host_id, generation, now)
            .mailbox_id
            .clone()
    }

    /// The positions of the objects the host's own native mailbox stores
    /// now (its current trust generation), ascending.
    pub fn native_positions(&mut self) -> Vec<u64> {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.native_mailbox_of(&host_id, generation, now)
            .stored
            .keys()
            .copied()
            .collect()
    }

    /// The `mailbox_id` of `host_id`'s native mailbox at trust generation
    /// `host_trust_gen` (minted at its first use).
    pub fn native_mailbox_id_at(&mut self, host_id: &str, host_trust_gen: u64) -> String {
        let now = self.now();
        self.native_mailbox_of(host_id, host_trust_gen, now)
            .mailbox_id
            .clone()
    }

    /// The positions `host_id`'s native mailbox at trust generation
    /// `host_trust_gen` stores now, ascending.
    pub fn native_positions_at(&mut self, host_id: &str, host_trust_gen: u64) -> Vec<u64> {
        let now = self.now();
        self.native_mailbox_of(host_id, host_trust_gen, now)
            .stored
            .keys()
            .copied()
            .collect()
    }

    /// The dones that named the host's own mailbox at an earlier trust
    /// generation than their link's association (Astation's answer (b),
    /// #120 7808168877), as they came: `(link, mailbox_id, position,
    /// served)` (refused: a link of another account).
    pub fn earlier_dones(&self) -> &[(u64, String, u64, bool)] {
        &self.earlier_dones
    }

    /// The answer to the host's mailbox call `call` on `link`, as the fake
    /// makes it (the Station's own test of its rules; none: a lost answer,
    /// or a put).
    pub fn mailbox_answer(&mut self, link: u64, call: MailboxToStation) -> Option<String> {
        self.mailbox_reply(link, call)
    }

    /// `mailbox_put` of a native's object as a phone puts it over its
    /// HTTPS carrier (designs/offline-tasks.md §2.2), `bytes` as sent: the
    /// shared core's `native_put_check` on the Station's own device list
    /// and clock (`forbidden` for a host's object, a sender that isn't a
    /// current native holding `control` or whose key didn't sign it, a
    /// recipient that isn't a current host; `expired`), then idempotency
    /// on `(device_id, id)` within the recipient's native mailbox while
    /// stored: the same `object_hash` answered `mailbox_stored` and stored
    /// once, other bytes `id_reused`. Stored at the recipient's next
    /// position (its `heads` at once, as [`FakeStation::store_native`]).
    /// The answer's bytes, or none for bytes the shared reader refuses
    /// (the carrier's own refusal, counted with the dropped puts).
    /// Natives' quotas aren't modelled.
    pub fn put_native(&mut self, bytes: &[u8]) -> Option<String> {
        use atem_client::host_mail::{NativePutCheck, native_put_check};
        let now = self.now();
        let (put, body) = match native_put_check(&self.own.membership, bytes, now) {
            NativePutCheck::Unread(_) => {
                self.puts_dropped += 1;
                return None;
            }
            NativePutCheck::Refused { put, code } => {
                return Some(
                    MailboxPutRefused {
                        request_id: put.request_id.clone(),
                        id: put.object_id().expect("the reader read the body"),
                        code,
                    }
                    .to_json()
                    .expect("a put refusal")
                    .to_string(),
                );
            }
            NativePutCheck::Passed { put, body } => (put, body),
        };
        let f = &body.fields;
        let hash = object_hash(put.object());
        let recipient = (f.recipient.host_id.clone(), f.recipient.host_trust_gen);
        let held = self
            .native_mailbox_of(&recipient.0, recipient.1, now)
            .stored
            .values()
            .find(|s| s.sender == f.device_id && s.id == f.id)
            .map(|s| s.hash);
        let answer = |refused: Option<PutRefusal>| match refused {
            Some(code) => MailboxPutRefused {
                request_id: put.request_id.clone(),
                id: f.id.clone(),
                code,
            }
            .to_json()
            .expect("a put refusal")
            .to_string(),
            None => MailboxStored {
                request_id: put.request_id.clone(),
                id: f.id.clone(),
            }
            .to_json()
            .expect("a stored answer")
            .to_string(),
        };
        match held {
            Some(h) if h == hash => return Some(answer(None)),
            Some(_) => return Some(answer(Some(PutRefusal::IdReused))),
            None => {}
        }
        let stored = Stored {
            sender: f.device_id.clone(),
            id: f.id.clone(),
            hash,
            expires_at: f.expires_at,
            bytes: received_object_len(bytes).unwrap_or(bytes.len()),
            object: put.object().clone(),
        };
        let mailbox = self.native_mailbox_of(&recipient.0, recipient.1, now);
        mailbox.head += 1;
        let position = mailbox.head;
        mailbox.stored.insert(position, stored);
        if recipient == (self.host_id.clone(), self.host_trust_gen) {
            self.native_heads();
        }
        Some(answer(None))
    }

    /// The position of the native object `id` (its body's) in the host's
    /// own native mailbox, while stored.
    pub fn native_position_of(&mut self, id: &str) -> Option<u64> {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.native_mailbox_of(&host_id, generation, now)
            .stored
            .iter()
            .find(|(_, stored)| stored.id == id)
            .map(|(position, _)| *position)
    }

    /// The objects the host's own native mailbox stores now, by position.
    pub fn native_objects(&mut self) -> Vec<SignedObject> {
        let now = self.now();
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        self.native_mailbox_of(&host_id, generation, now)
            .stored
            .values()
            .map(|stored| stored.object.clone())
            .collect()
    }

    /// The host's own native mailbox is reset (a Station restored or its
    /// store lost, rule 2 as for host senders'): a new `mailbox_id`, never
    /// used before; with `keep`, the objects it still stored are stored
    /// again in the new one, in their order, at new positions; then
    /// `heads` at once on a link that announced `host.native_mail`
    /// (unless silenced).
    pub fn reset_native_mailbox(&mut self, keep: bool) {
        let now = self.now();
        let key = (self.host_id.clone(), self.host_trust_gen);
        let old = self.native_mailbox_of(&key.0, key.1, now).clone();
        let mut new = self.mint_native();
        if keep {
            for stored in old.stored.into_values() {
                new.head += 1;
                new.stored.insert(new.head, stored);
            }
        }
        self.native_mailboxes.insert(key, new);
        self.native_heads();
    }

    /// How many native syncs and dones came on a link that hadn't
    /// announced `host.native_mail` since its latest proof verified (the
    /// module docs).
    pub fn native_calls_unannounced(&self) -> u64 {
        self.native_unannounced
    }

    /// `heads` on the served link now, when it announced `host.native_mail`
    /// (unless silenced).
    fn native_heads(&mut self) {
        if let Some(link) = self.link
            && !self.silent
            && self.announced(link, HOST_NATIVE_MAIL)
        {
            self.send_heads();
        }
    }

    /// `object` (a native's `atem-native-envelope`, or any signed object a
    /// test wants there) stored at the next position of the host's own
    /// native mailbox (its current trust generation), with no intake
    /// check (a Station that skips its checks: designs/offline-tasks.md
    /// §2.5; a phone's put is [`FakeStation::put_native`]); `heads` at
    /// once on a served link that announced `host.native_mail` (unless
    /// silenced). Its position.
    pub fn store_native(&mut self, object: &SignedObject) -> u64 {
        let now = self.now();
        let body = object.body();
        let field = |key: &str| body.get(key).and_then(serde_json::Value::as_str);
        let stored = Stored {
            sender: body
                .get("sender")
                .and_then(|s| s.get("device_id"))
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
                .to_owned(),
            id: field("id").unwrap_or_default().to_owned(),
            hash: atem_client::host_mail::object_hash(object),
            expires_at: body
                .get("expires_at")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(u64::MAX),
            bytes: object.to_json().to_string().len(),
            object: object.clone(),
        };
        let (host_id, generation) = (self.host_id.clone(), self.host_trust_gen);
        let mailbox = self.native_mailbox_of(&host_id, generation, now);
        mailbox.head += 1;
        let position = mailbox.head;
        mailbox.stored.insert(position, stored);
        self.native_heads();
        position
    }

    /// The receiving host's own mailbox as `link`'s association names it:
    /// its trust generation then (§11.5 rule 1).
    fn own_mailbox(&mut self, link: u64, now: u64) -> &mut Mailbox {
        let generation = if link < self.retired_below {
            self.prior_gen
        } else {
            self.host_trust_gen
        };
        let host_id = self.host_id.clone();
        self.mailbox_of(&host_id, generation, now)
    }

    /// `object` stored at the next position of the mailbox `recipient`
    /// names; `heads` at once when it is the host's own (unless silenced).
    fn store_at(&mut self, recipient: &(String, u64), stored: Stored) -> u64 {
        let now = self.now();
        let mailbox = self.mailbox_of(&recipient.0, recipient.1, now);
        mailbox.head += 1;
        let position = mailbox.head;
        mailbox.stored.insert(position, stored);
        if *recipient == (self.host_id.clone(), self.host_trust_gen) {
            self.mailbox_heads();
        }
        position
    }

    /// `heads` on the served link now, when it announced `host.senders`
    /// (unless silenced).
    fn mailbox_heads(&mut self) {
        if let Some(link) = self.link
            && !self.silent
            && self.announced(link, HOST_SENDERS)
        {
            self.send_heads();
        }
    }

    /// Whether `size` more bytes from `sender` fit the quotas: its own, the
    /// recipient's mailbox's and the account's.
    fn within_quota(
        &mut self,
        sender: &str,
        recipient: &(String, u64),
        size: usize,
        now: u64,
    ) -> bool {
        let quota = self.quota;
        // Every mailbox's expired objects gone first.
        let keys: Vec<(String, u64)> = self.mailboxes.keys().cloned().collect();
        for (host, generation) in keys {
            self.mailbox_of(&host, generation, now);
        }
        // Every mailbox here is the account's (the fake serves one).
        let (mut of_sender, mut sender_bytes) = (0, 0);
        let (mut in_account, mut account_bytes) = (0, 0);
        for stored in self.mailboxes.values().flat_map(|m| m.stored.values()) {
            in_account += 1;
            account_bytes += stored.bytes;
            if stored.sender == sender {
                of_sender += 1;
                sender_bytes += stored.bytes;
            }
        }
        let mailbox = self.mailbox_of(&recipient.0, recipient.1, now);
        let in_mailbox = mailbox.stored.len();
        let mailbox_bytes: usize = mailbox.stored.values().map(|s| s.bytes).sum();
        of_sender < quota.per_sender
            && sender_bytes + size <= quota.per_sender_bytes
            && in_mailbox < quota.per_mailbox
            && mailbox_bytes + size <= quota.per_mailbox_bytes
            && in_account < quota.per_account
            && account_bytes + size <= quota.per_account_bytes
    }

    /// `mailbox_stored` for `put`, unless the next one is lost.
    fn stored_answer(&mut self, put: &MailboxPut) -> Option<String> {
        if self.drop_stored > 0 {
            self.drop_stored -= 1;
            return None;
        }
        let id = put.mail().expect("a put that reads").1.id;
        let stored = MailboxStored {
            request_id: put.request_id.clone(),
            id,
        };
        Some(stored.to_json().expect("a stored answer").to_string())
    }

    /// The answer to the receiving host's mailbox call on `link` (none: a
    /// lost answer, or a put on this link, which is the receiving host's).
    fn mailbox_reply(&mut self, link: u64, call: MailboxToStation) -> Option<String> {
        let now = self.now();
        // A refusal echoes the refused call's `mailbox_id` toward a link that
        // announced `host.native_mail` (judged as when it was sent), as
        // Astation's Station does (#120 7808168877); never toward another.
        let named = match &call {
            MailboxToStation::Sync(sync) => Some(sync.mailbox_id.clone()),
            MailboxToStation::Done(done) => Some(done.mailbox_id.clone()),
            MailboxToStation::Put(_) => None,
        };
        let echo = named.filter(|_| self.announced_when_sent(link, HOST_NATIVE_MAIL));
        let refused = |call| {
            MailboxCallRefused {
                call,
                code: RefusalCode::Forbidden,
                mailbox_id: echo.clone(),
            }
            .to_json()
            .expect("a refusal")
            .to_string()
        };
        // A link that hasn't proved its host, when one is required: refused,
        // nothing served or removed.
        if !self.serves(link) {
            return match call {
                MailboxToStation::Sync(_) => Some(refused(MailboxRefusedCall::Sync)),
                MailboxToStation::Done(_) => Some(refused(MailboxRefusedCall::Done)),
                MailboxToStation::Put(_) => None,
            };
        }
        // Astation's answer (b) (#120 7808168877): a `mailbox_done` (never a
        // sync) naming this host's own mailbox, host senders' or native, at
        // an earlier trust generation than the link's association, in the
        // link's account: served as any done (the object removed; the same
        // answer when nothing is there). A link the Station associates with
        // another account (`serve_other_account`) gets a refusal.
        if let MailboxToStation::Done(done) = &call {
            let generation = if link < self.retired_below {
                self.prior_gen
            } else {
                self.host_trust_gen
            };
            let other_account = self.other_on;
            let refusing = self.refusing_mailbox[mailbox_slot(MailboxRefusedCall::Done)];
            let host_id = self.host_id.clone();
            let earlier = self
                .mailboxes
                .iter_mut()
                .chain(self.native_mailboxes.iter_mut())
                .find(|((host, at), mailbox)| {
                    *host == host_id && *at < generation && mailbox.mailbox_id == done.mailbox_id
                })
                .map(|(_, mailbox)| mailbox);
            if let Some(mailbox) = earlier {
                let served = !other_account && !refusing;
                if served {
                    mailbox.stored.remove(&done.position);
                }
                self.earlier_dones
                    .push((link, done.mailbox_id.clone(), done.position, served));
                if !served {
                    return Some(refused(MailboxRefusedCall::Done));
                }
                if self.drop_done_results > 0 {
                    self.drop_done_results -= 1;
                    return None;
                }
                return Some(done_result(done));
            }
        }
        // The host's own native mailbox, when a call names it (rule 1: the
        // receiving host's own two mailboxes, designs/offline-tasks.md
        // §2.4); else its own host senders' mailbox.
        let native = match &call {
            MailboxToStation::Sync(sync) => {
                self.own_native_mailbox(link, now).mailbox_id == sync.mailbox_id
            }
            MailboxToStation::Done(done) => {
                self.own_native_mailbox(link, now).mailbox_id == done.mailbox_id
            }
            MailboxToStation::Put(_) => false,
        };
        // Answered as any (rule 1), counted when the link hasn't announced
        // `host.native_mail` (the module docs).
        if native && !self.announced_when_sent(link, HOST_NATIVE_MAIL) {
            self.native_unannounced += 1;
        }
        match call {
            MailboxToStation::Sync(sync) => {
                let refusing = self.refusing_mailbox[mailbox_slot(MailboxRefusedCall::Sync)];
                let mailbox = if native {
                    self.own_native_mailbox(link, now)
                } else {
                    self.own_mailbox(link, now)
                };
                if refusing || sync.mailbox_id != mailbox.mailbox_id {
                    return Some(refused(MailboxRefusedCall::Sync));
                }
                let page = page_of(mailbox, &sync);
                Some(page.to_json().expect("a page within the bound").to_string())
            }
            MailboxToStation::Done(done) => {
                let refusing = self.refusing_mailbox[mailbox_slot(MailboxRefusedCall::Done)];
                let mailbox = if native {
                    self.own_native_mailbox(link, now)
                } else {
                    self.own_mailbox(link, now)
                };
                if refusing || done.mailbox_id != mailbox.mailbox_id {
                    return Some(refused(MailboxRefusedCall::Done));
                }
                // Removed, its key freed; the same answer when nothing is
                // there (rule 5).
                mailbox.stored.remove(&done.position);
                if self.drop_done_results > 0 {
                    self.drop_done_results -= 1;
                    return None;
                }
                Some(done_result(&done))
            }
            // Answered by `reply` (the receiving host's own puts).
            MailboxToStation::Put(_) => None,
        }
    }
}

fn mailbox_slot(call: MailboxRefusedCall) -> usize {
    match call {
        MailboxRefusedCall::Sync => 0,
        MailboxRefusedCall::Done => 1,
    }
}

fn done_result(done: &MailboxDone) -> String {
    MailboxDoneResult {
        request_id: done.request_id.clone(),
        mailbox_id: done.mailbox_id.clone(),
        position: done.position,
    }
    .to_json()
    .expect("a done result")
    .to_string()
}

/// The page answering `sync` on `mailbox` (rule 4): the first object
/// stored after `after`, scanned through every position before the next
/// one stored (or the head); a reset's form when `after` is beyond the
/// head.
fn page_of(mailbox: &Mailbox, sync: &MailboxSync) -> MailboxSyncResult {
    let mut page = MailboxSyncResult {
        request_id: sync.request_id.clone(),
        mailbox_id: mailbox.mailbox_id.clone(),
        after: sync.after,
        head: mailbox.head,
        through: mailbox.head,
        objects: Vec::new(),
    };
    if sync.after >= mailbox.head {
        return page;
    }
    let mut next = mailbox.stored.range(sync.after + 1..);
    if let Some((position, stored)) = next.next() {
        page.through = next.next().map_or(mailbox.head, |(after, _)| after - 1);
        page.objects = vec![MailboxEntry::new(*position, &stored.object)];
    }
    page
}

/// A fake Station online, as a Station is ([`Pump::start`]): a thread
/// answers every call of the host's newest link at once and announces
/// `heads` (on a new link at once unless silenced, then every second of
/// real time, so the host's 60 seconds without `heads` never lapse on a
/// slow runner). It stops when dropped.
pub struct Pump {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Pump {
    /// `station` online from now on (the test shares it with the thread).
    pub fn start(station: std::sync::Arc<std::sync::Mutex<FakeStation>>) -> Pump {
        Pump::every(station, Duration::from_millis(50))
    }

    /// [`Pump::start`], the calls answered every `period` (a mailbox read
    /// object by object goes as fast as its Station answers).
    pub fn every(station: std::sync::Arc<std::sync::Mutex<FakeStation>>, period: Duration) -> Pump {
        use std::sync::atomic::Ordering;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut last = Instant::now();
            while !stopped.load(Ordering::SeqCst) {
                {
                    let mut station = station.lock().unwrap_or_else(|e| e.into_inner());
                    station.serve_latest();
                    if last.elapsed() >= Duration::from_secs(1) {
                        if station.link.is_some_and(|link| station.announces(link)) {
                            station.heads_now();
                        }
                        last = Instant::now();
                    }
                }
                std::thread::sleep(period);
            }
        });
        Pump {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Pump {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl FakeStation {
    /// The host this fake serves: its link's association.
    pub fn host(&self) -> (String, u64) {
        (self.host_id.clone(), self.host_trust_gen)
    }

    /// The objects the mailbox of `host_id` in `host_trust_gen` stores now,
    /// taken out of this fake (a [`Courier`] moves them to the fake that
    /// serves that host).
    pub fn take_stored(&mut self, host_id: &str, host_trust_gen: u64) -> Vec<SignedObject> {
        let now = self.now();
        let mailbox = self.mailbox_of(host_id, host_trust_gen, now);
        std::mem::take(&mut mailbox.stored)
            .into_values()
            .map(|stored| stored.object)
            .collect()
    }

    /// `object`, put by the host `host_id` in `host_trust_gen` (a host
    /// another fake serves), stored here as that host's put is (rules 1
    /// and 3): whether it was stored. Its answer would go to that host's
    /// own link, which already had one: dropped, and a lost answer the test
    /// set for this fake's own host isn't used up by it.
    pub fn deliver(&mut self, host_id: &str, host_trust_gen: u64, object: SignedObject) -> bool {
        let put = MailboxPut::new(uuid::Uuid::new_v4().to_string(), object)
            .to_json()
            .expect("a put")
            .to_string();
        let lost = std::mem::take(&mut self.drop_stored);
        let answer = self.put(host_id, host_trust_gen, put.as_bytes());
        self.drop_stored = lost;
        answer.is_some_and(|a| a.contains("\"mailbox_stored\""))
    }
}

/// Two fake Stations as one Station, for two real hosts each on its own
/// fake Astation (the same origin and account, host-work-v1 §11.5 "Same
/// Station"): what one host puts into the other's mailbox is moved, every
/// 20 ms, into the fake that serves the other, as that host's put (its
/// rules, quotas and idempotency there: a copy put again after the first
/// was moved is stored again only once the first is done). Each fake keeps
/// serving its own host's link ([`Pump`]). It stops when dropped.
pub struct Courier {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Courier {
    pub fn start(
        a: std::sync::Arc<std::sync::Mutex<FakeStation>>,
        b: std::sync::Arc<std::sync::Mutex<FakeStation>>,
    ) -> Courier {
        use std::sync::atomic::Ordering;
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stopped = stop.clone();
        let lock = |s: &std::sync::Arc<std::sync::Mutex<FakeStation>>| {
            s.lock().unwrap_or_else(|e| e.into_inner()).host()
        };
        let thread = std::thread::spawn(move || {
            while !stopped.load(Ordering::SeqCst) {
                for (from, to) in [(&a, &b), (&b, &a)] {
                    let (sender, sender_gen) = lock(from);
                    let (receiver, receiver_gen) = lock(to);
                    let objects = from
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .take_stored(&receiver, receiver_gen);
                    for object in objects {
                        to.lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .deliver(&sender, sender_gen, object);
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        Courier {
            stop,
            thread: Some(thread),
        }
    }
}

impl Drop for Courier {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Whether `bytes` is a `host_route` (the host's answer to a challenge).
fn is_host_route(bytes: &str) -> bool {
    serde_json::from_str::<Value>(bytes)
        .is_ok_and(|value| value["type"] == "relay" && value["op"] == "host_route")
}

/// The `atem_id` the runtime of the profile in `config` stored (what its
/// route proofs name), once it connected.
pub fn atem_id(config: &Path) -> String {
    let text = std::fs::read_to_string(config.join("config.toml")).unwrap();
    let value: toml::Value = toml::from_str(&text).unwrap();
    value["atem_id"].as_str().expect("an atem_id").to_owned()
}

/// The Station serves `link` (as [`FakeStation::serve`]) until its latest
/// proof verified and nothing retired it ([`FakeStation::verified`]) and
/// the host announced each of `announced` there
/// ([`FakeStation::announced`]), as a real host does after its proof (at
/// most a minute): a rig's link ready before the test drives it.
#[track_caller]
pub fn serve_until_verified(
    station: &std::sync::Mutex<FakeStation>,
    link: u64,
    announced: &[&str],
) {
    let deadline = Instant::now() + WAIT;
    loop {
        {
            let mut station = station.lock().unwrap_or_else(|e| e.into_inner());
            station.serve(link);
            if station.verified(link) && announced.iter().all(|name| station.announced(link, name))
            {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "connection {link} never proved{}: proofs {:?}, host_features {:?}",
                if announced.is_empty() {
                    String::new()
                } else {
                    format!(" and announced {announced:?}")
                },
                station.proofs(),
                station.host_features()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
