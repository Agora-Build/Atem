//! The Station's reference mailbox (host-work-v1 §11.5, "The mailbox
//! calls", rules 1 to 9 and the readings agreed with Astation; delegated
//! host-work design II.4.3). Like [`crate::control::ledger::AckLedger`] for
//! acknowledgments, it is a model of the Station's side, sans-I/O, pure and
//! deterministic: no clock (`now_ms` is a parameter), no storage, no
//! network and no randomness (its `mailbox_id`s come from a seed it is
//! given). Atem's fake Station and Astation's Station can both be checked
//! against it, through the shared vectors `r9-vectors-mailbox-calls`.
//!
//! **A transition never changes the mailbox it is called on.**
//! [`ReferenceMailbox::call`], [`ReferenceMailbox::heads`],
//! [`ReferenceMailbox::reset`], [`ReferenceMailbox::tick`] and
//! [`ReferenceMailbox::list_moved`] return the next state; `call` and
//! `heads` also the answer to send and what happened. A Station commits the
//! next state durably and only then sends the answer: `mailbox_stored` goes
//! only once the object is durably stored (rule 3).
//!
//! **Inputs and answers.** A call is the bytes the Station received, read
//! by the shared core's reader ([`super::mailbox::MailboxToStation`]), and
//! every answer is built by its builders, so what the model answers reads
//! back with [`super::mailbox::MailboxToHost`]. The calling host is the
//! link's verified association ([`LinkAssociation`]: account, root, host,
//! trust generation and connection), never a field of the call (rule 1).
//! The Station's copy of the device list is the [`CurrentHosts`] it was
//! last given.
//!
//! **What the model does** (rule numbers are §11.5's; where the rules leave
//! a choice, its "reference mailbox's readings", Atem's, agreed with Astation 2026-11-16,
//! #120 comment 6930157163):
//! - **Mailboxes** (rule 2): one per receiving `(account_id, genesis_hash,
//!   host_id, host_trust_gen)` of this device list, minted by the first
//!   object stored in it or the first `heads` with `host.senders` of its host
//!   (a refused put mints none), with a `mailbox_id` that is never reused
//!   ([`mailbox_id`]) and positions 1, 2, … in store order.
//! - **Puts** (rules 1 and 3), in this order: a put the shared reader
//!   refuses is dropped unanswered and counted ([`Dropped::Unread`]), one
//!   whose object, as received, is over what a page can carry at every
//!   position included (`too_large`, the reader's
//!   [`MAX_SERVED_OBJECT_BYTES`](super::mailbox::MAX_SERVED_OBJECT_BYTES):
//!   Atem's reading, agreed with Astation 2026-11-16); `forbidden` unless the caller
//!   is a current host at its link's generation, the object's sender, of the
//!   link's account and root, and the recipient is a current host at the
//!   generation the object names; `expired` when `now_ms` is at or past
//!   `expires_at`, or `expires_at` isn't after `created_at`, or is more than
//!   24 hours after it (Atem's reading, agreed with Astation 2026-11-16);
//!   then the key `(calling host_id, body.id)` within the recipient's
//!   mailbox: the same [`super::object_hash`] is answered `mailbox_stored`
//!   and charged nothing ([`Outcome::AlreadyStored`]), another is
//!   `id_reused` and the first stays; then the quotas; then the object is
//!   stored at the next position.
//! - **Quotas** ([`Quotas`], design II.4.3's starting figures by default):
//!   per sending host (the calling `host_id`), per receiving host (its
//!   mailbox) and per account (this device list), each in objects and in
//!   encoded bytes as received: the object's exact text in the put
//!   ([`super::mailbox::MailboxPut::object_bytes`]; design II.4.3, "the
//!   encoded wire bytes it received"), not the call's own fields. A stored
//!   object is charged once; a resend after it was removed is a new
//!   delivery, charged again. A page serves the object compact.
//! - **Pages** (rule 4): at most one object; `through` is fixed and covers
//!   every removed or expired position up to the next stored object (or
//!   the head); a call whose `after` is beyond the head gets the reset
//!   page.
//! - **Done** (rule 5): only on the caller's own mailbox; removes the object
//!   there, if any, freeing its key and quota, and answers the same either
//!   way.
//! - **Sync and done come only from a current host and name only its own
//!   mailbox** (rule 1): a caller that isn't a current host of the list at
//!   its link's generation (as for a put), or any other `mailbox_id`
//!   (another host's, an old one after a reset, an unknown one), is refused
//!   `forbidden`, and nothing of another mailbox is served or removed.
//! - **Expiry**: every transition first removes each object whose
//!   `expires_at` is at or before its `now_ms` (the receiver's `expired`).
//! - **Heads** (rule 6): `mailbox:{mailbox_id, head}`, the caller's own,
//!   only on a connection whose host announced `host.senders`
//!   (`host_features`). It is the Station's announcement on the link, not
//!   a call: it checks no current host.
//! - **Resets** (rule 7): [`Reset::NewMailbox`], a Station that can't vouch
//!   for a mailbox's positions minting a new one (what it held is lost and
//!   its keys and quota freed), or [`Reset::HeadBack`], a mailbox gone back
//!   under the same id (what it stored after that head is lost), the fault
//!   a host reads as a reset when a head comes below its cursor.
//!
//! **Natives' mailboxes** (designs/offline-tasks.md §2, agreed with
//! Astation, #120 7689760742, items 1 and 4): a second mailbox per receiving
//! host, its **native mailbox** ([`MailboxKind::Native`]), with its own
//! `mailbox_id` ([`native_mailbox_id`]), positions, quotas and
//! announcement (`heads.native_mailbox`, only on a connection whose host
//! announced `host.native_mail`: [`ReferenceMailbox::heads_with`]). Objects
//! are routed by their `type` only: a phone's put
//! ([`ReferenceMailbox::native_put`], the `mailbox_put` frame on its HTTPS
//! carrier) of an `atem-native-envelope` goes to its recipient's native
//! mailbox, and a host link's put of one is `forbidden`, as is a phone's put
//! of anything else. A phone's put is checked by [`check_native_put`] (the
//! Station's [`super::native_put_check`]) on the Station's copy of the
//! device list as last given ([`ReferenceMailbox::list_moved`],
//! [`ReferenceMailbox::natives_moved`]): `forbidden` unless its sender is a
//! current native holding `control` whose key signed it, intact, of this
//! account, to a current host at the generation it names; `expired` as rule
//! 3; then the key `(device_id, id)` within the native mailbox (the same
//! object stored already, `id_reused` otherwise); then natives' quotas
//! ([`Quotas::native`]: per sending native in every native mailbox, per
//! native mailbox and per account's native mailboxes, apart from host
//! senders'), each keeping a **reserve within the limit**
//! ([`native_room`]): 1/16 of its objects and that many × 4 KiB of its
//! bytes, which only an object of at most 4 KiB as received may take (a
//! `cancel` or `interrupt`: the builder pads every task over 4 KiB, so a
//! full queue of tasks never blocks them; Astation's reserve as its Station
//! computes it, §2.3). Sync and done come only from the receiving host's own link and name one of its two
//! mailboxes. A put the reader refuses is dropped (on the phone's carrier:
//! no frame, `too_large` HTTP 413).
//!
//! **Not modelled:** reserved capacity for host senders' small control
//! objects (rule 3: the Station's own, from the object's size),
//! answering within 30 seconds (rule 8), when `heads` goes (rule 6: on each
//! connection, every 30 seconds and at once when an object is stored; here
//! [`ReferenceMailbox::heads`] is asked for), and persistence.
use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::mailbox::{
    MailboxCallRefused, MailboxDone, MailboxDoneResult, MailboxEntry, MailboxPut,
    MailboxPutRefused, MailboxRefusedCall, MailboxStored, MailboxSync, MailboxSyncResult,
    MailboxToStation, PutRefusal,
};
use super::native::{NativeSenders, check_native_put};
use super::object_hash;
use crate::control::ledger::LinkAssociation;
use crate::control::relay::{Heads, HeadsWithMailbox, MailboxHead, RefusalCode, RelayError};
use crate::domain::{REFERENCE_MAILBOX_ID, REFERENCE_NATIVE_MAILBOX_ID};
use crate::encoding::{Hash32, enc, u64_field};
use crate::membership::Membership;
use crate::signed::SignedObject;

/// The longest lifetime an object may have: `expires_at` at most 24 hours
/// after `created_at` (rule 3).
pub const MAX_LIFETIME_MS: u64 = 24 * 60 * 60 * 1000;

/// One limit: at most `objects` objects and `bytes` encoded bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quota {
    pub objects: u64,
    pub bytes: u64,
}

/// The mailbox's limits (design II.4.3, "Limits"), whichever comes first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Quotas {
    /// Per sending host: its objects stored in every mailbox.
    pub sender: Quota,
    /// Per receiving host: the objects stored in its mailbox.
    pub receiver: Quota,
    /// Per account: every object stored for this device list.
    pub account: Quota,
}

impl Default for Quotas {
    /// The contract's starting figures: 128 objects or 32 MiB per sending
    /// host, 256 or 64 MiB per receiving host, 1,024 or 256 MiB per account.
    fn default() -> Self {
        const MIB: u64 = 1024 * 1024;
        Quotas {
            sender: Quota {
                objects: 128,
                bytes: 32 * MIB,
            },
            receiver: Quota {
                objects: 256,
                bytes: 64 * MIB,
            },
            account: Quota {
                objects: 1024,
                bytes: 256 * MIB,
            },
        }
    }
}

impl Quotas {
    /// Natives' starting figures (designs/offline-tasks.md §2.3, agreed
    /// with Astation, #120 7689760742, item 4), apart from host senders':
    /// 64 objects or 16 MiB per sending native in every native mailbox, 256
    /// or 64 MiB per native mailbox, 512 or 128 MiB per account's native
    /// mailboxes; each with its reserve ([`native_room`]).
    pub fn native() -> Self {
        const MIB: u64 = 1024 * 1024;
        Quotas {
            sender: Quota {
                objects: 64,
                bytes: 16 * MIB,
            },
            receiver: Quota {
                objects: 256,
                bytes: 64 * MIB,
            },
            account: Quota {
                objects: 512,
                bytes: 128 * MIB,
            },
        }
    }
}

/// An object of at most this many bytes as received may take a native
/// limit's reserve (designs/offline-tasks.md §2.3): a stop's size.
pub const RESERVED_OBJECT_BYTES: u64 = 4 * 1024;

/// A native limit keeps 1/this of its objects in reserve.
pub const RESERVE_DIVISOR: u64 = 16;

/// The part of a native limit an object of `bytes` (as received) may use
/// (designs/offline-tasks.md §2.3): all of it for an object of at most
/// [`RESERVED_OBJECT_BYTES`]; for a larger one, the limit less its reserve,
/// `objects / 16` objects (rounded down) and that many × 4 KiB of bytes.
pub fn native_room(quota: Quota, bytes: u64) -> Quota {
    if bytes <= RESERVED_OBJECT_BYTES {
        return quota;
    }
    let reserve = quota.objects / RESERVE_DIVISOR;
    Quota {
        objects: quota.objects - reserve,
        bytes: quota
            .bytes
            .saturating_sub(reserve.saturating_mul(RESERVED_OBJECT_BYTES)),
    }
}

/// Which of a receiving host's two mailboxes (designs/offline-tasks.md
/// §2.1): host senders' (`atem-envelope`, `atem-result`) or natives'
/// (`atem-native-envelope`). Neither kind's objects are ever stored in the
/// other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MailboxKind {
    Host,
    Native,
}

/// What is stored against a limit: objects and their encoded bytes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Usage {
    pub objects: u64,
    pub bytes: u64,
}

impl Usage {
    fn add(&mut self, bytes: u64) {
        self.objects += 1;
        self.bytes += bytes;
    }

    /// Whether one more object of `bytes` would go over `quota`.
    fn over(&self, quota: Quota, bytes: u64) -> bool {
        self.objects + 1 > quota.objects || self.bytes + bytes > quota.bytes
    }
}

/// The Station's copy of the device list, as the mailbox reads it: each
/// current host at the generation of its newest `add_host` (rules 1 and 3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CurrentHosts(BTreeMap<String, u64>);

impl CurrentHosts {
    pub fn new(hosts: impl IntoIterator<Item = (String, u64)>) -> Self {
        CurrentHosts(hosts.into_iter().collect())
    }

    /// A device list's current hosts.
    pub fn of(list: &Membership) -> Self {
        Self::new(
            list.hosts()
                .map(|host| (host.host_id.clone(), host.host_trust_gen)),
        )
    }

    /// The host's current generation, if it is a current host.
    pub fn generation(&self, host_id: &str) -> Option<u64> {
        self.0.get(host_id).copied()
    }

    /// Whether `host_id` is a current host at exactly `host_trust_gen`.
    pub fn is_current(&self, host_id: &str, host_trust_gen: u64) -> bool {
        self.generation(host_id) == Some(host_trust_gen)
    }

    /// Every current host and its generation, by host id.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0
            .iter()
            .map(|(host, generation)| (host.as_str(), *generation))
    }
}

/// A reset of one mailbox (rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reset {
    /// The Station can't vouch for the mailbox's positions (a restore, a
    /// lost store): a new `mailbox_id`, from position 1; what the old one
    /// held is lost, its keys and quota freed.
    NewMailbox,
    /// The mailbox went back to `head` under the same id: what it stored
    /// after that position is lost, and the next object is stored at
    /// `head + 1`. A Station must not do this (positions are never reused
    /// under a `mailbox_id`); the model does it so a host's handling of it
    /// can be checked.
    HeadBack { head: u64 },
}

/// Why a call got no answer: the Station dropped it and counted it, and
/// the caller retires it at its deadline, as an unanswered call (rule 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dropped {
    /// The shared core's reader refused it (rule 3, "A put the Station can't
    /// read", a put whose object a page couldn't carry at every position
    /// included, `too_large`:
    /// [`MAX_SERVED_OBJECT_BYTES`](super::mailbox::MAX_SERVED_OBJECT_BYTES);
    /// any other call likewise).
    Unread(RelayError),
}

/// What a transition did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Stored at `position` of the recipient's mailbox, and charged.
    Stored { position: u64 },
    /// The same object is stored under its key already, at `position`:
    /// answered `mailbox_stored`, charged nothing.
    AlreadyStored { position: u64 },
    /// `mailbox_put_refused` with this code.
    PutRefused(PutRefusal),
    /// No answer.
    Dropped(Dropped),
    /// A page: its scan boundary and the position of the object it lists,
    /// if any; `reset` when the call's `after` was beyond the head.
    Page {
        through: u64,
        position: Option<u64>,
        reset: bool,
    },
    /// `mailbox_done_result`; `removed` when an object was there.
    Done { removed: bool },
    /// `mailbox_sync_refused` or `mailbox_done_refused`, `forbidden`.
    Refused(MailboxRefusedCall),
    /// A `heads`, with the caller's mailbox head when it lists
    /// `host.senders`, and its native mailbox head when it lists
    /// `host.native_mail`.
    Heads {
        mailbox: Option<MailboxHead>,
        native_mailbox: Option<MailboxHead>,
    },
}

/// The next state, what to send (built by the shared core's builders; none
/// for a dropped call) and what happened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MailboxTransition {
    pub next: ReferenceMailbox,
    pub answer: Option<Value>,
    pub outcome: Outcome,
}

/// Why the model refused to take a call at all: the Station's own mistake,
/// never an answer on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelError {
    /// An account id that isn't 1 to 128 bytes.
    Malformed(&'static str),
    /// The caller's association lacks a part, or a part is out of its
    /// grammar.
    IncompleteLink,
    /// The caller's link belongs to another device list than this one.
    OtherAccount,
    /// The `heads` given can't be sent (its builder refused it).
    Heads(RelayError),
    /// A reset of a mailbox that doesn't exist, or a `HeadBack` not below
    /// its head.
    NoSuchReset,
}

/// A stored object.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stored {
    /// The calling host that put it (a native mailbox's: the native device
    /// that signed it): the first half of its key and the sender its quota
    /// counts.
    sender: String,
    /// Its body's `id`: the second half of its key.
    id: String,
    object_hash: Hash32,
    object: SignedObject,
    /// Its exact bytes as received, what it is charged.
    bytes: u64,
    expires_at: u64,
}

/// One mailbox.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Mailbox {
    mailbox_id: String,
    /// The last position given (0: none).
    head: u64,
    objects: BTreeMap<u64, Stored>,
}

/// A stored object, as a Station or a test sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredView {
    pub position: u64,
    pub sender: String,
    pub id: String,
    pub object_hash: Hash32,
    pub bytes: u64,
    pub expires_at: u64,
}

/// One device list's mailboxes at one Station (rule 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceMailbox {
    account_id: String,
    genesis_hash: Hash32,
    quotas: Quotas,
    native_quotas: Quotas,
    seed: [u8; 32],
    hosts: CurrentHosts,
    natives: NativeSenders,
    /// The hosts with a link to the Station now.
    online: BTreeSet<String>,
    /// By kind and receiving `(host_id, host_trust_gen)`.
    mailboxes: BTreeMap<MailboxKey, Mailbox>,
    /// How many `mailbox_id`s each receiving host's mailbox of each kind
    /// has had.
    minted: BTreeMap<MailboxKey, u64>,
    /// Calls dropped unanswered.
    dropped: u64,
}

/// A mailbox's kind and its receiving `(host_id, host_trust_gen)`.
type MailboxKey = (MailboxKind, String, u64);

/// The `mailbox_id` a reference mailbox seeded with `seed` mints for the
/// `n`th mailbox (from 0) of a receiving host: the first 16 bytes of
/// `SHA-256(enc(["atem-reference-mailbox-id-v1", seed, account_id,
/// genesis_hash, host_id, u64(host_trust_gen), u64(n)]))` as a UUID v4
/// (RFC 9562: the version nibble 4, the variant bits 10), written
/// lowercase. A Station gives each store a fresh seed from its CSPRNG, so
/// a restored store mints new ids; the vectors give a fixed one.
pub fn mailbox_id(
    seed: &[u8; 32],
    account_id: &str,
    genesis_hash: &Hash32,
    host_id: &str,
    host_trust_gen: u64,
    n: u64,
) -> String {
    minted_id(
        REFERENCE_MAILBOX_ID,
        seed,
        account_id,
        genesis_hash,
        host_id,
        host_trust_gen,
        n,
    )
}

/// The `mailbox_id` of a receiving host's `n`th native mailbox: as
/// [`mailbox_id`] under its own label, `atem-reference-native-mailbox-id-v1`,
/// so the two kinds' ids never meet.
pub fn native_mailbox_id(
    seed: &[u8; 32],
    account_id: &str,
    genesis_hash: &Hash32,
    host_id: &str,
    host_trust_gen: u64,
    n: u64,
) -> String {
    minted_id(
        REFERENCE_NATIVE_MAILBOX_ID,
        seed,
        account_id,
        genesis_hash,
        host_id,
        host_trust_gen,
        n,
    )
}

fn minted_id(
    label: &str,
    seed: &[u8; 32],
    account_id: &str,
    genesis_hash: &Hash32,
    host_id: &str,
    host_trust_gen: u64,
    n: u64,
) -> String {
    let digest = Hash32::of(&enc(&[
        label.as_bytes(),
        seed,
        account_id.as_bytes(),
        &genesis_hash.0,
        host_id.as_bytes(),
        &u64_field(host_trust_gen),
        &u64_field(n),
    ]));
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.0[..16]);
    uuid::Builder::from_random_bytes(bytes)
        .into_uuid()
        .to_string()
}

impl ReferenceMailbox {
    /// No mailbox yet, for the device list `(account_id, genesis_hash)`,
    /// with `quotas` and the `seed` its `mailbox_id`s come from, and no
    /// current host until [`ReferenceMailbox::list_moved`].
    pub fn new(
        account_id: &str,
        genesis_hash: Hash32,
        quotas: Quotas,
        seed: [u8; 32],
    ) -> Result<Self, ModelError> {
        if account_id.is_empty() || account_id.len() > MAX_ACCOUNT_ID_BYTES {
            return Err(ModelError::Malformed("account_id"));
        }
        Ok(ReferenceMailbox {
            account_id: account_id.to_owned(),
            genesis_hash,
            quotas,
            native_quotas: Quotas::native(),
            seed,
            hosts: CurrentHosts::default(),
            natives: NativeSenders::default(),
            online: BTreeSet::new(),
            mailboxes: BTreeMap::new(),
            minted: BTreeMap::new(),
            dropped: 0,
        })
    }

    pub fn account_id(&self) -> &str {
        &self.account_id
    }

    pub fn genesis_hash(&self) -> Hash32 {
        self.genesis_hash
    }

    pub fn quotas(&self) -> Quotas {
        self.quotas
    }

    /// Natives' quotas ([`Quotas::native`] unless given).
    pub fn native_quotas(&self) -> Quotas {
        self.native_quotas
    }

    /// The same model with natives' `quotas`.
    pub fn with_native_quotas(&self, quotas: Quotas) -> Self {
        let mut next = self.clone();
        next.native_quotas = quotas;
        next
    }

    /// The Station's natives holding `control`, as last given.
    pub fn natives(&self) -> &NativeSenders {
        &self.natives
    }

    /// The Station's copy of the device list moved for natives' puts:
    /// checked against `natives` from now on (with
    /// [`ReferenceMailbox::list_moved`]'s hosts). Mailboxes stay as they
    /// are.
    pub fn natives_moved(&self, natives: NativeSenders) -> Self {
        let mut next = self.clone();
        next.natives = natives;
        next
    }

    /// The Station's copy of the device list, as last given.
    pub fn hosts(&self) -> &CurrentHosts {
        &self.hosts
    }

    /// The Station's copy of the device list moved: puts are checked against
    /// `hosts` from now on. Mailboxes stay as they are.
    pub fn list_moved(&self, hosts: CurrentHosts) -> Self {
        let mut next = self.clone();
        next.hosts = hosts;
        next
    }

    /// The hosts with a link to the Station are now `online`: what a
    /// `mailbox_stored` says of its put's recipient.
    pub fn links_moved(&self, online: impl IntoIterator<Item = String>) -> Self {
        let mut next = self.clone();
        next.online = online.into_iter().collect();
        next
    }

    /// Every receiving host with a mailbox, by host id and generation.
    pub fn receivers(&self) -> impl Iterator<Item = (&str, u64)> {
        self.receivers_of(MailboxKind::Host)
    }

    /// Every receiving host with a native mailbox.
    pub fn native_receivers(&self) -> impl Iterator<Item = (&str, u64)> {
        self.receivers_of(MailboxKind::Native)
    }

    /// Every receiving host with a mailbox of `kind`.
    pub fn receivers_of(&self, kind: MailboxKind) -> impl Iterator<Item = (&str, u64)> {
        self.mailboxes
            .keys()
            .filter(move |key| key.0 == kind)
            .map(|(_, host_id, host_trust_gen)| (host_id.as_str(), *host_trust_gen))
    }

    /// The mailbox of a receiving host, if one was minted: its id and head.
    pub fn mailbox(&self, host_id: &str, host_trust_gen: u64) -> Option<MailboxHead> {
        self.mailbox_of(MailboxKind::Host, host_id, host_trust_gen)
    }

    /// The native mailbox of a receiving host, if one was minted.
    pub fn native_mailbox(&self, host_id: &str, host_trust_gen: u64) -> Option<MailboxHead> {
        self.mailbox_of(MailboxKind::Native, host_id, host_trust_gen)
    }

    /// The mailbox of `kind` of a receiving host, if one was minted.
    pub fn mailbox_of(
        &self,
        kind: MailboxKind,
        host_id: &str,
        host_trust_gen: u64,
    ) -> Option<MailboxHead> {
        self.mailboxes
            .get(&(kind, host_id.to_owned(), host_trust_gen))
            .map(|m| MailboxHead {
                mailbox_id: m.mailbox_id.clone(),
                head: m.head,
            })
    }

    /// The objects stored in a receiving host's mailbox, by position.
    pub fn stored(&self, host_id: &str, host_trust_gen: u64) -> Vec<StoredView> {
        self.stored_of(MailboxKind::Host, host_id, host_trust_gen)
    }

    /// The objects stored in a receiving host's native mailbox.
    pub fn native_stored(&self, host_id: &str, host_trust_gen: u64) -> Vec<StoredView> {
        self.stored_of(MailboxKind::Native, host_id, host_trust_gen)
    }

    /// The objects stored in a receiving host's mailbox of `kind`.
    pub fn stored_of(
        &self,
        kind: MailboxKind,
        host_id: &str,
        host_trust_gen: u64,
    ) -> Vec<StoredView> {
        self.mailboxes
            .get(&(kind, host_id.to_owned(), host_trust_gen))
            .map(|m| {
                m.objects
                    .iter()
                    .map(|(position, s)| StoredView {
                        position: *position,
                        sender: s.sender.clone(),
                        id: s.id.clone(),
                        object_hash: s.object_hash,
                        bytes: s.bytes,
                        expires_at: s.expires_at,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// What a sending host has stored, in every mailbox.
    pub fn sender_usage(&self, host_id: &str) -> Usage {
        self.usage(MailboxKind::Host, |_, stored| stored.sender == host_id)
    }

    /// What a receiving host's mailbox holds.
    pub fn receiver_usage(&self, host_id: &str, host_trust_gen: u64) -> Usage {
        self.usage(MailboxKind::Host, |key, _| {
            key.1 == host_id && key.2 == host_trust_gen
        })
    }

    /// What this device list's mailboxes hold.
    pub fn account_usage(&self) -> Usage {
        self.usage(MailboxKind::Host, |_, _| true)
    }

    /// What a native device has stored, in every native mailbox.
    pub fn native_sender_usage(&self, device_id: &str) -> Usage {
        self.usage(MailboxKind::Native, |_, stored| stored.sender == device_id)
    }

    /// What a receiving host's native mailbox holds.
    pub fn native_receiver_usage(&self, host_id: &str, host_trust_gen: u64) -> Usage {
        self.usage(MailboxKind::Native, |key, _| {
            key.1 == host_id && key.2 == host_trust_gen
        })
    }

    /// What this device list's native mailboxes hold.
    pub fn native_account_usage(&self) -> Usage {
        self.usage(MailboxKind::Native, |_, _| true)
    }

    /// What the mailboxes of `kind` hold, of the objects `counts` takes.
    fn usage(&self, kind: MailboxKind, counts: impl Fn(&MailboxKey, &Stored) -> bool) -> Usage {
        let mut usage = Usage::default();
        for (key, mailbox) in self.mailboxes.iter().filter(|(key, _)| key.0 == kind) {
            for stored in mailbox.objects.values() {
                if counts(key, stored) {
                    usage.add(stored.bytes);
                }
            }
        }
        usage
    }

    /// How many calls were dropped unanswered.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// A call (`mailbox_put`, `mailbox_sync` or `mailbox_done`), as the
    /// bytes received on the link whose verified association is `caller`,
    /// at `now_ms`.
    pub fn call(
        &self,
        caller: &LinkAssociation,
        bytes: &[u8],
        now_ms: u64,
    ) -> Result<MailboxTransition, ModelError> {
        self.check_caller(caller)?;
        let next = self.tick(now_ms);
        let call = match MailboxToStation::decode(bytes) {
            Ok(call) => call,
            Err(error) => return Ok(next.drop_call(Dropped::Unread(error))),
        };
        Ok(match call {
            MailboxToStation::Put(put) => next.put(caller, put, now_ms),
            MailboxToStation::Sync(sync) => next.sync(caller, sync),
            MailboxToStation::Done(done) => next.done(caller, done),
        })
    }

    /// The `heads` the Station sends `caller` at `now_ms`: `heads` with the
    /// caller's own mailbox head when its connection announced `host.senders`
    /// (its mailbox minted then if it had none), else `heads` as §11.4 has
    /// it.
    pub fn heads(
        &self,
        caller: &LinkAssociation,
        heads: &Heads,
        host_senders: bool,
        now_ms: u64,
    ) -> Result<MailboxTransition, ModelError> {
        self.heads_with(caller, heads, host_senders, false, now_ms)
    }

    /// [`ReferenceMailbox::heads`] on a connection whose host announced
    /// `host.senders` (`host_senders`) and `host.native_mail`
    /// (`native_mail`): each announcement adds the caller's own mailbox of
    /// its kind (minted then if it had none; designs/offline-tasks.md §2.4).
    pub fn heads_with(
        &self,
        caller: &LinkAssociation,
        heads: &Heads,
        host_senders: bool,
        native_mail: bool,
        now_ms: u64,
    ) -> Result<MailboxTransition, ModelError> {
        self.check_caller(caller)?;
        let mut next = self.tick(now_ms);
        let mut head_of = |kind, announced: bool| {
            announced.then(|| {
                let m = next.mailbox_or_mint(kind, &caller.host_id, caller.host_trust_gen);
                MailboxHead {
                    mailbox_id: m.mailbox_id.clone(),
                    head: m.head,
                }
            })
        };
        let mailbox = head_of(MailboxKind::Host, host_senders);
        let native_mailbox = head_of(MailboxKind::Native, native_mail);
        let answer = HeadsWithMailbox {
            heads: heads.clone(),
            mailbox: mailbox.clone(),
            native_mailbox: native_mailbox.clone(),
        }
        .to_json()
        .map_err(ModelError::Heads)?;
        Ok(MailboxTransition {
            next,
            answer: Some(answer),
            outcome: Outcome::Heads {
                mailbox,
                native_mailbox,
            },
        })
    }

    /// A phone's put (designs/offline-tasks.md §2.2): the `mailbox_put`
    /// frame `bytes` its HTTPS carrier received at `now_ms`, from a caller
    /// the Station admitted for this device list (check 1, the carrier's own;
    /// the Station hands each account's puts to its own model). The answer
    /// is the same frames as a host's put; a put the reader refuses has none
    /// (`too_large` is HTTP 413 on that carrier).
    pub fn native_put(&self, bytes: &[u8], now_ms: u64) -> MailboxTransition {
        let next = self.tick(now_ms);
        match MailboxPut::decode(bytes) {
            Ok(put) => next.put_native(put, now_ms),
            Err(error) => next.drop_call(Dropped::Unread(error)),
        }
    }

    /// A reset of a receiving host's mailbox (rule 7).
    pub fn reset(
        &self,
        host_id: &str,
        host_trust_gen: u64,
        reset: Reset,
    ) -> Result<Self, ModelError> {
        self.reset_of(MailboxKind::Host, host_id, host_trust_gen, reset)
    }

    /// A reset of a receiving host's mailbox of `kind` (rule 7; a native
    /// mailbox's on its own, designs/offline-tasks.md §2.1).
    pub fn reset_of(
        &self,
        kind: MailboxKind,
        host_id: &str,
        host_trust_gen: u64,
        reset: Reset,
    ) -> Result<Self, ModelError> {
        let key = (kind, host_id.to_owned(), host_trust_gen);
        let mut next = self.clone();
        let head = next
            .mailboxes
            .get(&key)
            .ok_or(ModelError::NoSuchReset)?
            .head;
        match reset {
            Reset::NewMailbox => {
                let mailbox_id = next.mint(&key);
                next.mailboxes.insert(
                    key,
                    Mailbox {
                        mailbox_id,
                        head: 0,
                        objects: BTreeMap::new(),
                    },
                );
            }
            Reset::HeadBack { head: back } => {
                if back >= head {
                    return Err(ModelError::NoSuchReset);
                }
                let mailbox = next.mailboxes.get_mut(&key).expect("checked above");
                mailbox.objects.retain(|position, _| *position <= back);
                mailbox.head = back;
            }
        }
        Ok(next)
    }

    /// The time is `now_ms`: every object whose `expires_at` has come is
    /// removed.
    pub fn tick(&self, now_ms: u64) -> Self {
        let mut next = self.clone();
        for mailbox in next.mailboxes.values_mut() {
            mailbox
                .objects
                .retain(|_, stored| stored.expires_at > now_ms);
        }
        next
    }

    // ------------------------------------------------------------ calls

    /// The caller is a complete association of this device list (the
    /// Station gives each device list's calls to its own model).
    fn check_caller(&self, caller: &LinkAssociation) -> Result<(), ModelError> {
        if !caller.complete() {
            return Err(ModelError::IncompleteLink);
        }
        if caller.account_id != self.account_id || caller.genesis_hash != self.genesis_hash {
            return Err(ModelError::OtherAccount);
        }
        Ok(())
    }

    fn drop_call(mut self, why: Dropped) -> MailboxTransition {
        self.dropped += 1;
        MailboxTransition {
            next: self,
            answer: None,
            outcome: Outcome::Dropped(why),
        }
    }

    fn mint(&mut self, key: &MailboxKey) -> String {
        let n = self.minted.entry(key.clone()).or_default();
        let mint = match key.0 {
            MailboxKind::Host => mailbox_id,
            MailboxKind::Native => native_mailbox_id,
        };
        let id = mint(
            &self.seed,
            &self.account_id,
            &self.genesis_hash,
            &key.1,
            key.2,
            *n,
        );
        *n += 1;
        id
    }

    fn mailbox_or_mint(
        &mut self,
        kind: MailboxKind,
        host_id: &str,
        host_trust_gen: u64,
    ) -> &mut Mailbox {
        let key = (kind, host_id.to_owned(), host_trust_gen);
        if !self.mailboxes.contains_key(&key) {
            let mailbox_id = self.mint(&key);
            self.mailboxes.insert(
                key.clone(),
                Mailbox {
                    mailbox_id,
                    head: 0,
                    objects: BTreeMap::new(),
                },
            );
        }
        self.mailboxes.get_mut(&key).expect("inserted above")
    }

    /// The caller's own mailbox of either kind, when `mailbox_id` names it
    /// and the caller is a current host of the list at its link's
    /// generation (rule 1, as for a put; designs/offline-tasks.md §2.4: its
    /// own two mailboxes).
    fn own(&self, caller: &LinkAssociation, mailbox_id: &str) -> Option<MailboxKey> {
        if !self
            .hosts
            .is_current(&caller.host_id, caller.host_trust_gen)
        {
            return None;
        }
        [MailboxKind::Host, MailboxKind::Native]
            .into_iter()
            .map(|kind| (kind, caller.host_id.clone(), caller.host_trust_gen))
            .find(|key| {
                self.mailboxes
                    .get(key)
                    .is_some_and(|m| m.mailbox_id == mailbox_id)
            })
    }

    /// Rules 1 and 3.
    fn put(mut self, caller: &LinkAssociation, put: MailboxPut, now_ms: u64) -> MailboxTransition {
        // A native's object on a host link: never stored by a host
        // (designs/offline-tasks.md §2.1).
        let Ok((_, body)) = put.mail() else {
            return refuse_put(self, &put, PutRefusal::Forbidden);
        };
        // Charged as received (design II.4.3); the reader bounded it.
        let bytes = put.object_bytes().len() as u64;
        let refuse = |next: ReferenceMailbox, code: PutRefusal| MailboxTransition {
            answer: Some(
                MailboxPutRefused {
                    request_id: put.request_id.clone(),
                    id: body.id.clone(),
                    code,
                }
                .to_json()
                .expect("the reader's own fields"),
            ),
            next,
            outcome: Outcome::PutRefused(code),
        };
        // Rule 1: a current host of the account, with its own objects; rule
        // 3: to a current host at the generation it names.
        let own = self
            .hosts
            .is_current(&caller.host_id, caller.host_trust_gen)
            && body.sender.host_id == caller.host_id
            && body.account_id == caller.account_id
            && body.genesis_hash == caller.genesis_hash;
        if !own
            || !self
                .hosts
                .is_current(&body.recipient.host_id, body.recipient.host_trust_gen)
        {
            return refuse(self, PutRefusal::Forbidden);
        }
        // Passed, or times no receiver takes (Atem's reading, agreed).
        if put_times_refused(body.created_at, body.expires_at, now_ms) {
            return refuse(self, PutRefusal::Expired);
        }
        let hash = object_hash(put.object());
        let recipient = (
            MailboxKind::Host,
            body.recipient.host_id.clone(),
            body.recipient.host_trust_gen,
        );
        // Only a store mints the recipient's mailbox: a refused put leaves
        // none behind.
        let held = self.mailboxes.get(&recipient).and_then(|mailbox| {
            mailbox
                .objects
                .iter()
                .find(|(_, s)| s.sender == caller.host_id && s.id == body.id)
                .map(|(position, s)| (*position, s.object_hash))
        });
        match held {
            Some((position, held)) if held == hash => {
                let answer = self.stored_answer(&put, &body.id, &body.recipient.host_id);
                return MailboxTransition {
                    next: self,
                    answer: Some(answer),
                    outcome: Outcome::AlreadyStored { position },
                };
            }
            Some(_) => return refuse(self, PutRefusal::IdReused),
            None => {}
        }
        if self
            .sender_usage(&caller.host_id)
            .over(self.quotas.sender, bytes)
            || self
                .receiver_usage(&recipient.1, recipient.2)
                .over(self.quotas.receiver, bytes)
            || self.account_usage().over(self.quotas.account, bytes)
        {
            return refuse(self, PutRefusal::Quota);
        }
        let answer = self.stored_answer(&put, &body.id, &body.recipient.host_id);
        let mailbox = self.mailbox_or_mint(MailboxKind::Host, &recipient.1, recipient.2);
        let position = mailbox.head + 1;
        mailbox.head = position;
        mailbox.objects.insert(
            position,
            Stored {
                sender: caller.host_id.clone(),
                id: body.id.clone(),
                object_hash: hash,
                object: put.object().clone(),
                bytes,
                expires_at: body.expires_at,
            },
        );
        MailboxTransition {
            next: self,
            answer: Some(answer),
            outcome: Outcome::Stored { position },
        }
    }

    /// A phone's put after the reader (designs/offline-tasks.md §2.2, §2.3):
    /// [`check_native_put`], the key `(device_id, id)` in the recipient's
    /// native mailbox, natives' quotas with their reserve, then stored.
    fn put_native(mut self, put: MailboxPut, now_ms: u64) -> MailboxTransition {
        let account = (self.account_id.clone(), self.genesis_hash);
        let body = match check_native_put(
            (&account.0, &account.1),
            &self.hosts,
            &self.natives,
            &put,
            now_ms,
        ) {
            Ok(body) => body,
            Err(code) => return refuse_put(self, &put, code),
        };
        let f = &body.fields;
        let bytes = put.object_bytes().len() as u64;
        let hash = object_hash(put.object());
        let recipient = (
            MailboxKind::Native,
            f.recipient.host_id.clone(),
            f.recipient.host_trust_gen,
        );
        let held = self.mailboxes.get(&recipient).and_then(|mailbox| {
            mailbox
                .objects
                .iter()
                .find(|(_, s)| s.sender == f.device_id && s.id == f.id)
                .map(|(position, s)| (*position, s.object_hash))
        });
        let answer = self.stored_answer(&put, &f.id, &f.recipient.host_id);
        match held {
            Some((position, held)) if held == hash => {
                return MailboxTransition {
                    next: self,
                    answer: Some(answer),
                    outcome: Outcome::AlreadyStored { position },
                };
            }
            Some(_) => return refuse_put(self, &put, PutRefusal::IdReused),
            None => {}
        }
        let q = self.native_quotas;
        if self
            .native_sender_usage(&f.device_id)
            .over(native_room(q.sender, bytes), bytes)
            || self
                .native_receiver_usage(&recipient.1, recipient.2)
                .over(native_room(q.receiver, bytes), bytes)
            || self
                .native_account_usage()
                .over(native_room(q.account, bytes), bytes)
        {
            return refuse_put(self, &put, PutRefusal::Quota);
        }
        let stored = Stored {
            sender: f.device_id.clone(),
            id: f.id.clone(),
            object_hash: hash,
            object: put.object().clone(),
            bytes,
            expires_at: f.expires_at,
        };
        let mailbox = self.mailbox_or_mint(MailboxKind::Native, &recipient.1, recipient.2);
        let position = mailbox.head + 1;
        mailbox.head = position;
        mailbox.objects.insert(position, stored);
        MailboxTransition {
            next: self,
            answer: Some(answer),
            outcome: Outcome::Stored { position },
        }
    }

    /// The answer to a stored `put` of the object `id` to `recipient`.
    fn stored_answer(&self, put: &MailboxPut, id: &str, recipient: &str) -> Value {
        MailboxStored {
            request_id: put.request_id.clone(),
            id: id.to_owned(),
            online: self.online.contains(recipient),
        }
        .to_json()
        .expect("the reader's own fields")
    }

    /// Rules 1 and 4.
    fn sync(self, caller: &LinkAssociation, sync: MailboxSync) -> MailboxTransition {
        let Some(key) = self.own(caller, &sync.mailbox_id) else {
            return refused(self, MailboxRefusedCall::Sync);
        };
        let mailbox = &self.mailboxes[&key];
        let head = mailbox.head;
        let reset = sync.after > head;
        let (through, entry) = if reset {
            (head, None)
        } else {
            let mut after = mailbox.objects.range(sync.after + 1..);
            match after.next() {
                // The first stored object, and every removed position up to
                // the next one (or the head).
                Some((position, stored)) => (
                    after.next().map_or(head, |(next, _)| next - 1),
                    Some(MailboxEntry::new(*position, &stored.object)),
                ),
                None => (head, None),
            }
        };
        let position = entry.as_ref().map(|e| e.position);
        let page = MailboxSyncResult {
            request_id: sync.request_id,
            mailbox_id: sync.mailbox_id,
            after: sync.after,
            head,
            through,
            objects: entry.into_iter().collect(),
        };
        let answer = page.to_json().expect("every stored object is served");
        MailboxTransition {
            next: self,
            answer: Some(answer),
            outcome: Outcome::Page {
                through,
                position,
                reset,
            },
        }
    }

    /// Rules 1 and 5.
    fn done(mut self, caller: &LinkAssociation, done: MailboxDone) -> MailboxTransition {
        let Some(key) = self.own(caller, &done.mailbox_id) else {
            return refused(self, MailboxRefusedCall::Done);
        };
        let mailbox = self.mailboxes.get_mut(&key).expect("its own");
        let removed = mailbox.objects.remove(&done.position).is_some();
        let answer = MailboxDoneResult {
            request_id: done.request_id,
            mailbox_id: done.mailbox_id,
            position: done.position,
        }
        .to_json()
        .expect("the reader's own fields");
        MailboxTransition {
            next: self,
            answer: Some(answer),
            outcome: Outcome::Done { removed },
        }
    }
}

/// `account_id`: 1 to this many bytes, as the device list's (§R9.2).
const MAX_ACCOUNT_ID_BYTES: usize = 128;

/// Rule 3's `expired`: at or past `expires_at`, or times no receiver takes
/// (`expires_at` not after `created_at`, or more than 24 h after it: Atem's
/// reading, agreed with Astation 2026-11-16).
pub(super) fn put_times_refused(created_at: u64, expires_at: u64, now_ms: u64) -> bool {
    now_ms >= expires_at || expires_at <= created_at || expires_at - created_at > MAX_LIFETIME_MS
}

/// `mailbox_put_refused` with `code`, naming the put's object (its id read
/// by the shared reader).
fn refuse_put(next: ReferenceMailbox, put: &MailboxPut, code: PutRefusal) -> MailboxTransition {
    MailboxTransition {
        answer: Some(
            MailboxPutRefused {
                request_id: put.request_id.clone(),
                id: put.object_id().expect("the reader read the body"),
                code,
            }
            .to_json()
            .expect("the reader's own fields"),
        ),
        next,
        outcome: Outcome::PutRefused(code),
    }
}

/// A refusal of `call`, with no `mailbox_id` echo: the reference models no
/// link's announcement, and the Station echoes the refused call's mailbox
/// only toward a host that announced `host.native_mail` (agreed with
/// Astation, #120 7808168877), so its answers are what every reader reads.
fn refused(next: ReferenceMailbox, call: MailboxRefusedCall) -> MailboxTransition {
    MailboxTransition {
        next,
        answer: Some(
            MailboxCallRefused {
                call,
                code: RefusalCode::Forbidden,
                mailbox_id: None,
            }
            .to_json()
            .expect("a refusal's one field"),
        ),
        outcome: Outcome::Refused(call),
    }
}

#[cfg(test)]
#[path = "reference_tests.rs"]
mod tests;
