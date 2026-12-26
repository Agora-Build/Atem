//! The host's durable r9 membership state (§R9.3–§R9.5): the verified
//! device list this host pinned at pairing, how carried suffixes become
//! durable before they are judged, freezes, the recorded write fault that
//! holds the host until a managing device reconciles it, the pending
//! recoveries on the host clock, and the replay at start.
//!
//! [`MembershipHost`] owns the files (`store`) and the in-memory log (the
//! `atem_client` verifier). It never touches attachments itself: every fence
//! goes through [`Fences`], which the runtime implements over its
//! `SessionHost` (r8 §H: the `control_revoked` fence with a raised
//! `control_gen`, attachments fenced, leases revoked, queued work rejected;
//! on a fault the same in memory, then the journal halts).
//!
//! **A carriage** ([`MembershipHost::apply_carriage`], one step of the
//! broker pass) that holds anything not stored already is written as the
//! carriage record first; only then is it evaluated. A commit writes the
//! intent (when the head moves), then `membership.json`, then the fences,
//! then `membership_applied`, then removes the intent and the record. A
//! freeze writes `membership.freeze`, then `membership.json`, then fences
//! every remote principal. Any failed write, fsync, rename or directory
//! fsync fails closed in the same step: the principals the uncommitted
//! change would fence (every remote principal when that can't be told: a
//! freeze, a carriage record that couldn't be written) are fenced in
//! memory, a freeze takes effect in memory, the journal halts, the fault is
//! recorded (`membership.fault`) and every later carriage of the run is
//! refused unread. Nothing is retried in the run. A failed
//! `membership_applied` write, or `trust_gen.lock` that can't be taken, is
//! such a fault too. A satisfied intent or committed carriage record that
//! can't be removed is a harmless leftover (§R9.3): no fault, no hold; the
//! next start removes it.
//!
//! **Fences are stricter than §R9.3's wording on purpose:** every r9 fence
//! (removal, `set_roles` of roles, scope or expiry, `remove_host` of this
//! host, a freeze) closes all of the principal's attachments, view ones
//! included, not only those with `control`; the client is re-admitted under
//! its new standing. "Every remote principal" is the session host's known
//! principals plus every member of the log.
//!
//! A host writes only while `membership.json` still names the pin it
//! opened (account, genesis, host and trust generation): after `atem
//! unpair` (which removes the list first, under `trust_gen.lock`) or a new
//! pin, the old host never writes again. A list that exists but can't be
//! opened is [`DeviceList::Failed`], distinct from no list: r9 admission is
//! refused on it (Task 7); r8 is unaffected.
//!
//! **At start** ([`MembershipHost::open`], before any remote admission and
//! before the session host resolves recovered work): `membership.json` and
//! its directory are fsynced; a freeze file in any state freezes; a
//! readable carriage record is replayed exactly as when it arrived (an
//! unreadable one holds the host); fences after `membership_applied` are
//! replayed (idempotent: the fence names the entry's `seq`); an intent left
//! beyond the head holds the host. A fault record holds it until a
//! [`MembershipHost::hello`] from a `native` manager whose carriage was clean
//! and whose verified head is the host's (reconciliation removes the
//! record). A crash with no recorded fault resumes normally.
//!
//! **Recovery waits** run on the host clock ([`host_now`]: wall time,
//! `CLOCK_MONOTONIC` and the boot id); [`MembershipHost::advance`] (the
//! 100 ms pass) ends them, writing `membership.json` before any effect, and
//! persists the time waited at least once a minute; [`MembershipHost::close`]
//! at an orderly stop writes it with the clean checkpoint naming the run's
//! `runtime_epoch`.
pub mod pairing;
pub mod store;

#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod fixtures_tests;
#[cfg(test)]
mod pairing_tests;
/// The test account's device list builder, shared with the binary tests.
#[cfg(test)]
#[path = "../../../tests/support/r9log.rs"]
pub(crate) mod r9log;
#[cfg(test)]
mod tests;

use super::host::{Effect, SessionHost};
use super::journal::Journal;
use crate::paths::PairingPaths;
use atem_client::canonical::StrictValue;
use atem_client::encoding::Hash32;
use atem_client::membership::entry::HostRecord;
use atem_client::membership::entry::{Action, Member, MemberKind, Role};
use atem_client::membership::stored::{freeze_to_json, parse_freeze};
use atem_client::membership::{
    Admission, Capacity, CapacityLevel, Effect as Change, Evaluation, Head, HeldTail, HostNow,
    Membership, RECOVERY_WAIT_MS, RecoveryState, Stop, UnknownAction,
};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use store::{DlFile, Store, WriteError};

/// `busy` detail when a carriage couldn't be made durable (§R9.3).
pub const DETAIL_NOT_RECORDED: &str = "device list not recorded";
/// `busy` detail while the host is held (§R9.3).
pub const DETAIL_NOT_RECONCILED: &str = "device list not reconciled";
/// Evidence is persisted at most this often (§R9.3 bounds).
const EVIDENCE_PERSIST_MS: u64 = 60_000;
/// The time waited is persisted at least this often (§R9.5).
const CHECKPOINT_MS: u64 = 60_000;
/// r9 files that exist only with a device list (§R9.3): one of them
/// without `membership.json` is a damaged or half-removed list.
const LEFTOVERS: [DlFile; 7] = [
    DlFile::Carriage,
    DlFile::Intent,
    DlFile::Freeze,
    DlFile::Fault,
    DlFile::FaultMirror,
    DlFile::HostChannelKey,
    DlFile::Applied,
];
/// Files removed with a device list (`atem unpair`, its leftovers' removal;
/// a pin replaces them with its ceremony's, a pin taken back removes the
/// keys and keeps the record of the id its reveal handed out) that are no
/// leftover: the host encryption key and its record (`r9::host_enc`), and a
/// Mac's machine proof key (`machine_proof`), grant nothing without the
/// list, so ones left behind (by a build that doesn't know them, or an
/// aborted ceremony's record) don't fail the list's start closed and count
/// as no device-list file.
pub(super) const DELETE_ONLY: [DlFile; 3] = [
    DlFile::HostEncKey,
    DlFile::HostEncGenerated,
    DlFile::EnclaveKey,
];
/// A device-list write fault is recorded: `membership.fault` or its mirror
/// in the journal's directory, in any state.
fn fault_recorded(store: &Store) -> bool {
    store.present(DlFile::Fault) || store.present(DlFile::FaultMirror)
}

/// `membership_applied` while `atem unpair` removes a list that never had
/// one (so a half-done removal still opens as failed, never as none).
const UNPAIRING_MARKER: &[u8] = br#"{"unpairing":true}"#;
/// `frozen_genesis` keeps at most this many hashes.
const MAX_FROZEN_GENESIS: usize = 16;

/// The host clock of §R9.5: wall time, `CLOCK_MONOTONIC` and the boot it
/// belongs to (the debug hook `ATEM_TEST_HOST_CLOCK` replaces all three).
pub fn host_now() -> HostNow {
    if let Some((wall_ms, mono_ms, boot_id)) = crate::runtime::test_hooks::host_clock() {
        return HostNow {
            wall_ms,
            mono_ms,
            boot_id,
        };
    }
    let wall_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid timespec for the call to fill.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    let mono_ms = ts.tv_sec as u64 * 1000 + ts.tv_nsec as u64 / 1_000_000;
    HostNow {
        wall_ms,
        mono_ms,
        boot_id: boot_id(),
    }
}

/// This boot's id. Unknown (unreadable) → a fresh id per process, so only
/// the persisted time waited carries over (the wait only gets longer).
fn boot_id() -> String {
    static ID: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    ID.get_or_init(|| {
        #[cfg(target_os = "linux")]
        if let Ok(id) = std::fs::read_to_string("/proc/sys/kernel/random/boot_id") {
            return id.trim().to_string();
        }
        // macOS: `kern.boottime` can shift when the wall clock is stepped;
        // that reads as a reboot, which only lengthens a wait (safe).
        #[cfg(target_os = "macos")]
        {
            let mut tv = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            let mut size = std::mem::size_of::<libc::timeval>();
            let name = c"kern.boottime";
            // SAFETY: `tv` and `size` describe a valid buffer for the value.
            let rc = unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    (&mut tv as *mut libc::timeval).cast(),
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0 {
                return format!("boot-{}.{}", tv.tv_sec, tv.tv_usec);
            }
        }
        format!("unknown-{}", uuid::Uuid::new_v4())
    })
    .clone()
}

/// The host this device list names (`membership.json`'s `host`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPin {
    pub host_id: String,
    pub host_trust_gen: u64,
}

/// Why a principal was fenced (Task 7 turns these into the client's error).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceReason {
    /// A removal (`unauthorized` "removed").
    Removed,
    /// `set_roles` (roles, scope, expiry): re-admitted under the new standing.
    Revoked,
    /// `remove_host` of this host.
    HostRemoved,
    /// A freeze (`account_frozen`).
    Frozen,
    /// A device-list write failed before Atem could tell what it changed
    /// (`busy` "device list not recorded").
    NotRecorded,
}

/// A fence of one principal (`member:<id>`, `service:<id>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fence {
    pub principal: String,
    pub reason: FenceReason,
    /// The membership entry that fenced it (0: a freeze or a fault).
    pub seq: u64,
    /// Durable (`control_revoked` written) or in memory only (a fault).
    pub durable: bool,
}

/// The session host's side of the fences (r8 §H).
pub trait Fences {
    /// The durable §H fence of `principal` by entry `seq` (0: no entry):
    /// idempotent per entry.
    fn fence(&mut self, principal: &str, seq: u64);
    /// A device-list fault: `principals` (every remote one with `None`)
    /// fenced in memory, then the journal halts.
    fn fault(&mut self, principals: Option<&[String]>);
    /// Every remote principal the host knows.
    fn remote_principals(&self) -> Vec<String>;
}

/// [`Fences`] over a `SessionHost`, collecting its effects for the runtime.
pub struct HostFences<'a, J: Journal> {
    pub host: &'a mut SessionHost<J>,
    pub effects: Vec<Effect>,
}

impl<'a, J: Journal> HostFences<'a, J> {
    pub fn new(host: &'a mut SessionHost<J>) -> Self {
        Self {
            host,
            effects: Vec::new(),
        }
    }
}

impl<J: Journal> Fences for HostFences<'_, J> {
    fn fence(&mut self, principal: &str, seq: u64) {
        let fx = self.host.fence_principal(principal, seq);
        self.effects.extend(fx);
    }

    fn fault(&mut self, principals: Option<&[String]>) {
        let fx = self.host.membership_fault(principals);
        self.effects.extend(fx);
    }

    fn remote_principals(&self) -> Vec<String> {
        self.host.remote_principals()
    }
}

/// What a carriage did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// Nothing to write (the same entries, an invalid or deferred tail with
    /// nothing before it, a window that needs an earlier start).
    Unchanged,
    /// Committed: entries, decisions, evidence or a replaced veto.
    Committed,
    /// The host is frozen (now or before): `account_frozen`.
    Frozen,
    /// A write failed: `busy` "device list not recorded"; fenced in memory,
    /// the journal halted.
    NotRecorded,
    /// Refused unread: a fault earlier in this run.
    Refused,
    /// The device list was removed (`atem unpair`) while the runtime ran:
    /// nothing is written again.
    Unpaired,
    /// Tests: the runtime "died" right after `membership.json` was durable.
    Crashed,
}

/// The result of [`MembershipHost::apply_carriage`].
#[derive(Debug)]
pub struct CarriageResult {
    pub carried: Carried,
    /// The evaluation (its `next` is the committed log), when one ran.
    pub evaluation: Option<Evaluation>,
    /// Principals fenced by this carriage, in order.
    pub fences: Vec<Fence>,
    /// The head moved, or a pending entry started or ended: every attachment
    /// gets `membership_head` (Task 7).
    pub announce: bool,
}

impl CarriageResult {
    /// The `seq` of the deferred entry this carriage stopped at (design
    /// I.4.3; §R9.3 step 2), if its evaluation stopped at one.
    pub fn deferred_at(&self) -> Option<u64> {
        let eval = self.evaluation.as_ref()?;
        match eval.stop.as_ref()? {
            Stop::Deferred { index, .. } => eval.carried.get(*index).map(|entry| entry.seq),
            _ => None,
        }
    }

    fn plain(carried: Carried) -> Self {
        CarriageResult {
            carried,
            evaluation: None,
            fences: Vec::new(),
            announce: false,
        }
    }

    /// No conflicting, invalid or deferred entry (reconciliation, §R9.3).
    pub fn clean(&self) -> bool {
        matches!(self.carried, Carried::Unchanged | Carried::Committed)
            && self.evaluation.as_ref().is_none_or(|e| e.stop.is_none())
    }
}

/// The answer to a `hello` after its carriage (§R9.3 step 5, "Held").
/// Returned once per `hello`, never stored: its size doesn't matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq)]
pub enum Hello {
    /// The membership side of admission (Task 7 adds scope, expiry, keys).
    Admit(Admission),
    /// Admitted once the sender's proof is verified, which then lifts the
    /// hold ([`MembershipHost::reconcile`]); never before.
    Reconcile(Admission),
    /// `busy` "device list not reconciled".
    NotReconciled,
    /// `busy` "device list not recorded" (a fault in this run).
    NotRecorded,
    /// `account_frozen`.
    Frozen,
    /// `busy` with the wait's detail: this host's own `add_host` is held
    /// behind the account's pending recovery (#234 item 2).
    RecoveryWait(RecoveryWait),
    /// `busy` "this host needs an update", naming the entry: the list is
    /// held at an unknown action (designs/projects.md §8).
    NeedsUpdate(UnknownAction),
}

/// An `init` before any key work (§R9.3, §R9.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Init {
    Accept,
    /// `account_frozen`.
    Frozen,
    /// `busy`: a device-list fault halted this run.
    Busy,
}

/// The runtime's device list as opened at start (§R9.3 "Crash recovery";
/// tests: the bridge's view of it).
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub enum DeviceList {
    /// No device list: this host isn't paired for r9.
    None,
    Open,
    /// It exists but couldn't be opened (damaged, unsynced, an applied head
    /// it doesn't hold): r9 admission must be refused (Task 7); r8 is
    /// unaffected.
    Failed,
}

/// `membership_applied`: the head whose fences are durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Applied {
    pub head: Head,
    /// The freeze's fences are durable too.
    pub frozen: bool,
}

/// Why the host is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// A fault record (in any state).
    Fault,
    /// The carriage record couldn't be read at start.
    CarriageUnreadable,
    /// An intent left beyond the head (`membership_unclean`).
    Unclean(Head),
    /// An intent whose `seq` holds another entry: only re-pairing ends it.
    IntentMismatch(Head),
}

/// The hold at an unknown action (designs/projects.md §8): the entry the
/// list is held at, which this build doesn't know, and what the carriage
/// that brought it held from that entry on, as received. Nothing from that
/// entry on is committed; kept in `membership.json` (`unknown_action`), so
/// a build that knows the action reads on from it at its start
/// ([`MembershipHost::open`]).
#[derive(Debug, Clone, PartialEq)]
pub struct UnknownHold {
    pub at: UnknownAction,
    pub kept: Vec<StrictValue>,
}

/// Why a host held at an unknown action sends no push hint, starts no
/// custody rotation and serves no remote client.
pub const NEEDS_UPDATE_HELD: &str = "the device list is held at an action this build doesn't know";

/// `Device list:`'s text on a host held at `at` (`atem status`).
pub fn needs_update_list_text(at: &UnknownAction) -> String {
    format!(
        "held at entry {} (action `{}`, which this build doesn't know); update Atem",
        at.seq, at.action
    )
}

/// `Authorization:`'s text on a host held at `at` (`atem status`).
pub fn needs_update_authorization_text(at: &UnknownAction) -> String {
    format!(
        "not authorized (the device list is held at entry {}, action `{}`, which this build doesn't know: update Atem; nothing is served until then)",
        at.seq, at.action
    )
}

/// Where the host's last carriage stopped at a deferred entry (design
/// I.4.3, "Deferred entries"; step 4): the entry the carriage stopped
/// before, and when the wait it depends on ends on this host, as
/// estimated then (R9.5). While there is one, every unstarted delegated
/// remote task waits (`host not ready`). The host stores no
/// deferred entry, so this names none: only where it stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeferredStop {
    /// The deferred entry's `seq`.
    pub seq: u64,
    /// When the pending entry's wait ends (wall ms, as estimated when the
    /// carriage stopped).
    pub until_ms: u64,
    /// The pending entry it waits for; none when a record that named it
    /// couldn't be read (then any pending entry's end clears it).
    pub on: Option<Hash32>,
}

/// The device list as host-work's start check reads it (step 4, Decision
/// 16: the views update when what they show commits): the committed list
/// and its state, told to the publisher at every change, before any fence
/// it brings reaches the session host.
#[derive(Debug, Clone)]
pub struct ListState {
    pub membership: std::sync::Arc<Membership>,
    pub frozen: bool,
    /// Held after a recorded fault or a carriage record that can't be
    /// reconciled (§R9.3).
    pub held: bool,
    /// Held at an action this build doesn't know (designs/projects.md §8):
    /// what is committed stands, and nothing new starts until an updated
    /// build reads on.
    pub needs_update: bool,
    /// A write fault in this run.
    pub faulted: bool,
    /// The list was removed (`atem unpair`) while the runtime ran.
    pub unpaired: bool,
    pub deferred: Option<DeferredStop>,
}

/// Where [`MembershipHost`] tells its [`ListState`].
pub type Publisher = Box<dyn FnMut(ListState) + Send>;

/// Told a commit just before [`MembershipHost`] writes it: the store (its
/// `trust_gen.lock` held), the committed list, the list about to be
/// written, and the pin. Host senders' encryption key stamps a pending
/// key's application here (`r9::host_enc::stamp_application_locked`), so
/// the evidence of when the host applied an entry is durable before the
/// entry is.
pub type CommitWatch = Box<dyn FnMut(&mut Store, &Membership, &Membership, &HostPin) + Send>;

pub struct MembershipHost {
    store: Store,
    m: Membership,
    pin: HostPin,
    runtime_epoch: u64,
    /// A freeze file exists but couldn't be read: frozen, without evidence.
    frozen_unreadable: bool,
    /// A device-list write failed in this run (why).
    faulted: Option<String>,
    held: Option<Held>,
    applied: Applied,
    evidence_dirty: bool,
    evidence_written_at: Option<u64>,
    checkpoint_at: u64,
    /// The previous run's clean checkpoint epoch, as read at start.
    previous_checkpoint: Option<u64>,
    /// `membership.json` disappeared (`atem unpair`): this host stops.
    unpaired: bool,
    /// Where the last carriage stopped at a deferred entry (see
    /// [`DeferredStop`]).
    deferred: Option<DeferredStop>,
    /// A pairing's held tail ([`RecoveryWait`]): the entries pinned behind
    /// the account's pending recovery, this host's own `add_host` among
    /// them, until every one is committed.
    held_tail: Option<HeldTail>,
    /// Applying the held entries stopped at one of them in this run
    /// ([`MembershipHost::apply_held`]): tried no more until a restart.
    held_failed: bool,
    /// The hold at an unknown action ([`UnknownHold`]), while it lasts: this
    /// run commits nothing at or beyond its entry.
    unknown: Option<UnknownHold>,
    /// Host-work's start view of the list (Decision 16).
    publisher: Option<Publisher>,
    /// Told each commit that moves the head, before it is written.
    commit_watch: Option<CommitWatch>,
    #[cfg(test)]
    crash_after_commit: bool,
}

impl std::fmt::Debug for MembershipHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MembershipHost")
            .field("head", &self.m.head())
            .field("faulted", &self.faulted)
            .field("held", &self.held)
            .finish_non_exhaustive()
    }
}

/// The principal a member speaks for (§R9.6).
pub fn principal_of(member: &Member) -> String {
    match member.kind {
        MemberKind::Native { .. } => format!("member:{}", member.device_id),
        MemberKind::Service { .. } => format!("service:{}", member.device_id),
    }
}

fn head_json(head: &Head) -> Value {
    head.to_json()
}

fn parse_json(bytes: &[u8]) -> Option<Value> {
    serde_json::from_slice(bytes).ok()
}

fn log(line: &str) {
    eprintln!("atem runtime: device list: {line}");
    #[cfg(test)]
    LOGGED.with(|l| l.borrow_mut().push(line.to_string()));
}

#[cfg(test)]
thread_local! {
    /// The lines written on this thread (tests read them).
    pub(super) static LOGGED: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Why a pinned host no longer answers anything as this host: a committed
/// `remove_host` of it (Astation's "Deny and revoke", or a manager's
/// removal). Its route (§R9.7b), custody and `atem status` say so.
pub const HOST_REMOVED: &str = "this host was removed from the device list";

/// `atem status`'s `Custody:` line on a removed host ([`host_removed_at`]).
pub const HOST_REMOVED_CUSTODY: &str = "this host was removed from the device list: custody stopped; pair again (atem unpair, then atem pair)";

/// `atem status`'s `Authorization:` line on a removed host.
pub const HOST_REMOVED_AUTHORIZATION: &str =
    "not authorized (this host was removed from the device list)";

/// What `atem status`'s `Relay:` line adds on a removed host: the link may
/// still be Astation's, never an r9 route.
pub const HOST_REMOVED_RELAY: &str = "Astation only; no r9 route: removed from the device list";

/// What it adds instead on a link the relay routed (no Astation) before the
/// removal: the relay still holds it, but nothing is served on it.
pub const HOST_REMOVED_ROUTED: &str = "nothing served: removed from the device list";

/// What `atem status`'s `Relay:` line adds while the relay keeps refusing
/// this host's route `unknown_host`: the Station's device list doesn't hold
/// this host (removed, and this host's own list hasn't caught up; Astation's
/// note, #120 7908054663 item 2). The retries slow meanwhile
/// (`app/retry.rs`).
pub const HOST_UNKNOWN_TO_STATION: &str = "the Station says this host isn't on the device list, perhaps removed; re-pair: atem unpair, then atem pair";

/// A committed removal of this host from its device list
/// ([`host_removed_at`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostRemoved {
    /// The `seq` of the latest `remove_host` naming the host; none when no
    /// entry does (never with a verified pin, whose list held its
    /// `add_host`: then nothing is claimed of an entry).
    pub seq: Option<u64>,
}

/// Whether this host, pinned as `host_id`, was removed from the committed
/// list `m`: the list no longer holds it (`Membership::host` is `None`; a
/// pinned list held its `add_host`), with the `seq` of the latest
/// `remove_host` naming it, if one does. The one predicate the device
/// list's status, the route, the lock state (all three through
/// [`MembershipHost::removed`]), custody and `atem status` read. It reads the
/// committed head only: a reader says what the list's own state (frozen,
/// held, faulted, a write to replay) says first, and "removed" only of an
/// open list.
pub fn host_removed_at(m: &Membership, host_id: &str) -> Option<HostRemoved> {
    if m.host(host_id).is_some() {
        return None;
    }
    let seq = last_removal(m, host_id);
    Some(HostRemoved { seq })
}

/// The `seq` of the latest `remove_host` in `m` naming `host_id`; the host
/// may have been added again since.
pub fn last_removal(m: &Membership, host_id: &str) -> Option<u64> {
    (1..=m.head().seq).rev().find(|seq| {
        matches!(
            m.entry(*seq).map(|e| &e.action),
            Some(Action::RemoveHost { host_id: removed }) if removed == host_id
        )
    })
}

/// The `Device list:` text of a removed host ([`host_removed_at`]): the
/// `remove_host` entry that removed it, when one names it.
pub fn host_removed_text(removed: HostRemoved) -> String {
    let entry = removed
        .seq
        .map(|seq| format!(" (remove_host at seq {seq})"))
        .unwrap_or_default();
    format!("{HOST_REMOVED}{entry}; remote access is off; re-pair: atem unpair, then atem pair")
}

// ── A pairing's held tail (#234 item 2, option B; owner decision 2026-12-20) ──

/// Where a pairing's held tail stands ([`MembershipHost::recovery_wait`],
/// [`recovery_wait_of`]): after a Recovery Kit restore where every manager
/// was lost, a pairing's device list can end in entries the kit-restored
/// manager signed while its `recovery_add` is still pending on this host,
/// this host's own `add_host` (and `host_enc_key`) among them. The host pins
/// the list up to the recovery and holds those entries (`membership.json`'s
/// `held`); its own 24 h wait starts at the pin on its own clock (§R9.5), as
/// any pending recovery's does. Until the recovery takes effect here its
/// `add_host` isn't in its committed list: it serves no r9 client, proves
/// no route and starts no custody rotation.
///
/// The wait counts time this host runs: within one boot from the pin,
/// across a reboot only what was persisted (§R9.5 "Timing"; a paired
/// host's runtime never exits when idle, so it runs while it waits).
///
/// An older build reads such a `membership.json` without its `held` (an
/// unknown field) and drops it at its next write: the host is then one its
/// list doesn't hold (fails closed) and is paired again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryWait {
    /// The recovery `entry_hash` is pending here: paired, waiting; usable at
    /// about `effective_at` (wall ms, the host clock's estimate, R9.5), or
    /// once another manager's approval reaches it.
    Waiting {
        entry_hash: Hash32,
        effective_at: u64,
    },
    /// The recovery took effect here; the held entries apply at the next
    /// pass.
    TakingEffect,
    /// The recovery was vetoed here: the held entries never apply; the host
    /// is paired again once the account is secure.
    Vetoed,
    /// The recovery was cancelled by the replacement of the Recovery Kit
    /// that signed it (§R9.5, `kit_replaced`): the held entries never apply.
    KitReplaced,
    /// The list holds another entry where a held one goes (it moved on
    /// without them): they never apply.
    Diverged,
    /// The recovery took effect, but a held entry is invalid there: this
    /// run tries no more ([`MembershipHost::apply_held`]; a held entry that
    /// waits again ends nothing), and the host is paired again.
    NotApplied,
}

/// `atem status`'s and runtime.log's words for a host waiting for the
/// account's recovery ([`RecoveryWait`]).
pub const RECOVERY_WAIT_ROUTE: &str = "waiting for the account's recovery";
/// The route's reason on a host whose held entries never apply.
pub const RECOVERY_VETOED_ROUTE: &str = "the account's recovery was vetoed";
/// The route's reason on a host whose recovery a kit replacement cancelled.
pub const RECOVERY_KIT_REPLACED_ROUTE: &str = "the account's recovery was cancelled";
/// The route's reason on a host whose list moved on without its entries.
pub const RECOVERY_DIVERGED_ROUTE: &str = "the device list moved on without this host";
/// The route's reason on a host whose held entries didn't apply.
pub const RECOVERY_NOT_APPLIED_ROUTE: &str = "this host's held entries didn't apply";
/// The r9 refusal's detail (`busy`) on a waiting host.
pub const DETAIL_RECOVERY_WAIT: &str = "this host waits for the account's recovery";
/// The r9 refusal's detail (`busy`) on a host whose held entries never
/// apply.
pub const DETAIL_RECOVERY_UNUSABLE: &str = "this host must be paired again";

/// The whole hours until `effective_at` on the host clock, rounded up (at
/// least 1).
pub fn hours_until(effective_at: u64, now_wall: u64) -> u64 {
    effective_at
        .saturating_sub(now_wall)
        .div_ceil(3_600_000)
        .max(1)
}

impl RecoveryWait {
    /// `DeviceListStatus.state`.
    pub fn state(self) -> &'static str {
        match self {
            RecoveryWait::Waiting { .. } | RecoveryWait::TakingEffect => "waiting",
            _ => "unusable",
        }
    }

    /// Why the host's route is off (§R9.7b).
    pub fn route(self) -> &'static str {
        match self {
            RecoveryWait::Waiting { .. } | RecoveryWait::TakingEffect => RECOVERY_WAIT_ROUTE,
            RecoveryWait::Vetoed => RECOVERY_VETOED_ROUTE,
            RecoveryWait::KitReplaced => RECOVERY_KIT_REPLACED_ROUTE,
            RecoveryWait::Diverged => RECOVERY_DIVERGED_ROUTE,
            RecoveryWait::NotApplied => RECOVERY_NOT_APPLIED_ROUTE,
        }
    }

    /// The `busy` detail an r9 `hello` gets.
    pub fn detail(self) -> &'static str {
        match self {
            RecoveryWait::Waiting { .. } | RecoveryWait::TakingEffect => DETAIL_RECOVERY_WAIT,
            _ => DETAIL_RECOVERY_UNUSABLE,
        }
    }

    /// What the host's state means for a person, after the subject ("this
    /// host can't be used; …" or the wait's words).
    fn unusable(self) -> &'static str {
        match self {
            RecoveryWait::Vetoed => {
                "the account's recovery was vetoed: this host can't be used; pair it again once the account is secure"
            }
            RecoveryWait::KitReplaced => {
                "the account's recovery was cancelled (its Recovery Kit was replaced): this host can't be used; pair it again"
            }
            RecoveryWait::Diverged => {
                "the device list moved on without this host's add_host: this host can't be used; pair it again"
            }
            RecoveryWait::NotApplied => {
                "the entries held behind the account's recovery didn't apply: this host can't be used; pair it again"
            }
            RecoveryWait::Waiting { .. } | RecoveryWait::TakingEffect => "",
        }
    }

    /// `atem status`'s `Device list:` text.
    pub fn list_text(self, now_wall: u64) -> String {
        match self {
            RecoveryWait::Waiting { effective_at, .. } => format!(
                "paired, waiting for the recovery (usable after about {} h more of this host running)",
                hours_until(effective_at, now_wall)
            ),
            RecoveryWait::TakingEffect => {
                "paired; the account's recovery took effect and this host's entries apply now"
                    .into()
            }
            other => format!("{}: atem unpair, then atem pair", other.unusable()),
        }
    }

    /// `atem status`'s `Authorization:` text.
    pub fn authorization_text(self, now_wall: u64) -> String {
        match self {
            RecoveryWait::Waiting { effective_at, .. } => format!(
                "not authorized (paired, waiting for the account's recovery: usable after about {} h more of this host running, or once another manager approves it)",
                hours_until(effective_at, now_wall)
            ),
            RecoveryWait::TakingEffect => {
                "not authorized yet (the account's recovery took effect; this host's entries apply now)".into()
            }
            RecoveryWait::Vetoed => "not authorized (the account's recovery was vetoed; pair this host again once the account is secure)".into(),
            RecoveryWait::KitReplaced => "not authorized (the account's recovery was cancelled; pair this host again)".into(),
            RecoveryWait::Diverged => "not authorized (the device list moved on without this host; pair it again)".into(),
            RecoveryWait::NotApplied => "not authorized (this host's held entries didn't apply; pair it again)".into(),
        }
    }

    /// `atem status`'s `Custody:` text.
    pub fn custody_text(self, now_wall: u64) -> String {
        match self {
            RecoveryWait::Waiting { effective_at, .. } => format!(
                "waits for the account's recovery (usable after about {} h more of this host running); the first rotation begins once it takes effect",
                hours_until(effective_at, now_wall)
            ),
            RecoveryWait::TakingEffect => "the account's recovery took effect; the first rotation begins once this host's entries apply".into(),
            other => format!(
                "custody never began: {} (atem unpair, then atem pair)",
                other.unusable()
            ),
        }
    }
}

/// [`RecoveryWait`] of the held tail `held` on the committed list `m` (none:
/// nothing held, or every held entry applied).
pub fn recovery_wait_of(
    m: &Membership,
    held: Option<&HeldTail>,
    now: &HostNow,
) -> Option<RecoveryWait> {
    let held = held?;
    if held.applied_in(m) {
        return None;
    }
    let record = m.record(&held.on);
    if let Some(decision) = record.and_then(|r| r.decision.as_ref())
        && decision.state == RecoveryState::Cancelled
    {
        return Some(match decision.reason {
            atem_client::membership::RecoveryReason::KitReplaced => RecoveryWait::KitReplaced,
            _ => RecoveryWait::Vetoed,
        });
    }
    if held.diverged_in(m) {
        return Some(RecoveryWait::Diverged);
    }
    Some(match record {
        Some(r) if r.state() == RecoveryState::Pending => RecoveryWait::Waiting {
            entry_hash: held.on,
            effective_at: r.clock.effective_at(now),
        },
        Some(_) => RecoveryWait::TakingEffect,
        None => RecoveryWait::Diverged,
    })
}

/// The held entries go in carriages of at most this many bytes (by
/// `carried_bytes`) and 64 entries, within §R9.3's bounds (256 KiB).
const HELD_PER_CARRIAGE_BYTES: usize = 192 * 1024;

/// The device list's use of its limits for `atem status` (D23): `N/1024
/// entries, M/256 members, H/64 hosts`, then what each limit at nearly
/// full or full means.
pub fn capacity_text(c: &Capacity) -> String {
    let mut text = format!(
        "{}/{} entries, {}/{} members, {}/{} hosts",
        c.entries, c.max_entries, c.members, c.max_members, c.hosts, c.max_hosts
    );
    for (_, _, warning) in limits(c) {
        if let Some(warning) = warning {
            text.push_str("; ");
            text.push_str(warning);
        }
    }
    text
}

/// Each limit: its name, level and what that level means (`None` below
/// 90 %). Advisory: the host still accepts every valid entry. A full
/// member list (and a full log) also refuses a Recovery Kit's
/// `recovery_add`, so the texts ask for a free place for it.
fn limits(c: &Capacity) -> [(&'static str, CapacityLevel, Option<&'static str>); 3] {
    use CapacityLevel::{Full, NearlyFull, Ok};
    let entries = c.entries_level();
    let members = c.members_level();
    let hosts = c.hosts_level();
    [
        (
            "entries",
            entries,
            match entries {
                Ok => None,
                NearlyFull => Some(
                    "entries nearly full: renewals use one entry each; a full list needs re-pairing",
                ),
                Full => Some(
                    "entries full: no device can be added, renewed or removed and a Recovery Kit can't recover the account; a full list needs re-pairing",
                ),
            },
        ),
        (
            "members",
            members,
            match members {
                Ok => None,
                NearlyFull => Some(
                    "members nearly full: remove expired or unused services so a place stays free for a Recovery Kit",
                ),
                Full => Some(
                    "members full: no device can be added and a Recovery Kit can't recover the account; remove expired or unused services",
                ),
            },
        ),
        (
            "hosts",
            hosts,
            match hosts {
                Ok => None,
                NearlyFull => Some("hosts nearly full: remove hosts no longer used"),
                Full => Some("hosts full: remove a host before adding one"),
            },
        ),
    ]
}

/// `members nearly full, hosts full`: the limits `pick` names.
fn limit_names(c: &Capacity, pick: impl Fn(usize, CapacityLevel) -> bool) -> Option<String> {
    let names: Vec<String> = limits(c)
        .iter()
        .enumerate()
        .filter(|(i, (_, level, _))| pick(*i, *level))
        .map(|(_, (name, level, _))| format!("{name} {}", level_words(*level)))
        .collect();
    (!names.is_empty()).then(|| names.join(", "))
}

fn level_words(level: CapacityLevel) -> &'static str {
    match level {
        CapacityLevel::Ok => "ok",
        CapacityLevel::NearlyFull => "nearly full",
        CapacityLevel::Full => "full",
    }
}

/// The runtime.log line when a committed change moves a limit into nearly
/// full or full (not on every commit, nor when it gets emptier), naming
/// the limits that crossed.
fn capacity_crossing(before: &Capacity, after: &Capacity) -> Option<String> {
    let was = limits(before);
    let crossed = limit_names(after, |i, level| {
        level > was[i].1 && level != CapacityLevel::Ok
    })?;
    Some(format!("{crossed}: {}", capacity_text(after)))
}

/// The runtime.log line when a list opens (a start, or the reopen after a
/// pin) already at nearly full or full.
fn capacity_at_open(c: &Capacity) -> Option<String> {
    let names = limit_names(c, |_, level| level != CapacityLevel::Ok)?;
    Some(format!("opened with {names}: {}", capacity_text(c)))
}

/// What a failed step makes uncertain: which principals it would fence.
struct Scope {
    /// These principals, each with its own reason and entry.
    list: Vec<Fence>,
    /// And every other remote principal, with this reason and entry (a
    /// `remove_host` of this host, a freeze, a carriage nobody evaluated).
    all: Option<(FenceReason, u64)>,
}

impl Scope {
    fn none() -> Scope {
        Scope {
            list: Vec::new(),
            all: None,
        }
    }

    fn all(reason: FenceReason) -> Scope {
        Scope {
            list: Vec::new(),
            all: Some((reason, 0)),
        }
    }

    /// The fences, in order: the listed ones, then everyone else.
    fn fences(self, host: &MembershipHost, fences: &dyn Fences, durable: bool) -> Vec<Fence> {
        let mut out: Vec<Fence> = self
            .list
            .into_iter()
            .map(|f| Fence { durable, ..f })
            .collect();
        if let Some((reason, seq)) = self.all {
            for principal in host.all_remote(fences) {
                if !out.iter().any(|f| f.principal == principal) {
                    out.push(Fence {
                        principal,
                        reason,
                        seq,
                        durable,
                    });
                }
            }
        }
        out
    }
}

impl MembershipHost {
    // ── Pairing and start ──

    /// Writes a pinned, verified log (pairing, R9.2), its
    /// `host_channel_key` and `membership_applied` at its head, under
    /// `trust_gen.lock`. Replaces any earlier device list: every r9 file
    /// left from an earlier one goes first (a stale carriage record, fault,
    /// freeze, key or applied head never survives a new pin). Tests (the
    /// runtime pins under its own lock, `pin_locked`).
    #[cfg(test)]
    pub fn pin(
        pairing: &PairingPaths,
        journal_dir: &Path,
        pin: &HostPin,
        m: &Membership,
        host_seed: &[u8; 32],
    ) -> Result<(), String> {
        let store = Store::new(pairing, journal_dir);
        let _lock = store.lock().map_err(|e| e.to_string())?;
        Self::pin_locked(pairing, journal_dir, pin, m, None, host_seed, None, None).map(|_| ())
    }

    /// [`MembershipHost::pin`] for a caller already holding
    /// `trust_gen.lock` (the pairing ceremony's apply). With `enc_key`
    /// (every ceremony's, host-work-v1 §11.5) the host encryption key the
    /// ceremony made and revealed is kept with the list, written before it
    /// (`r9::host_enc::keep_at_pin`): the record of its id, written before
    /// the reveal, stays (rebuilt if it was lost meanwhile). Without one
    /// (tests) the key and its record go like every other earlier file.
    /// `enclave_key` is the blob of the machine proof's key the ceremony
    /// made on a Mac with a Secure Enclave (`machine_proof`).
    /// With `held` (a pairing during the account's pending recovery, #234
    /// item 2) the entries held behind it are kept in `membership.json` with
    /// the list (`RecoveryWait`); the recovery's wait started when the
    /// pairing verified the list, on this host's clock. What happened to
    /// the key, as runtime.log lines.
    #[allow(clippy::too_many_arguments)]
    pub fn pin_locked(
        pairing: &PairingPaths,
        journal_dir: &Path,
        pin: &HostPin,
        m: &Membership,
        held: Option<&HeldTail>,
        host_seed: &[u8; 32],
        enc_key: Option<&crate::session_protocol::r9::host_enc::CeremonyKey>,
        enclave_key: Option<&[u8]>,
    ) -> Result<Vec<String>, String> {
        let mut store = Store::new(pairing, journal_dir);
        #[cfg(test)]
        if let Some(injected) = PIN_FAULT.with(|f| f.take()) {
            store.inject(injected);
        }
        // `membership.json` first: a pin interrupted after it fails closed
        // (a leftover without the list) until the next pin or unpair.
        store.remove(DlFile::State).map_err(|e| e.to_string())?;
        for file in LEFTOVERS.into_iter().chain(DELETE_ONLY) {
            if file == DlFile::HostEncGenerated && enc_key.is_some() {
                continue;
            }
            store.remove(file).map_err(|e| e.to_string())?;
        }
        // An earlier list's deferral names nothing of this one (and is
        // dropped when it opens anyway).
        let _ = store.remove(DlFile::Deferred);
        store
            .replace(DlFile::HostChannelKey, &host_key_bytes(host_seed))
            .map_err(|e| e.to_string())?;
        let lines = match enc_key {
            Some(key) => crate::session_protocol::r9::host_enc::keep_at_pin(&mut store, key)
                .map_err(|e| format!("cannot keep the host encryption key: {e}"))?,
            None => Vec::new(),
        };
        if let Some(blob) = enclave_key {
            store
                .replace(DlFile::EnclaveKey, blob)
                .map_err(|e| e.to_string())?;
        }
        let applied = Applied {
            head: m.head(),
            frozen: m.frozen().is_some(),
        };
        store
            .replace(DlFile::Applied, &applied_bytes(&applied))
            .map_err(|e| e.to_string())?;
        // §R9.6: a pinned host always has its revoked-grants files, so
        // their loss is never read as a fresh host.
        crate::session_protocol::r9::seed_revoked_journal(
            journal_dir,
            &pairing.revoked_floor,
            host_now().wall_ms,
        )
        .map_err(|e| format!("cannot seed the revoked grants: {e}"))?;
        // The list last: until it is there, whatever was written is a
        // leftover that fails closed.
        store
            .replace(DlFile::State, &state_bytes(m, pin, held, None, None))
            .map_err(|e| e.to_string())?;
        Ok(lines)
    }

    /// Opens the device list at a runtime start (§R9.3 "Crash recovery"),
    /// before any remote admission and before the session host resolves its
    /// recovered work. `None` when this host has no device list (not paired
    /// for r9). An `Err` disables remote sessions (`welcome.host_error`):
    /// nothing is reset silently.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn open(
        pairing: &PairingPaths,
        journal_dir: &Path,
        runtime_epoch: u64,
        now: &HostNow,
        fences: &mut dyn Fences,
    ) -> Result<Option<(MembershipHost, Vec<Fence>)>, String> {
        Self::open_watched(pairing, journal_dir, runtime_epoch, now, fences, None)
    }

    /// [`MembershipHost::open`], `watch` told the commit a carriage record's
    /// replay makes (host senders' encryption key: the replay is the entry's
    /// first durable application, stamped then), and kept as the commit
    /// watch until another is set.
    pub fn open_watched(
        pairing: &PairingPaths,
        journal_dir: &Path,
        runtime_epoch: u64,
        now: &HostNow,
        fences: &mut dyn Fences,
        watch: Option<CommitWatch>,
    ) -> Result<Option<(MembershipHost, Vec<Fence>)>, String> {
        let store = Store::new(pairing, journal_dir);
        let state_path = store.path(DlFile::State);
        if !store::present(&state_path) {
            // Any r9 leftover without the list (an `atem unpair` that
            // stopped midway, a damaged profile) fails closed: never "not
            // an r9 host" on a host that was one.
            let leftovers: Vec<&str> = LEFTOVERS
                .into_iter()
                .filter(|f| store.present(*f))
                .map(DlFile::name)
                .collect();
            if !leftovers.is_empty() {
                return Err(format!(
                    "the device list is missing but {} is there; run atem unpair, then atem pair",
                    leftovers.join(", ")
                ));
            }
            return Ok(None);
        }
        let _lock = store.lock().map_err(|e| e.to_string())?;
        store
            .sync_at_start()
            .map_err(|e| format!("cannot sync {}: {e}", state_path.display()))?;
        let damaged = || {
            format!(
                "{} is damaged; re-pair this host (atem unpair, then atem pair)",
                state_path.display()
            )
        };
        let bytes = store
            .read(DlFile::State)
            .map_err(|e| format!("cannot read {}: {e}", state_path.display()))?
            .ok_or_else(damaged)?;
        let value = parse_json(&bytes).ok_or_else(damaged)?;
        let State {
            m,
            pin,
            checkpoint: previous_checkpoint,
            held: held_tail,
            unknown: kept,
        } = parse_state(&value).ok_or_else(damaged)?;
        // A held tail whose recovery is still pending verifies as it will
        // apply (#234 item 2): a file that says otherwise was changed.
        if let Some(held) = &held_tail
            && m.frozen().is_none()
            && m.record(&held.on)
                .is_some_and(|r| r.state() == RecoveryState::Pending)
            && !held.applied_in(&m)
            && !held.diverged_in(&m)
            && let Err(refusal) = m.check_held(held, now)
        {
            log(&format!(
                "membership.json refused: its held entries: {refusal}"
            ));
            return Err(damaged());
        }
        let applied = match store.read(DlFile::Applied) {
            // An `atem unpair` that stopped before the list's removal began
            // and couldn't take its marker back: as if no record (every
            // fence is replayed, idempotently).
            Ok(Some(bytes)) if bytes == UNPAIRING_MARKER => None,
            Ok(Some(bytes)) => Some(parse_applied(&bytes).ok_or_else(|| {
                format!(
                    "{} is damaged; re-pair this host (atem unpair, then atem pair)",
                    store.path(DlFile::Applied).display()
                )
            })?),
            Ok(None) => None,
            Err(e) => return Err(format!("cannot read membership_applied: {e}")),
        };
        if let Some(a) = &applied {
            let ours = m.entry(a.head.seq).map(|e| e.hash());
            if a.head.seq > m.head().seq || ours != Some(a.head.hash) {
                return Err(format!(
                    "{} names a head the device list doesn't hold",
                    store.path(DlFile::Applied).display()
                ));
            }
        }
        // The fault record and its mirror vouch for each other: either
        // one, in any state, holds the host (losing one file never lifts
        // a hold an observed fault put on it).
        let fault_present = fault_recorded(&store);
        let fault_intent = [DlFile::Fault, DlFile::FaultMirror]
            .into_iter()
            .find_map(|file| {
                store
                    .read(file)
                    .ok()
                    .flatten()
                    .and_then(|b| parse_json(&b))
                    .and_then(|v| v.get("intent").and_then(Head::from_json))
            });
        let mut host = MembershipHost {
            store,
            m,
            pin,
            runtime_epoch,
            frozen_unreadable: false,
            faulted: None,
            held: None,
            // No record: replay every entry's fences (idempotent).
            applied: applied.unwrap_or(Applied {
                head: Head {
                    seq: 0,
                    hash: Hash32([0; 32]),
                },
                frozen: false,
            }),
            evidence_dirty: false,
            evidence_written_at: None,
            checkpoint_at: now.mono_ms,
            previous_checkpoint,
            unpaired: false,
            deferred: None,
            held_tail,
            held_failed: false,
            unknown: None,
            publisher: None,
            commit_watch: watch,
            #[cfg(test)]
            crash_after_commit: false,
        };
        host.deferred = host.read_deferred();
        // The first clock reading of this run: time before it isn't counted.
        host.m.checkpoint(now);

        // 1. A freeze file in any state.
        if host.store.present(DlFile::Freeze) && host.m.frozen().is_none() {
            let freeze = host
                .store
                .read(DlFile::Freeze)
                .ok()
                .flatten()
                .and_then(|b| parse_json(&b))
                .and_then(|v| parse_freeze(&v).ok());
            let restored = freeze.is_some_and(|freeze| host.m.restore_freeze(freeze).is_ok());
            if !restored {
                host.frozen_unreadable = true;
            }
        }

        let mut fenced = Vec::new();
        // 2. The carriage record, replayed as when it arrived.
        if host.store.present(DlFile::Carriage) {
            let record = host
                .store
                .read(DlFile::Carriage)
                .ok()
                .flatten()
                .and_then(|b| parse_json(&b))
                .and_then(|v| parse_carriage(&v));
            match record {
                Some(entries) => {
                    if !host.is_frozen() {
                        let result = host.commit_carriage(&entries, now, fences, true);
                        fenced.extend(result.fences);
                    } else {
                        host.remove_leftover(DlFile::Carriage);
                    }
                }
                None => {
                    log("the carriage record can't be read; held until a manager reconciles");
                    host.held = Some(Held::CarriageUnreadable);
                    host.record_fault(DlFile::Carriage, None, now);
                    // Removed only once the fault record holds the host;
                    // else the record itself holds it at the next start.
                    if fault_recorded(&host.store) {
                        let _ = host.store.remove(DlFile::Carriage);
                    }
                }
            }
        }
        // The entries kept at an unknown action, read again as the
        // carriage they came in (designs/projects.md §8): a build that
        // knows the action commits them and reads on; any other is held
        // there again. A frozen or faulted list reads nothing.
        if let Some(hold) = kept {
            if host.is_frozen() || host.faulted.is_some() {
                host.unknown = Some(hold);
            } else {
                let result = host.commit_carriage(&hold.kept, now, fences, true);
                fenced.extend(result.fences);
                if host.unknown.is_none() && host.faulted.is_none() {
                    log(&format!(
                        "entry {} (action `{}`), which an earlier build didn't know, is read now (head {}); the hold is over",
                        hold.at.seq,
                        hold.at.action,
                        host.m.head().seq
                    ));
                    host.write_state(now, fences, &mut fenced);
                }
            }
        }
        // The freeze's own `membership.json` write, if it was lost.
        if host.m.frozen().is_some() && !host.state_says_frozen() && host.faulted.is_none() {
            host.write_state(now, fences, &mut fenced);
        }

        // 3. Fences after `membership_applied`.
        if host.faulted.is_none() {
            host.replay_fences(now, fences, &mut fenced);
        }

        // 4. Held: a fault record, an unreadable record, an intent left over.
        if host.store.present(DlFile::Intent) {
            let intent = host
                .store
                .read(DlFile::Intent)
                .ok()
                .flatten()
                .and_then(|b| parse_json(&b))
                .and_then(|v| Head::from_json(&v));
            match intent {
                Some(intent) if host.m.entry(intent.seq).map(|e| e.hash()) == Some(intent.hash) => {
                    // Reached: harmless.
                    let _ = host.store.remove(DlFile::Intent);
                }
                intent => {
                    let intent = intent.unwrap_or(Head {
                        seq: u64::MAX,
                        hash: Hash32([0; 32]),
                    });
                    log("an intent is left beyond the head; held until a manager reconciles");
                    host.record_fault(DlFile::Intent, Some(intent), now);
                    if fault_recorded(&host.store) {
                        let _ = host.store.remove(DlFile::Intent);
                    }
                    host.held = Some(host.intent_hold(intent));
                }
            }
        }
        if host.held.is_none() && (fault_present || fault_recorded(&host.store)) {
            host.held = Some(match fault_intent {
                Some(intent) => host.intent_hold(intent),
                None => Held::Fault,
            });
        }
        if let Some(held) = &host.held {
            log(&format!(
                "held ({held:?}): remote access waits for a managing device"
            ));
        }
        if let Some(line) = capacity_at_open(&host.m.capacity()) {
            log(&line);
        }
        host.settle_deferred();
        Ok(Some((host, fenced)))
    }

    /// An intent not satisfied by the head: beyond it, or another entry at
    /// its `seq`.
    fn intent_hold(&self, intent: Head) -> Held {
        match self.m.entry(intent.seq) {
            Some(e) if e.hash() == intent.hash => Held::Fault,
            Some(_) => Held::IntentMismatch(intent),
            None => Held::Unclean(intent),
        }
    }

    fn state_says_frozen(&self) -> bool {
        self.store
            .read(DlFile::State)
            .ok()
            .flatten()
            .and_then(|b| parse_json(&b))
            .is_some_and(|v| v.get("frozen").is_some())
    }

    // ── Queries ──

    pub fn membership(&self) -> &Membership {
        &self.m
    }

    pub fn head(&self) -> Head {
        self.m.head()
    }

    pub fn pin_of(&self) -> &HostPin {
        &self.pin
    }

    /// Where a pairing's held tail stands (#234 item 2): `None` on a host
    /// that holds nothing (or whose held entries all applied).
    pub fn recovery_wait(&self, now: &HostNow) -> Option<RecoveryWait> {
        match recovery_wait_of(&self.m, self.held_tail.as_ref(), now)? {
            RecoveryWait::TakingEffect if self.held_failed => Some(RecoveryWait::NotApplied),
            wait => Some(wait),
        }
    }

    /// Whether this host was removed ([`host_removed_at`]). Not while a
    /// pairing's held tail waits for the account's recovery: this host's new
    /// `add_host` is in it, and the committed list still ends in an earlier
    /// removal, or in none.
    pub fn removed(&self, now: &HostNow) -> Option<HostRemoved> {
        match self.recovery_wait(now) {
            Some(_) => None,
            None => host_removed_at(&self.m, &self.pin.host_id),
        }
    }

    /// A pairing's held tail, while one is kept.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn held_tail(&self) -> Option<&HeldTail> {
        self.held_tail.as_ref()
    }

    /// This host's own record (§R9.2: its newest `add_host`): the committed
    /// list's, else, while a pairing's held tail waits for the account's
    /// recovery (#234 item 2), the held `add_host`'s (the key the pin's
    /// `host_channel_key` must match).
    pub fn own_host(&self) -> Option<&HostRecord> {
        if let Some(host) = self.m.host(&self.pin.host_id) {
            return Some(host);
        }
        match self.recovery_wait(&host_now())? {
            RecoveryWait::Waiting { .. } | RecoveryWait::TakingEffect => {
                self.held_tail.as_ref()?.add_host(&self.pin.host_id)
            }
            _ => None,
        }
    }

    /// A carriage's evaluation: with a held tail whose recovery is still
    /// pending, a manager's decision of it carried behind the held entries
    /// applies at once (`Membership::evaluate_holding`, #234 item 2).
    fn evaluate(&self, carried: &[StrictValue], now: &HostNow) -> Evaluation {
        match &self.held_tail {
            Some(held)
                if self
                    .m
                    .record(&held.on)
                    .is_some_and(|r| r.state() == RecoveryState::Pending) =>
            {
                self.m.evaluate_holding(carried, &held.on, now)
            }
            _ => self.m.evaluate(carried, now),
        }
    }

    /// Drops the held tail once the committed list holds every held entry
    /// (the write that committed the last one wrote none: `state_bytes`).
    fn settle_held(&mut self) {
        if self
            .held_tail
            .as_ref()
            .is_some_and(|held| held.applied_in(&self.m))
        {
            log(&format!(
                "the entries held behind the account's recovery are committed (head {}); this host is usable",
                self.m.head().seq
            ));
            self.held_tail = None;
        }
    }

    /// The 100 ms pass, after [`MembershipHost::advance`] (#234 item 2): once
    /// the account's recovery took effect here (its wait ended, or a
    /// manager's approval), the held entries are applied as a carriage
    /// (§R9.3: recorded, evaluated, committed), at most a carriage's bounds
    /// a pass; the commit that holds the last one drops the held tail.
    /// `None` when there is nothing to apply, or no carriage can apply now
    /// (a frozen or faulted list, one `atem unpair` removed: no attempt, no
    /// line). A carriage of them that stops at one of them invalid there
    /// ends the attempts of this run (`RecoveryWait::NotApplied`, one
    /// runtime.log line; the next start tries once more): such a host is
    /// paired again.
    pub fn apply_held(&mut self, now: &HostNow, fences: &mut dyn Fences) -> Option<CarriageResult> {
        if self.is_frozen() || self.faulted.is_some() || self.unpaired {
            return None;
        }
        if self.recovery_wait(now) != Some(RecoveryWait::TakingEffect) {
            return None;
        }
        let head = self.m.head().seq;
        let mut bytes = 1;
        let carried: Vec<StrictValue> = self
            .held_tail
            .as_ref()?
            .entries
            .iter()
            .filter(|e| e.seq > head)
            .map(|e| {
                StrictValue::parse(e.object().to_json().to_string().as_bytes(), usize::MAX)
                    .expect("an entry's wire form is strict")
            })
            .take_while(|v| {
                bytes += v.value().to_string().len() + 1;
                bytes <= HELD_PER_CARRIAGE_BYTES
            })
            .take(atem_client::membership::MAX_CARRIAGE_ENTRIES)
            .collect();
        if carried.is_empty() {
            return None;
        }
        log(&format!(
            "the account's recovery took effect; applying the {} entr{} held behind it",
            carried.len(),
            if carried.len() == 1 { "y" } else { "ies" }
        ));
        let result = self.apply_carriage(&carried, now, fences);
        // Invalid where it stands: final (a deferral waits on, a conflict
        // is the list moving on: `RecoveryWait::Diverged`).
        let stopped = result
            .evaluation
            .as_ref()
            .and_then(|eval| eval.stop.as_ref())
            .filter(|stop| matches!(stop, Stop::Invalid { .. }));
        if let Some(stop) = stopped
            && self.recovery_wait(now) == Some(RecoveryWait::TakingEffect)
        {
            log(&format!(
                "the entries held behind the account's recovery didn't apply ({stop:?}); this host can't be used: pair it again (atem unpair, then atem pair)"
            ));
            self.held_failed = true;
            self.publish();
        }
        Some(result)
    }

    /// Where the host's last carriage stopped at a deferred entry, while
    /// the wait it depends on lasts and no later carriage committed past it
    /// (design I.4.3, "Deferred entries"): every unstarted delegated remote
    /// task waits meanwhile. The start view reads it in `list_state`, the
    /// host's own fetch at every pass.
    pub fn deferred_stop(&self) -> Option<DeferredStop> {
        self.deferred
    }

    /// Host-work's start view of the list (step 4, Decision 16): told the
    /// list's state now, and again at every change, before any fence the
    /// change brings reaches the session host.
    pub fn set_publisher(&mut self, publisher: Publisher) {
        self.publisher = Some(publisher);
        self.publish();
    }

    pub fn has_publisher(&self) -> bool {
        self.publisher.is_some()
    }

    /// Told each commit that moves the head, just before it is written
    /// (the host encryption key).
    pub fn set_commit_watch(&mut self, watch: CommitWatch) {
        self.commit_watch = Some(watch);
    }

    /// The list as host-work's start check reads it.
    pub fn list_state(&self) -> ListState {
        ListState {
            membership: std::sync::Arc::new(self.m.clone()),
            frozen: self.is_frozen(),
            held: self.held.is_some(),
            needs_update: self.unknown.is_some(),
            faulted: self.faulted.is_some(),
            unpaired: self.unpaired,
            deferred: self.deferred,
        }
    }

    fn publish(&mut self) {
        if self.publisher.is_some() {
            let state = self.list_state();
            if let Some(publisher) = self.publisher.as_mut() {
                publisher(state);
            }
        }
    }

    /// The deferral `membership_deferred` keeps (none without the file). One
    /// that can't be read holds tasks as a deferral at the next
    /// `seq` naming no pending entry (fail closed), until a pending entry's
    /// wait ends or a carriage commits past it.
    fn read_deferred(&mut self) -> Option<DeferredStop> {
        let why = match self.store.read(DlFile::Deferred) {
            Ok(None) => return None,
            Ok(Some(bytes)) => match parse_deferred(&bytes) {
                Some(d) => return Some(d),
                None => "damaged".to_string(),
            },
            Err(e) => e.to_string(),
        };
        log(&format!(
            "{} can't be read ({why}); delegated remote tasks wait until a pending entry's wait ends or a carriage commits past the head",
            self.store.path(DlFile::Deferred).display()
        ));
        Some(DeferredStop {
            seq: self.m.head().seq.saturating_add(1),
            until_ms: 0,
            on: None,
        })
    }

    /// `membership_deferred` as the deferral is (a failed
    /// write is logged: the deferral holds in memory for this run, and the
    /// next carriage that stops there records it again).
    fn write_deferred(&mut self) {
        let written = match self.deferred {
            Some(d) => self.store.replace(DlFile::Deferred, &deferred_bytes(&d)),
            None => self.store.remove(DlFile::Deferred),
        };
        if let Err(e) = written {
            log(&format!("cannot record the deferral: {e}"));
        }
    }

    /// Where the deferral stands now. Only a change of where it stopped
    /// (`seq`, `on`) counts: the estimated end moves with every carriage's
    /// clocks (each read to the millisecond on its own) and is kept as first
    /// estimated. A change is logged and kept on disk (`membership_deferred`).
    fn set_deferred(&mut self, next: Option<DeferredStop>) {
        let at = |d: &Option<DeferredStop>| d.map(|d| (d.seq, d.on));
        if at(&next) == at(&self.deferred) {
            return;
        }
        match (&self.deferred, &next) {
            (_, Some(d)) => log(&format!(
                "a carriage stopped at a deferred entry (seq {}); delegated remote tasks wait until its wait ends",
                d.seq
            )),
            (Some(_), None) => log("the deferral ended; delegated remote tasks go on"),
            (None, None) => {}
        }
        self.deferred = next;
        self.write_deferred();
    }

    /// A carriage's evaluation, once `self.m` is what it committed: a stop
    /// at a deferred entry is recorded (its `seq`, and when the pending
    /// entry it waits for ends), and a deferral it carried past ends.
    fn note_stop(&mut self, eval: &Evaluation, now: &HostNow) {
        if let Some(Stop::Deferred { index, on }) = &eval.stop
            && let Some(entry) = eval.carried.get(*index)
        {
            let until_ms = self.m.record(on).map_or_else(
                || now.wall_ms.saturating_add(RECOVERY_WAIT_MS),
                |r| r.clock.effective_at(now),
            );
            self.set_deferred(Some(DeferredStop {
                seq: entry.seq,
                until_ms,
                on: Some(*on),
            }));
        }
        self.settle_deferred();
    }

    /// Whether an evaluation that changed nothing else still moves the
    /// deferral (a carriage that stops at a deferred entry and appends
    /// nothing).
    fn deferred_changes(&self, eval: &Evaluation) -> bool {
        matches!(eval.stop, Some(Stop::Deferred { .. })) || self.deferred.is_some()
    }

    /// The deferral ends when a later carriage committed past it, or when
    /// the wait it depends on ended (approved, vetoed or elapsed: R9.5).
    fn settle_deferred(&mut self) {
        let Some(d) = self.deferred else {
            return;
        };
        let pending =
            |r: &atem_client::membership::RecoveryRecord| r.state() == RecoveryState::Pending;
        let past = self.m.head().seq >= d.seq;
        let waited = match &d.on {
            Some(on) => self.m.record(on).is_none_or(|r| !pending(r)),
            None => !self.m.records().iter().any(pending),
        };
        if past || waited {
            self.set_deferred(None);
        }
    }

    /// Frozen: durably, in memory after a failed freeze write, or by a
    /// freeze file that couldn't be read.
    pub fn is_frozen(&self) -> bool {
        self.m.frozen().is_some() || self.frozen_unreadable
    }

    /// The freeze file is on disk (in any state).
    #[cfg(any(test, debug_assertions))]
    pub fn frozen_durable(&self) -> bool {
        self.store.present(DlFile::Freeze)
    }

    /// A device-list write failed in this run: remote admission, dispatch
    /// and remote input are stopped (the journal halted) until the restart.
    pub fn faulted(&self) -> Option<&str> {
        self.faulted.as_deref()
    }

    /// No remote admission until a manager reconciles (§R9.3).
    pub fn held(&self) -> Option<&Held> {
        self.held.as_ref()
    }

    /// The entry the list is held at, of an action this build doesn't know
    /// (designs/projects.md §8): nothing is served until a build that knows
    /// it reads on. None on a frozen list, which says so itself.
    pub fn needs_update(&self) -> Option<&UnknownAction> {
        self.unknown
            .as_ref()
            .filter(|_| !self.is_frozen())
            .map(|hold| &hold.at)
    }

    /// The entries of `carried` this host may still read: all of them, or,
    /// held at an unknown action, those at a stored `seq` (a conflicting
    /// history is still judged, §R9.4); nothing from the held entry on.
    fn before_hold<'a>(&self, carried: &'a [StrictValue]) -> &'a [StrictValue] {
        if self.unknown.is_none() {
            return carried;
        }
        let head = self.m.head().seq;
        let stored = carried
            .iter()
            .take_while(|value| {
                value
                    .value()
                    .pointer("/body/seq")
                    .and_then(Value::as_u64)
                    .is_some_and(|seq| seq <= head)
            })
            .count();
        &carried[..stored]
    }

    /// Notes the hold `eval` began (designs/projects.md §8): the entry it
    /// stopped at, of an action this build doesn't know, and what `carried`
    /// held from it on. True when it did; the caller writes it.
    fn keep_unknown(&mut self, eval: &Evaluation, carried: &[StrictValue]) -> bool {
        let Some(Stop::UnknownAction { index, unknown }) = &eval.stop else {
            return false;
        };
        log(&format!(
            "held at entry {} (action `{}`, which this build doesn't know): nothing from it on is committed and no remote client is served; update Atem",
            unknown.seq, unknown.action
        ));
        self.unknown = Some(UnknownHold {
            at: unknown.clone(),
            kept: carried[*index..].to_vec(),
        });
        true
    }

    /// An intent beyond the head (`membership_unclean`).
    #[cfg(any(test, debug_assertions))]
    pub fn unclean(&self) -> Option<Head> {
        match &self.held {
            Some(Held::Unclean(head) | Held::IntentMismatch(head)) => Some(*head),
            _ => None,
        }
    }

    #[cfg(any(test, debug_assertions))]
    pub fn applied(&self) -> Applied {
        self.applied
    }

    #[cfg(any(test, debug_assertions))]
    pub fn carriage_record_present(&self) -> bool {
        self.store.present(DlFile::Carriage)
    }

    #[cfg(any(test, debug_assertions))]
    pub fn fault_record_present(&self) -> bool {
        fault_recorded(&self.store)
    }

    /// The previous run's clean checkpoint named this `runtime_epoch`.
    pub fn previous_checkpoint(&self) -> Option<u64> {
        self.previous_checkpoint
    }

    /// `atem unpair` removed the device list while this runtime ran: the
    /// runtime drops this host (nothing is written again).
    pub fn unpaired(&self) -> bool {
        self.unpaired
    }

    /// Whether the device list is there; once it is gone (`atem unpair`, which
    /// removes it under `trust_gen.lock`) this host never writes again, so an
    /// unpaired list isn't brought back. A pairing removes it too, and writes
    /// the new one last: gone while that lock is held says nothing yet.
    fn still_paired(&mut self) -> bool {
        let gone = |store: &Store| !store::present(&store.path(DlFile::State));
        if !self.unpaired && gone(&self.store) {
            if self.store.locked() || !gone(&self.store) {
                return false;
            }
            log("the device list was removed (atem unpair); remote membership stops");
            self.unpaired = true;
            self.publish();
        }
        !self.unpaired
    }

    /// Before a write: `trust_gen.lock`, then the pinned identity checked
    /// against `membership.json` (account, genesis, host and its trust
    /// generation, as this host opened them). `Ok(None)`: the list was
    /// removed or replaced by another pin (`atem unpair`, `atem pair`)
    /// while this runtime ran, so this host never writes again. `Err`: the
    /// lock couldn't be taken (a write fault of `file`).
    fn lock_for_write(
        &mut self,
        file: DlFile,
    ) -> Result<Option<crate::memory::trust::TrustLock>, WriteError> {
        let lock = self.store.lock().map_err(|e| WriteError {
            file,
            step: store::Step::TempWrite,
            message: format!("cannot take trust_gen.lock: {e}"),
        })?;
        if !self.unpaired && !self.same_pin() {
            log("the device list was removed or re-pinned; this host no longer writes it");
            self.unpaired = true;
            self.publish();
        }
        Ok((!self.unpaired).then_some(lock))
    }

    /// While held, the evidence that holds the host (a kept carriage record
    /// or intent) may be overwritten or removed only once the fault record
    /// is durable: it is written again here if it is missing. Still
    /// missing: a fault of the carriage (refused unread, fail closed), and
    /// nothing of the evidence is touched.
    fn hold_is_durable(&mut self, now: &HostNow) -> Result<(), WriteError> {
        let Some(held) = self.held.clone() else {
            return Ok(());
        };
        if fault_recorded(&self.store) {
            return Ok(());
        }
        let (file, intent) = match held {
            Held::Unclean(intent) | Held::IntentMismatch(intent) => (DlFile::Intent, Some(intent)),
            Held::CarriageUnreadable => (DlFile::Carriage, None),
            Held::Fault => (DlFile::Fault, None),
        };
        self.record_fault(file, intent, now);
        if fault_recorded(&self.store) {
            Ok(())
        } else {
            Err(WriteError {
                file: DlFile::Fault,
                step: store::Step::TempWrite,
                message: "the hold's fault record can't be written; the carriage is refused".into(),
            })
        }
    }

    /// `membership.json` still names this host's pin.
    fn same_pin(&self) -> bool {
        #[derive(serde::Deserialize)]
        struct Pin {
            account_id: String,
            genesis_hash: String,
            host: HostField,
        }
        #[derive(serde::Deserialize)]
        struct HostField {
            host_id: String,
            host_trust_gen: u64,
        }
        let Ok(Some(bytes)) = self.store.read(DlFile::State) else {
            return false;
        };
        let Ok(pin) = serde_json::from_slice::<Pin>(&bytes) else {
            return false;
        };
        pin.account_id == self.m.account_id()
            && pin.genesis_hash == self.m.genesis_hash().to_hex()
            && pin.host.host_id == self.pin.host_id
            && pin.host.host_trust_gen == self.pin.host_trust_gen
    }

    #[cfg(test)]
    pub fn store(&self) -> &Store {
        &self.store
    }

    #[cfg(test)]
    pub fn store_mut(&mut self) -> &mut Store {
        &mut self.store
    }

    /// The runtime is killed (tests: `Carried::Crashed`) right after the next
    /// durable `membership.json`, before its fences.
    #[cfg(test)]
    pub fn crash_after_commit(&mut self) {
        self.crash_after_commit = true;
    }

    /// Tests: a crash armed with [`MembershipHost::crash_after_commit`]
    /// hasn't happened yet.
    #[cfg(test)]
    pub fn crash_armed(&self) -> bool {
        self.crash_after_commit
    }

    /// `init` (§R9.3, §R9.4): frozen first, then a fault of this run.
    pub fn init(&self) -> Init {
        if self.is_frozen() {
            Init::Frozen
        } else if self.faulted.is_some() {
            Init::Busy
        } else {
            Init::Accept
        }
    }

    // ── Carriage ──

    /// Applies a carried suffix or window (§R9.3 "Applying a carriage",
    /// "Writing the device list"), from any route or the host's own relay
    /// fetch: one step of the broker pass, before the carrier's admission.
    pub fn apply_carriage(
        &mut self,
        carried: &[StrictValue],
        now: &HostNow,
        fences: &mut dyn Fences,
    ) -> CarriageResult {
        if !self.still_paired() {
            return CarriageResult::plain(Carried::Unpaired);
        }
        if self.is_frozen() {
            return CarriageResult::plain(Carried::Frozen);
        }
        if self.faulted.is_some() {
            return CarriageResult::plain(Carried::Refused);
        }
        // Waits that ended are applied (and written) first, as the 100 ms
        // pass would.
        let mut early = Vec::new();
        let advanced = self.advance(now, fences);
        if self.faulted.is_some() {
            return CarriageResult::plain(Carried::Refused);
        }
        let carried = self.before_hold(carried);
        // §R9.3 step 0: only a carriage within the bounds is recorded; one
        // past them is refused (`carriage_too_large`) before any write.
        if !self.holds_anything_new(carried) || past_carriage_bounds(carried) {
            let eval = self.evaluate(carried, now);
            let mut result = CarriageResult::plain(Carried::Unchanged);
            result.announce = !advanced.is_empty();
            result.evaluation = Some(eval);
            return result;
        }
        let record = carriage_bytes(self.runtime_epoch, &self.m.head(), carried);
        let written = match self.lock_for_write(DlFile::Carriage) {
            Ok(None) => return CarriageResult::plain(Carried::Unpaired),
            Ok(Some(lock)) => self
                .hold_is_durable(now)
                .and_then(|()| self.store.replace(DlFile::Carriage, &record))
                .map(|()| lock),
            Err(e) => Err(e),
        };
        let _lock = match written {
            Ok(lock) => lock,
            Err(e) => {
                // Never evaluated: every remote principal, refused unread.
                log(&format!("cannot record a carriage: {e}"));
                self.fail(
                    e,
                    Scope::all(FenceReason::NotRecorded),
                    now,
                    fences,
                    &mut early,
                );
                let mut result = CarriageResult::plain(Carried::NotRecorded);
                result.fences = early;
                return result;
            }
        };
        let mut result = self.commit_carriage(carried, now, fences, false);
        result.announce |= !advanced.is_empty();
        result
    }

    /// Anything the log doesn't store already: an entry beyond the head, a
    /// different one at a stored `seq`, or one that doesn't parse.
    fn holds_anything_new(&self, carried: &[StrictValue]) -> bool {
        carried.iter().any(
            |value| match atem_client::membership::Entry::from_strict(value) {
                Ok(entry) => self
                    .m
                    .entry(entry.seq)
                    .is_none_or(|e| e.hash() != entry.hash()),
                Err(_) => true,
            },
        )
    }

    /// Evaluates a durably recorded carriage and commits it (steps 1–4 of
    /// "Writing the device list"); `replay` at start.
    fn commit_carriage(
        &mut self,
        carried: &[StrictValue],
        now: &HostNow,
        fences: &mut dyn Fences,
        replay: bool,
    ) -> CarriageResult {
        let mut fenced = Vec::new();
        let eval = self.evaluate(carried, now);
        let froze = eval.next.frozen().is_some() && self.m.frozen().is_none();
        if froze {
            return self.commit_freeze(eval, now, fences, replay);
        }
        let held_now = self.keep_unknown(&eval, carried);
        if !eval.changed(&self.m) {
            // The hold alone: written before anything acts on it.
            if held_now {
                if let Err(e) = self.store.replace(
                    DlFile::State,
                    &state_bytes(
                        &self.m,
                        &self.pin,
                        self.held_tail.as_ref(),
                        self.unknown.as_ref(),
                        None,
                    ),
                ) {
                    log(&format!("cannot write the device list: {e}"));
                    self.fail(e, Scope::none(), now, fences, &mut fenced);
                    return CarriageResult {
                        carried: Carried::NotRecorded,
                        evaluation: None,
                        fences: fenced,
                        announce: false,
                    };
                }
                self.publish();
            }
            self.remove_leftover(DlFile::Carriage);
            if self.deferred_changes(&eval) {
                self.note_stop(&eval, now);
                self.publish();
            }
            return CarriageResult {
                carried: Carried::Unchanged,
                evaluation: Some(eval),
                fences: fenced,
                announce: false,
            };
        }
        let head_moves = eval.next.head() != self.m.head();
        let evidence_only = !head_moves
            && eval
                .effects
                .iter()
                .all(|e| matches!(e, Change::Evidence(_)));
        if evidence_only
            && !replay
            && !held_now
            && self
                .evidence_written_at
                .is_some_and(|at| now.mono_ms.saturating_sub(at) < EVIDENCE_PERSIST_MS)
        {
            // Counted in memory (and runtime.log) until the next write.
            log("ignored conflicting history (evidence counted in memory)");
            self.m = eval.next.clone();
            self.note_stop(&eval, now);
            self.publish();
            self.evidence_dirty = true;
            self.remove_leftover(DlFile::Carriage);
            return CarriageResult {
                carried: Carried::Committed,
                evaluation: Some(eval),
                fences: fenced,
                announce: false,
            };
        }
        let planned = self.planned_fences(&eval);
        if head_moves
            && let Err(e) = self.store.replace(
                DlFile::Intent,
                &head_json(&eval.next.head()).to_string().into_bytes(),
            )
        {
            log(&format!("cannot record the intent: {e}"));
            self.fail(e, planned, now, fences, &mut fenced);
            return CarriageResult {
                carried: Carried::NotRecorded,
                evaluation: None,
                fences: fenced,
                announce: false,
            };
        }
        if head_moves && let Some(watch) = self.commit_watch.as_mut() {
            watch(&mut self.store, &self.m, &eval.next, &self.pin);
        }
        if let Err(e) = self.store.replace(
            DlFile::State,
            &state_bytes(
                &eval.next,
                &self.pin,
                self.held_tail.as_ref(),
                self.unknown.as_ref(),
                None,
            ),
        ) {
            log(&format!("cannot write the device list: {e}"));
            self.fail(e, planned, now, fences, &mut fenced);
            return CarriageResult {
                carried: Carried::NotRecorded,
                evaluation: None,
                fences: fenced,
                announce: false,
            };
        }
        if evidence_only {
            self.evidence_written_at = Some(now.mono_ms);
        }
        self.evidence_dirty = false;
        if let Some(line) = capacity_crossing(&self.m.capacity(), &eval.next.capacity()) {
            log(&line);
        }
        self.m = eval.next.clone();
        self.settle_held();
        // Host-work's start check sees the committed list before any of its
        // fences reaches the session host (Decision 16).
        self.note_stop(&eval, now);
        self.publish();
        if self.crash_now() {
            return CarriageResult {
                carried: Carried::Crashed,
                evaluation: Some(eval),
                fences: fenced,
                announce: false,
            };
        }
        // Fences, then `membership_applied`.
        for f in planned.fences(self, fences, true) {
            fences.fence(&f.principal, f.seq);
            fenced.push(f);
        }
        self.write_applied(now, fences, &mut fenced);
        if head_moves {
            let held = self.held.clone();
            self.satisfy_intent();
            self.remove_leftover(DlFile::Intent);
            if self.held != held {
                self.publish();
            }
        }
        self.remove_leftover(DlFile::Carriage);
        let announce = head_moves
            || eval.effects.iter().any(|e| {
                matches!(
                    e,
                    Change::RecoveryPending { .. }
                        | Change::RecoveryActive { .. }
                        | Change::RecoveryCancelled { .. }
                )
            });
        CarriageResult {
            carried: Carried::Committed,
            evaluation: Some(eval),
            fences: fenced,
            announce,
        }
    }

    /// A conflict froze the log: the freeze file, then `membership.json`,
    /// then every remote principal fenced (§R9.4).
    fn commit_freeze(
        &mut self,
        eval: Evaluation,
        now: &HostNow,
        fences: &mut dyn Fences,
        replay: bool,
    ) -> CarriageResult {
        let mut fenced = Vec::new();
        let freeze = eval.next.frozen().expect("frozen").clone();
        log(&format!(
            "conflicting signed history at seq {}: remote access is paused; re-pair this host from a device you trust (atem unpair, then atem pair)",
            freeze.seq
        ));
        let mut file = Map::new();
        file.insert("v".into(), json!(1));
        if let Value::Object(fields) = freeze_to_json(&freeze) {
            file.extend(fields);
        }
        let written = self
            .store
            .replace(DlFile::Freeze, Value::Object(file).to_string().as_bytes())
            .and_then(|()| {
                self.store.replace(
                    DlFile::State,
                    &state_bytes(
                        &eval.next,
                        &self.pin,
                        self.held_tail.as_ref(),
                        self.unknown.as_ref(),
                        None,
                    ),
                )
            });
        // In memory at once, whatever the disk says, and in host-work's
        // start view before any fence (Decision 16).
        self.m = eval.next.clone();
        self.publish();
        if let Err(e) = written {
            log(&format!("cannot record the freeze: {e}"));
            self.fail(e, Scope::all(FenceReason::Frozen), now, fences, &mut fenced);
            return CarriageResult {
                carried: Carried::Frozen,
                evaluation: Some(eval),
                fences: fenced,
                announce: false,
            };
        }
        if self.crash_now() {
            return CarriageResult {
                carried: Carried::Crashed,
                evaluation: Some(eval),
                fences: fenced,
                announce: false,
            };
        }
        self.fence_all_frozen(now, fences, &mut fenced);
        let _ = replay;
        self.remove_leftover(DlFile::Carriage);
        CarriageResult {
            carried: Carried::Frozen,
            evaluation: Some(eval),
            fences: fenced,
            announce: false,
        }
    }

    /// Every remote principal (§R9.3): the ones the session host knows
    /// (attachments, leases, queued work, `control`) and every member of
    /// the log.
    fn all_remote(&self, fences: &dyn Fences) -> Vec<String> {
        let mut all: std::collections::BTreeSet<String> =
            fences.remote_principals().into_iter().collect();
        for device in self.m.members() {
            if let Some(state) = self.m.member(device) {
                all.insert(principal_of(&state.member));
            }
        }
        all.into_iter().collect()
    }

    fn fence_all_frozen(
        &mut self,
        now: &HostNow,
        fences: &mut dyn Fences,
        fenced: &mut Vec<Fence>,
    ) {
        for p in self.all_remote(fences) {
            fences.fence(&p, 0);
            fenced.push(Fence {
                principal: p,
                reason: FenceReason::Frozen,
                seq: 0,
                durable: true,
            });
        }
        self.applied.frozen = true;
        self.write_applied(now, fences, fenced);
    }

    #[cfg(test)]
    fn crash_now(&mut self) -> bool {
        std::mem::take(&mut self.crash_after_commit)
    }

    #[cfg(not(test))]
    fn crash_now(&mut self) -> bool {
        if crate::runtime::test_hooks::crash_after_membership_commit() {
            log("test hook: killed after the commit, before its fences");
            // SAFETY: signals this process; nothing after it runs.
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
        }
        false
    }

    /// The fences a committed evaluation brings, in `seq` order.
    fn planned_fences(&self, eval: &Evaluation) -> Scope {
        let mut list = Vec::new();
        let mut all = None;
        let mut seq = 0;
        for effect in &eval.effects {
            let (device, reason) = match effect {
                Change::Appended(head) => {
                    seq = head.seq;
                    continue;
                }
                Change::MemberRemoved { device_id } => (device_id, FenceReason::Removed),
                Change::RolesChanged { device_id } => (device_id, FenceReason::Revoked),
                Change::HostRemoved { host_id } if *host_id == self.pin.host_id => {
                    // Everyone else, at this entry; the other entries'
                    // fences keep their own reasons and seqs.
                    all.get_or_insert((FenceReason::HostRemoved, seq));
                    continue;
                }
                // No fence: another host's removal, a member added, a key
                // changed, recoveries (their own pass), evidence, a freeze
                // (fenced on its own path).
                Change::HostRemoved { .. }
                | Change::MemberAdded { .. }
                | Change::HostKeyChanged { .. }
                | Change::RecoveryPending { .. }
                | Change::RecoveryActive { .. }
                | Change::RecoveryCancelled { .. }
                | Change::RecoveryKeyReplaced
                | Change::KBackupRecorded { .. }
                | Change::VetoReplaced(_)
                | Change::Evidence(_)
                | Change::Frozen => continue,
                // Delegated host-work (design II.2.2, II.3.1, II.4.1): no
                // fence in step 3. A host principal has no attachments here;
                // cancelling a revoked host's unstarted tasks, interrupt
                // intents and re-checking a project's tasks are host-work's
                // effects, which belong to R9.3's step 4 and come in step 4
                // with host-work's own applied device-list seq (II.3.1,
                // "Crash safety: effects belong to R9.3's step 4").
                Change::ProjectSet { .. }
                | Change::ProjectRemoved { .. }
                | Change::HostEncKeySet { .. } => continue,
            };
            if let Some(state) = eval.next.member(device) {
                list.push(Fence {
                    principal: principal_of(&state.member),
                    reason,
                    seq,
                    durable: true,
                });
            }
        }
        Scope { list, all }
    }

    /// The fences of the stored entries after `membership_applied` (and of a
    /// freeze not yet applied), replayed at start; then the record.
    fn replay_fences(&mut self, now: &HostNow, fences: &mut dyn Fences, fenced: &mut Vec<Fence>) {
        let head = self.m.head();
        let from = self.applied.head.seq + 1;
        let mut all = None;
        for seq in from..=head.seq {
            let Some(entry) = self.m.entry(seq) else {
                continue;
            };
            let (device, reason) = match &entry.action {
                Action::Remove { device_id } => (device_id.clone(), FenceReason::Removed),
                Action::SetRoles { device_id, .. } => (device_id.clone(), FenceReason::Revoked),
                Action::RemoveHost { host_id } if *host_id == self.pin.host_id => {
                    all = Some(seq);
                    continue;
                }
                // No fence: the rest of the device list's own actions.
                Action::RemoveHost { .. }
                | Action::Genesis { .. }
                | Action::Add { .. }
                | Action::AddHost { .. }
                | Action::RecoveryAdd { .. }
                | Action::SetRecoveryKey { .. }
                | Action::RecoveryApprove { .. }
                | Action::RecoveryVeto { .. }
                | Action::KBackup(_) => continue,
                // The new actions (see `planned_fences`): nothing to fence
                // or replay in step 3; their host-work effects are step 4's,
                // keyed to host-work's applied seq, not to this one.
                Action::ProjectSet { .. }
                | Action::ProjectRemove { .. }
                | Action::HostEncKey { .. } => continue,
            };
            if let Some(state) = self.m.member(&device) {
                let principal = principal_of(&state.member);
                fences.fence(&principal, seq);
                fenced.push(Fence {
                    principal,
                    reason,
                    seq,
                    durable: true,
                });
            }
        }
        if let Some(seq) = all {
            for p in self.all_remote(fences) {
                fences.fence(&p, seq);
                fenced.push(Fence {
                    principal: p,
                    reason: FenceReason::HostRemoved,
                    seq,
                    durable: true,
                });
            }
        }
        let freeze_pending = self.is_frozen() && !self.applied.frozen;
        if freeze_pending {
            self.fence_all_frozen(now, fences, fenced);
        } else if self.applied.head != head {
            self.write_applied(now, fences, fenced);
        }
    }

    fn write_applied(&mut self, now: &HostNow, fences: &mut dyn Fences, fenced: &mut Vec<Fence>) {
        let applied = Applied {
            head: self.m.head(),
            frozen: self.applied.frozen || self.is_frozen(),
        };
        match self
            .store
            .replace(DlFile::Applied, &applied_bytes(&applied))
        {
            Ok(()) => self.applied = applied,
            Err(e) => {
                // A write fault like any other: fail closed (the journal
                // halts, the run is faulted, the fault is recorded); the
                // restart replays the fences after the old record. The
                // fences themselves were written (or are in memory).
                log(&format!("cannot record the applied head: {e}"));
                self.fail(e, Scope::none(), now, fences, fenced);
            }
        }
    }

    /// A head that reached a recorded intent satisfies it; another entry at
    /// its `seq` holds the host for good (re-pairing).
    fn satisfy_intent(&mut self) {
        let Some(Held::Unclean(intent)) = self.held.clone() else {
            return;
        };
        match self.m.entry(intent.seq) {
            Some(e) if e.hash() == intent.hash => self.held = Some(Held::Fault),
            Some(_) => self.held = Some(Held::IntentMismatch(intent)),
            None => {}
        }
    }

    /// Removes a satisfied intent or a carriage record whose content is
    /// committed. A failed removal leaves a harmless leftover (§R9.3: its
    /// entries are at or below the stored head and equal to it): no fault,
    /// no hold; the next start removes it.
    fn remove_leftover(&mut self, file: DlFile) {
        if let Err(e) = self.store.remove(file) {
            log(&format!(
                "cannot remove {} ({e}); harmless, removed at the next start",
                file.name()
            ));
        }
    }

    /// Writes `membership.json` as it stands (a freeze's lost second write).
    fn write_state(&mut self, now: &HostNow, fences: &mut dyn Fences, fenced: &mut Vec<Fence>) {
        if let Err(e) = self.store.replace(
            DlFile::State,
            &state_bytes(
                &self.m,
                &self.pin,
                self.held_tail.as_ref(),
                self.unknown.as_ref(),
                None,
            ),
        ) {
            log(&format!("cannot write the device list: {e}"));
            let scope = if self.is_frozen() {
                Scope::all(FenceReason::Frozen)
            } else {
                Scope::none()
            };
            self.fail(e, scope, now, fences, fenced);
        }
    }

    /// Fails closed (§R9.3 "A failed write"): in-memory fences, the journal
    /// halts, the fault is recorded, later carriages are refused unread.
    fn fail(
        &mut self,
        error: WriteError,
        scope: Scope,
        now: &HostNow,
        fences: &mut dyn Fences,
        fenced: &mut Vec<Fence>,
    ) {
        let list = scope.fences(self, fences, false);
        let principals: Vec<String> = list.iter().map(|f| f.principal.clone()).collect();
        // Host-work's start view sees the fault before any fence (Decision 16).
        self.faulted = Some(error.to_string());
        self.publish();
        fences.fault(Some(&principals));
        fenced.extend(list);
        log(&format!(
            "write failed ({error}); remote admission, dispatch and remote input stop until Atem restarts"
        ));
        self.record_fault(error.file, None, now);
    }

    /// `membership.fault` (user option 2): its failure is logged; the
    /// restart then relies on the carriage record alone.
    ///
    /// It doesn't take `trust_gen.lock` itself: its callers hold it, except
    /// after a failed lock (`fail` from `lock_for_write`), where a fault
    /// record written without it is harmless: at worst a stray record after
    /// an unpair, which makes the next start fail closed (a leftover) and
    /// which `pin` removes.
    fn record_fault(&mut self, file: DlFile, intent: Option<Head>, now: &HostNow) {
        let mut record = json!({"v": 1, "runtime_epoch": self.runtime_epoch,
                                "file": file.name(), "at": now.wall_ms});
        if let Some(intent) = intent {
            record["intent"] = intent.to_json();
        }
        // Both places: the mirror (in the journal's directory) keeps the
        // hold if `membership.fault` is lost, and the other way round.
        for file in [DlFile::Fault, DlFile::FaultMirror] {
            if let Err(e) = self.store.replace(file, record.to_string().as_bytes()) {
                log(&format!("cannot record the fault either: {e}"));
            }
        }
    }

    // ── Admission ──

    /// The membership side of a `hello` after its carriage (§R9.3 step 5,
    /// "Held"): `client_head` is the head the client verified and reported,
    /// `more` the carriage's flag. While held, only a reconciling `hello`
    /// is admitted: a `native` member holding `manage` at the committed
    /// head, with a clean carriage and no `more`, whose head is the host's,
    /// with no intent unsatisfied.
    ///
    /// A pure decision: it changes nothing. [`Hello::Reconcile`] says the
    /// `hello` would reconcile; the caller verifies the sender's proof
    /// (`sig_c`) first and only then calls [`MembershipHost::reconcile`],
    /// which removes the fault record. An unauthenticated `finish` never
    /// lifts a hold.
    pub fn decide_hello(
        &self,
        device_id: &str,
        client_head: Option<Head>,
        carriage: Option<&CarriageResult>,
        more: bool,
        now: &HostNow,
    ) -> Hello {
        if self.is_frozen() {
            return Hello::Frozen;
        }
        if self.faulted.is_some() {
            return Hello::NotRecorded;
        }
        // A pairing's held tail (#234 item 2): this host's own `add_host`
        // isn't committed yet; it serves no r9 client (the carriage above
        // still applied: a manager's decision of the recovery may end the
        // wait).
        if let Some(wait) = self.recovery_wait(now) {
            return Hello::RecoveryWait(wait);
        }
        // Held at an unknown action (designs/projects.md §8): every `hello`
        // is refused, after its carriage.
        if let Some(at) = self.needs_update() {
            return Hello::NeedsUpdate(at.clone());
        }
        let admission = match carriage.and_then(|c| c.evaluation.as_ref()) {
            Some(eval) => eval.admission(device_id, more, now),
            None => self.m.admit(device_id, now),
        };
        if matches!(admission, Admission::Frozen) {
            return Hello::Frozen;
        }
        let Some(held) = self.held.clone() else {
            return Hello::Admit(admission);
        };
        let manager = matches!(&admission, Admission::Member { state, .. }
            if matches!(&state.member.kind, MemberKind::Native { roles, .. } if roles.contains(&Role::Manage)));
        let clean = carriage.is_none_or(CarriageResult::clean) && !more;
        let satisfied = matches!(held, Held::Fault | Held::CarriageUnreadable);
        if !(manager && clean && satisfied && client_head == Some(self.m.head())) {
            return Hello::NotReconciled;
        }
        Hello::Reconcile(admission)
    }

    /// Lifts the hold after [`MembershipHost::decide_hello`] answered
    /// [`Hello::Reconcile`] for `device_id` and the caller verified that
    /// device's proof: removes the fault record (and an unreadable carriage
    /// record left behind) under `trust_gen.lock`. False when it couldn't:
    /// the host stays held and the `hello` is `busy` "device list not
    /// reconciled".
    pub fn reconcile(&mut self, device_id: &str) -> bool {
        let Some(held) = self.held.clone() else {
            return true;
        };
        if self.faulted.is_some() || self.is_frozen() {
            return false;
        }
        // Under `trust_gen.lock`, and only while the list is still this
        // host's pin (an old host never clears a newer pin's fault).
        let _lock = match self.lock_for_write(DlFile::Fault) {
            Ok(Some(lock)) => lock,
            Ok(None) | Err(_) => return false,
        };
        // An unreadable carriage record left because its fault record
        // couldn't be written goes too (the manager confirmed the head).
        if held == Held::CarriageUnreadable
            && let Err(e) = self.store.remove(DlFile::Carriage)
        {
            log(&format!(
                "cannot remove the carriage record: {e}; still held"
            ));
            return false;
        }
        for file in [DlFile::Fault, DlFile::FaultMirror] {
            if let Err(e) = self.store.remove(file) {
                log(&format!("cannot remove the fault record: {e}; still held"));
                return false;
            }
        }
        log(&format!(
            "reconciled by {device_id} at seq {}; remote admission resumes",
            self.m.head().seq
        ));
        self.held = None;
        self.publish();
        true
    }

    /// Tests: [`MembershipHost::decide_hello`], then, for a reconciling
    /// `hello` (its proof taken as verified), [`MembershipHost::reconcile`].
    #[cfg(test)]
    pub fn hello(
        &mut self,
        device_id: &str,
        client_head: Option<Head>,
        carriage: Option<&CarriageResult>,
        more: bool,
        now: &HostNow,
    ) -> Hello {
        match self.decide_hello(device_id, client_head, carriage, more, now) {
            Hello::Reconcile(admission) => match self.reconcile(device_id) {
                true => Hello::Admit(admission),
                false => Hello::NotReconciled,
            },
            other => other,
        }
    }

    // ── Time ──

    /// The 100 ms pass (§R9.5): ends waits whose time is up on the host
    /// clock, writing `membership.json` before any effect; persists the
    /// time waited (and evidence counted in memory) at least once a minute.
    /// Returns the changes (Task 7 announces them).
    pub fn advance(&mut self, now: &HostNow, fences: &mut dyn Fences) -> Vec<Change> {
        if self.faulted.is_some() || self.is_frozen() || !self.still_paired() {
            return Vec::new();
        }
        let mut fenced = Vec::new();
        let due = self
            .m
            .records()
            .iter()
            .any(|r| r.state() == RecoveryState::Pending && r.clock.elapsed(now));
        if due {
            let _lock = match self.lock_for_write(DlFile::State) {
                Ok(Some(lock)) => lock,
                Ok(None) => return Vec::new(),
                Err(e) => {
                    self.fail(e, Scope::none(), now, fences, &mut fenced);
                    return Vec::new();
                }
            };
            let mut next = self.m.clone();
            let changes = next.advance(now);
            if let Err(e) = self.store.replace(
                DlFile::State,
                &state_bytes(
                    &next,
                    &self.pin,
                    self.held_tail.as_ref(),
                    self.unknown.as_ref(),
                    None,
                ),
            ) {
                log(&format!("cannot record a recovery decision: {e}"));
                self.fail(e, Scope::none(), now, fences, &mut fenced);
                return Vec::new();
            }
            self.m = next;
            self.settle_deferred();
            self.publish();
            self.checkpoint_at = now.mono_ms;
            self.evidence_dirty = false;
            return changes;
        }
        let pending = self
            .m
            .records()
            .iter()
            .any(|r| r.state() == RecoveryState::Pending);
        if (pending || self.evidence_dirty)
            && now.mono_ms.saturating_sub(self.checkpoint_at) >= CHECKPOINT_MS
        {
            self.m.checkpoint(now);
            self.checkpoint_at = now.mono_ms;
            let _lock = match self.lock_for_write(DlFile::State) {
                Ok(Some(lock)) => lock,
                Ok(None) => return Vec::new(),
                Err(e) => {
                    self.fail(e, Scope::none(), now, fences, &mut fenced);
                    return Vec::new();
                }
            };
            if let Err(e) = self.store.replace(
                DlFile::State,
                &state_bytes(
                    &self.m,
                    &self.pin,
                    self.held_tail.as_ref(),
                    self.unknown.as_ref(),
                    None,
                ),
            ) {
                log(&format!("cannot record the time waited: {e}"));
                self.fail(e, Scope::none(), now, fences, &mut fenced);
            } else {
                self.evidence_dirty = false;
            }
        }
        Vec::new()
    }

    /// An orderly stop: the time waited and the clean checkpoint naming
    /// this run's `runtime_epoch` (not after a fault: the restart relies on
    /// the records).
    pub fn close(&mut self, now: &HostNow) -> bool {
        if self.faulted.is_some() {
            return false;
        }
        self.m.checkpoint(now);
        // No lock, no write: without a clean checkpoint the next start
        // relies on the last persisted time (the wait only gets longer).
        let _lock = match self.lock_for_write(DlFile::State) {
            Ok(Some(lock)) => lock,
            Ok(None) => return false,
            Err(e) => {
                log(&format!("no clean checkpoint: {e}"));
                return false;
            }
        };
        let checkpoint = json!({"runtime_epoch": self.runtime_epoch, "at_wall": now.wall_ms});
        match self.store.replace(
            DlFile::State,
            &state_bytes(
                &self.m,
                &self.pin,
                self.held_tail.as_ref(),
                self.unknown.as_ref(),
                Some(checkpoint),
            ),
        ) {
            Ok(()) => true,
            Err(e) => {
                log(&format!("cannot write the clean checkpoint: {e}"));
                false
            }
        }
    }
}

// ── File formats ──

fn state_bytes(
    m: &Membership,
    pin: &HostPin,
    held: Option<&HeldTail>,
    unknown: Option<&UnknownHold>,
    checkpoint: Option<Value>,
) -> Vec<u8> {
    let mut object = Map::new();
    object.insert("v".into(), json!(1));
    object.insert(
        "host".into(),
        json!({"host_id": pin.host_id, "host_trust_gen": pin.host_trust_gen}),
    );
    if let Value::Object(fields) = m.to_stored() {
        object.extend(fields);
    }
    // A pairing's held tail (#234 item 2): kept until every held entry is
    // committed, dropped by the very write that commits the last one.
    if let Some(held) = held.filter(|h| !h.applied_in(m)) {
        object.insert(
            "held".into(),
            json!({"on": held.on.to_hex(),
                   "entries": held.entries.iter().map(|e| e.object().to_json()).collect::<Vec<_>>()}),
        );
    }
    // The hold at an unknown action (designs/projects.md §8): where, and
    // what was received from that entry on.
    if let Some(hold) = unknown {
        object.insert(
            "unknown_action".into(),
            json!({"seq": hold.at.seq, "action": hold.at.action,
                   "entries": hold.kept.iter().map(|e| e.value().clone()).collect::<Vec<_>>()}),
        );
    }
    if let Some(checkpoint) = checkpoint {
        object.insert("checkpoint".into(), checkpoint);
    }
    Value::Object(object).to_string().into_bytes()
}

/// `membership.json`'s `unknown_action` (the hold at an unknown action):
/// `Some(None)` without one, `None` when it doesn't read.
fn parse_unknown(value: &Value) -> Option<Option<UnknownHold>> {
    let Some(hold) = value.get("unknown_action") else {
        return Some(None);
    };
    let at = UnknownAction::from_json(hold)?;
    let kept = hold
        .get("entries")?
        .as_array()?
        .iter()
        .map(|v| StrictValue::parse(v.to_string().as_bytes(), usize::MAX).ok())
        .collect::<Option<Vec<_>>>()?;
    if kept.is_empty() {
        return None;
    }
    Some(Some(UnknownHold { at, kept }))
}

/// `membership.json`'s `held` (a pairing's held tail): `Some(None)` without
/// one, `None` when it doesn't read.
fn parse_held(value: &Value) -> Option<Option<HeldTail>> {
    let Some(held) = value.get("held") else {
        return Some(None);
    };
    let on = Hash32::from_hex(held.get("on")?.as_str()?).ok()?;
    let entries = held
        .get("entries")?
        .as_array()?
        .iter()
        .map(|v| {
            StrictValue::parse(v.to_string().as_bytes(), usize::MAX)
                .ok()
                .and_then(|s| atem_client::membership::Entry::from_strict(&s).ok())
        })
        .collect::<Option<Vec<_>>>()?;
    if entries.is_empty() {
        return None;
    }
    Some(Some(HeldTail { on, entries }))
}

/// What `membership.json` holds.
struct State {
    m: Membership,
    pin: HostPin,
    checkpoint: Option<u64>,
    held: Option<HeldTail>,
    unknown: Option<UnknownHold>,
}

fn parse_state(value: &Value) -> Option<State> {
    if value.get("v")?.as_u64()? != 1 {
        return None;
    }
    let host = value.get("host")?;
    let pin = HostPin {
        host_id: host.get("host_id")?.as_str()?.to_string(),
        host_trust_gen: host.get("host_trust_gen")?.as_u64()?,
    };
    let account = value.get("account_id")?.as_str()?;
    let genesis = Hash32::from_hex(value.get("genesis_hash")?.as_str()?).ok()?;
    let m = match Membership::from_stored(account, &genesis, value) {
        Ok(m) => m,
        Err(e) => {
            log(&format!("membership.json refused: {e}"));
            return None;
        }
    };
    let checkpoint = value
        .get("checkpoint")
        .and_then(|c| c.get("runtime_epoch"))
        .and_then(Value::as_u64);
    let Some(held) = parse_held(value) else {
        log("membership.json refused: its held entries don't read");
        return None;
    };
    let Some(unknown) = parse_unknown(value) else {
        log("membership.json refused: the entries kept at an unknown action don't read");
        return None;
    };
    Some(State {
        m,
        pin,
        checkpoint,
        held,
        unknown,
    })
}

/// More than `MAX_CARRIAGE_ENTRIES` entries, or more than
/// `MAX_CARRIAGE_BYTES` by `carried_bytes` (the compact `entries` array),
/// the measure `Membership::evaluate` refuses (`carriage_too_large`).
fn past_carriage_bounds(carried: &[StrictValue]) -> bool {
    use atem_client::membership::{MAX_CARRIAGE_BYTES, MAX_CARRIAGE_ENTRIES};
    if carried.len() > MAX_CARRIAGE_ENTRIES {
        return true;
    }
    let mut total = 1;
    carried.iter().any(|v| {
        total += v.value().to_string().len() + 1;
        total > MAX_CARRIAGE_BYTES
    })
}

fn carriage_bytes(runtime_epoch: u64, base: &Head, carried: &[StrictValue]) -> Vec<u8> {
    json!({"v": 1, "runtime_epoch": runtime_epoch, "base": base.to_json(),
           "entries": carried.iter().map(|v| v.value().clone()).collect::<Vec<_>>()})
    .to_string()
    .into_bytes()
}

/// The carried objects of a record, strict again (they were strict when
/// they arrived).
fn parse_carriage(value: &Value) -> Option<Vec<StrictValue>> {
    if value.get("v")?.as_u64()? != 1 {
        return None;
    }
    Head::from_json(value.get("base")?)?;
    value
        .get("entries")?
        .as_array()?
        .iter()
        .map(|v| StrictValue::parse(v.to_string().as_bytes(), usize::MAX).ok())
        .collect()
}

/// `membership_deferred`: `{"v":1,"seq":n,"until_ms":t,"on":"<hex>"}`.
fn deferred_bytes(d: &DeferredStop) -> Vec<u8> {
    let mut v = json!({"v": 1, "seq": d.seq, "until_ms": d.until_ms});
    if let Some(on) = &d.on {
        v["on"] = json!(on.to_hex());
    }
    v.to_string().into_bytes()
}

fn parse_deferred(bytes: &[u8]) -> Option<DeferredStop> {
    let v = parse_json(bytes)?;
    if v.get("v")?.as_u64()? != 1 {
        return None;
    }
    let on = match v.get("on") {
        None => None,
        Some(on) => Some(Hash32::from_hex(on.as_str()?).ok()?),
    };
    Some(DeferredStop {
        seq: v.get("seq")?.as_u64()?,
        until_ms: v.get("until_ms")?.as_u64()?,
        on,
    })
}

fn applied_bytes(applied: &Applied) -> Vec<u8> {
    let mut v = applied.head.to_json();
    if applied.frozen {
        v["frozen"] = json!(true);
    }
    v.to_string().into_bytes()
}

fn parse_applied(bytes: &[u8]) -> Option<Applied> {
    let mut v = parse_json(bytes)?;
    let frozen = match v.as_object_mut()?.remove("frozen") {
        Some(f) => f.as_bool()?,
        None => false,
    };
    Some(Applied {
        head: Head::from_json(&v)?,
        frozen,
    })
}

// ── Unpair and pairing ──

/// The genesis hashes this host was frozen on: `frozen_genesis` and its
/// mirror in the runtime's journal directory (another directory: one
/// directory's loss keeps the other; both written at every change, the
/// mirror first), merged. The
/// two vouch for each other: one missing next to the other is no "never
/// frozen" (the other holds the list); either one unreadable is an error
/// (fail closed: it may have held a genesis the other lacks). Only both
/// missing is a host that never froze.
pub fn frozen_genesis(pairing: &PairingPaths) -> Result<Vec<Hash32>, String> {
    let mut list = Vec::new();
    let mirror = frozen_genesis_mirror(pairing);
    for (path, name) in [
        (&mirror, "runtime/journal/frozen_genesis"),
        (&pairing.frozen_genesis, "pairing/frozen_genesis"),
    ] {
        let bytes = match store::read_private(path) {
            Ok(None) => continue,
            Ok(Some(bytes)) => bytes,
            Err(e) => return Err(frozen_genesis_damaged(name, &e.to_string())),
        };
        let parsed = parse_json(&bytes).and_then(|v| {
            v.get("genesis")?
                .as_array()?
                .iter()
                .map(|h| Hash32::from_hex(h.as_str()?).ok())
                .collect::<Option<Vec<_>>>()
        });
        let Some(parsed) = parsed else {
            return Err(frozen_genesis_damaged(name, "not a genesis list"));
        };
        for genesis in parsed {
            if !list.contains(&genesis) {
                list.push(genesis);
            }
        }
    }
    Ok(list)
}

/// Where `frozen_genesis`'s mirror lives: the runtime's journal directory.
pub fn frozen_genesis_mirror(pairing: &PairingPaths) -> std::path::PathBuf {
    Store::new(pairing, &journal_of(pairing)).path(DlFile::FrozenGenesisMirror)
}

/// `name` is relative to the config directory: the message may reach
/// Astation (a `verifyAbort` reason), never a local absolute path.
fn frozen_genesis_damaged(name: &str, why: &str) -> String {
    format!(
        "{name} can't be read ({why}): this host can't tell which device lists it was frozen \
         on, so pairing is refused; restore it, or remove pairing/frozen_genesis and \
         runtime/journal/frozen_genesis in Atem's config directory (~/.config/atem by \
         default) to forget every frozen device list"
    )
}

/// Why `forget_on_unpair` failed, and whether the removal had begun.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgetError {
    pub message: String,
    /// `membership.json` is (or may be) gone already: the unpair must go on
    /// (the leftovers are inert: `open` fails closed on them and `pin`
    /// removes them), never leave a paired host without its list.
    pub begun: bool,
}

impl std::fmt::Display for ForgetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[cfg(test)]
thread_local! {
    /// Tests: the next `pin` step that fails.
    pub(crate) static PIN_FAULT: std::cell::Cell<Option<store::Injected>> =
        const { std::cell::Cell::new(None) };
}

/// `host_channel_key` (§R9.3): the Ed25519 seed and its public key,
/// base64url (§R9.1). Plain 0600 like `unlock_auth_key`: it only proves
/// the host to clients, so it works while the cred agent is locked.
fn host_key_bytes(seed: &[u8; 32]) -> zeroize::Zeroizing<Vec<u8>> {
    let public = ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes();
    // No `serde_json::Value` in between: every copy of the seed is wiped
    // (base64url needs no JSON escaping).
    let seed = zeroize::Zeroizing::new(atem_client::encoding::b64u(seed));
    let public = atem_client::encoding::b64u(&public);
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(seed.len() + public.len() + 32));
    out.extend_from_slice(br#"{"v":1,"seed":""#);
    out.extend_from_slice(seed.as_bytes());
    out.extend_from_slice(br#"","pub":""#);
    out.extend_from_slice(public.as_bytes());
    out.extend_from_slice(br#""}"#);
    out
}

/// `host_channel_key` as read: the seed's text is wiped on drop.
#[derive(serde::Deserialize)]
struct HostKeyFile {
    seed: zeroize::Zeroizing<String>,
}

/// The pinned host's `host_channel_key` seed, checked against `host`, the
/// newest `add_host` key of `host_id` (`MembershipHost::own_host`: the
/// device list's, or while a pairing's held tail waits for the account's
/// recovery, the held one). A missing, unreadable or other key is an error
/// (the device list then fails to open).
pub fn host_channel_seed(
    pairing: &PairingPaths,
    host: Option<&HostRecord>,
    host_id: &str,
) -> Result<zeroize::Zeroizing<[u8; 32]>, String> {
    let Some(host) = host else {
        return Err(format!(
            "{HOST_REMOVED} ({host_id}); remote access is off; re-pair: atem unpair, then atem pair"
        ));
    };
    let path = &pairing.host_channel_key;
    let bytes = store::read_private(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?
        .ok_or_else(|| {
            format!(
                "{} is missing; re-pair this host (atem unpair, then atem pair)",
                path.display()
            )
        })?;
    let bytes = zeroize::Zeroizing::new(bytes);
    let damaged = || {
        format!(
            "{} is damaged; re-pair this host (atem unpair, then atem pair)",
            path.display()
        )
    };
    let file: HostKeyFile = serde_json::from_slice(&bytes).map_err(|_| damaged())?;
    let seed = atem_client::encoding::b64u_decode(&file.seed)
        .ok()
        .map(zeroize::Zeroizing::new)
        .ok_or_else(damaged)?;
    let seed: zeroize::Zeroizing<[u8; 32]> =
        zeroize::Zeroizing::new(seed.as_slice().try_into().map_err(|_| damaged())?);
    let public = ed25519_dalek::SigningKey::from_bytes(&seed)
        .verifying_key()
        .to_bytes();
    if host.host_key.as_bytes() != &public[..] {
        return Err(format!(
            "{} isn't the key the device list names for {host_id}; re-pair this host (atem unpair, then atem pair)",
            path.display()
        ));
    }
    Ok(seed)
}

#[cfg(test)]
thread_local! {
    /// Tests: the next `forget_on_unpair` step that fails.
    pub(crate) static FORGET_FAULT: std::cell::Cell<Option<store::Injected>> =
        const { std::cell::Cell::new(None) };
}

/// `atem unpair` (§R9.3): a frozen list's genesis goes on
/// `frozen_genesis` (≤ 16, oldest dropped), then `membership.json` is
/// removed first, then every other r9 file (the carriage record, intent,
/// freeze and fault records, the host channel key, the host encryption
/// key and its record (`DELETE_ONLY`), the journal's
/// `membership_applied`). `frozen_genesis` stays. Until `membership.json`
/// is gone nothing changed (an error leaves the host paired as it was);
/// after that, any leftover makes the next start fail closed.
pub fn forget_on_unpair(pairing: &PairingPaths) -> Result<(), ForgetError> {
    let state = store::read_private(&pairing.membership)
        .ok()
        .flatten()
        .and_then(|b| parse_json(&b));
    let frozen = store::present(&pairing.freeze)
        || state.as_ref().is_some_and(|v| v.get("frozen").is_some());
    let mut store = Store::new(pairing, &journal_of(pairing));
    #[cfg(test)]
    if let Some(injected) = FORGET_FAULT.with(|f| f.get())
        && injected.file != DlFile::Applied
    {
        FORGET_FAULT.with(|f| f.set(None));
        store.inject(injected);
    }
    let not_begun = |e: WriteError| ForgetError {
        message: e.to_string(),
        begun: false,
    };
    if frozen
        && let Some(genesis) = state
            .as_ref()
            .and_then(|v| Hash32::from_hex(v.get("genesis_hash")?.as_str()?).ok())
    {
        // An unreadable list isn't replaced (it may hold a genesis this
        // write would forget): the unpair stops before anything changed.
        let mut list = frozen_genesis(pairing).map_err(|message| ForgetError {
            message,
            begun: false,
        })?;
        if !list.contains(&genesis) {
            list.push(genesis);
        }
        while list.len() > MAX_FROZEN_GENESIS {
            list.remove(0);
        }
        let file = json!({"v": 1, "genesis": list.iter().map(Hash32::to_hex).collect::<Vec<_>>()});
        for target in [DlFile::FrozenGenesisMirror, DlFile::FrozenGenesis] {
            store
                .replace(target, file.to_string().as_bytes())
                .map_err(not_begun)?;
        }
    }
    // `membership_applied` is the last leftover: it stays until
    // `forget_leftovers`, after the unpair committed the next trust
    // generation, so a failure in between still opens as `Failed`. A list
    // without one (never applied) gets one now.
    let marker = store::present(&pairing.membership) && !store.present(DlFile::Applied);
    if marker {
        store
            .replace(DlFile::Applied, UNPAIRING_MARKER)
            .map_err(not_begun)?;
    }
    if let Err(e) = store.remove(DlFile::State) {
        // A failed unlink changed nothing; a failed directory fsync after
        // it may have.
        let begun = e.step == store::Step::Remove || !store::present(&pairing.membership);
        if !begun && marker {
            // Aborted: the host stays paired as it was, so the marker goes
            // (`open` would ignore it anyway).
            if let Err(e) = store.remove(DlFile::Applied) {
                log(&format!("cannot remove the unpairing marker: {e}"));
            }
        }
        return Err(ForgetError {
            begun,
            message: e.to_string(),
        });
    }
    for file in LEFTOVERS.into_iter().chain(DELETE_ONLY) {
        if file == DlFile::Applied {
            continue;
        }
        store.remove(file).map_err(|e| ForgetError {
            message: e.to_string(),
            begun: true,
        })?;
    }
    Ok(())
}

/// After `atem unpair` committed the next trust generation (or on an
/// unpaired profile with leftovers): removes every r9 leftover, the last
/// one (`membership_applied`) included.
pub fn forget_leftovers(pairing: &PairingPaths) -> Result<(), String> {
    let mut store = Store::new(pairing, &journal_of(pairing));
    #[cfg(test)]
    if let Some(injected) = FORGET_FAULT.with(|f| f.take()) {
        store.inject(injected);
    }
    for file in LEFTOVERS.into_iter().chain(DELETE_ONLY) {
        store.remove(file).map_err(|e| e.to_string())?;
    }
    // Not a leftover (a stale one is dropped when a list opens): best effort.
    let _ = store.remove(DlFile::Deferred);
    // An older build's host policy (session-v1 §R9.8a, removed): read by
    // nothing now, so only tidied away, best effort.
    for name in ["host_policy.json", "host_policy.pending"] {
        let _ = std::fs::remove_file(pairing.dir().join(name));
    }
    Ok(())
}

/// The account and host `membership.json` pins, read without verifying
/// the log (the runtime's session host takes this identity; `open`
/// verifies everything). `None` without a readable list.
pub fn peek_pin(pairing: &PairingPaths) -> Option<(String, HostPin)> {
    peek_pin_genesis(pairing).map(|(account, pin, _)| (account, pin))
}

/// [`peek_pin`] with the pinned genesis hash (hex).
pub fn peek_pin_genesis(pairing: &PairingPaths) -> Option<(String, HostPin, String)> {
    #[derive(serde::Deserialize)]
    struct Pin {
        account_id: String,
        genesis_hash: String,
        host: HostField,
    }
    #[derive(serde::Deserialize)]
    struct HostField {
        host_id: String,
        host_trust_gen: u64,
    }
    let bytes = store::read_private(&pairing.membership).ok()??;
    let pin: Pin = serde_json::from_slice(&bytes).ok()?;
    Some((
        pin.account_id,
        HostPin {
            host_id: pin.host.host_id,
            host_trust_gen: pin.host.host_trust_gen,
        },
        pin.genesis_hash,
    ))
}

/// The device list as the files say, read without writing anything (for
/// `atem status` with no runtime running): `None` without any r9 file;
/// else (state, what it means, its capacity when it could be read, pending
/// recoveries as (subject, action, effective_at)). A held state is told by
/// the files that hold it (the runtime decides at its start).
#[allow(clippy::type_complexity)]
pub fn passive_status(
    pairing: &PairingPaths,
) -> Option<(
    &'static str,
    String,
    Option<Capacity>,
    Vec<(String, String, u64)>,
)> {
    if !has_device_list_files(pairing) {
        return None;
    }
    const REPAIR: &str = "re-pair this host: atem unpair, then atem pair";
    if !store::present(&pairing.membership) {
        return Some((
            "failed",
            format!("failed (device-list files without the list); {REPAIR}"),
            None,
            Vec::new(),
        ));
    }
    let parsed = store::read_private(&pairing.membership)
        .ok()
        .flatten()
        .and_then(|b| parse_json(&b))
        .and_then(|v| parse_state(&v));
    let Some(State {
        m,
        pin,
        held,
        unknown,
        ..
    }) = parsed
    else {
        return Some((
            "failed",
            format!(
                "failed ({} is damaged); {REPAIR}",
                pairing.membership.display()
            ),
            None,
            Vec::new(),
        ));
    };
    let capacity = Some(m.capacity());
    let now = host_now();
    let pending = m
        .pending_recovery(&now)
        .iter()
        .map(|p| {
            let p = atem_client::session::r9::PendingRecovery::of(p);
            (p.subject, p.action, p.effective_at)
        })
        .collect();
    if m.frozen().is_some() || store::present(&pairing.freeze) {
        return Some((
            "frozen",
            format!("frozen (conflicting signed history); {REPAIR}"),
            capacity,
            pending,
        ));
    }
    // Only a recorded fault needs a managing device; an unfinished write
    // left by a plain crash is replayed at the next start, which decides
    // (§R9.3: replay and resume, unless it can't be reconciled).
    if fault_recorded(&Store::new(pairing, &journal_of(pairing))) {
        return Some((
            "held",
            "held (a device-list write fault is recorded); remote access waits until a managing device connects to reconcile".into(),
            capacity,
            pending,
        ));
    }
    if store::present(&pairing.carriage) || store::present(&pairing.intent) {
        return Some((
            "replay",
            format!(
                "pinned at seq {}; an unfinished device-list write is replayed at the next start (only one that can't be reconciled then waits for a managing device)",
                m.head().seq
            ),
            capacity,
            pending,
        ));
    }
    // Held at an action this build doesn't know (designs/projects.md §8).
    if let Some(hold) = &unknown {
        return Some((
            "update",
            needs_update_list_text(&hold.at),
            capacity,
            pending,
        ));
    }
    // The list's own state first (above): waiting for the account's
    // recovery (#234 item 2: this host's own `add_host` held behind it, or
    // never applying) and "removed" are readings of an open committed head.
    if let Some(wait) = recovery_wait_of(&m, held.as_ref(), &now) {
        return Some((wait.state(), wait.list_text(now.wall_ms), capacity, pending));
    }
    if let Some(removed) = host_removed_at(&m, &pin.host_id) {
        return Some(("removed", host_removed_text(removed), capacity, pending));
    }
    Some((
        "open",
        format!("pinned at seq {}", m.head().seq),
        capacity,
        pending,
    ))
}

/// Where a pairing's held tail stands, as `membership.json` says (read
/// only, for `atem status` with no runtime running; #234 item 2). `None`
/// without a readable list or without a held tail.
pub fn passive_recovery_wait(pairing: &PairingPaths) -> Option<RecoveryWait> {
    let State { m, held, .. } = store::read_private(&pairing.membership)
        .ok()
        .flatten()
        .and_then(|b| parse_json(&b))
        .and_then(|v| parse_state(&v))?;
    recovery_wait_of(&m, held.as_ref(), &host_now())
}

/// Why the committed device list can't judge a signer
/// ([`committed_list`]): its state, named for the reader's refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRefused {
    /// `not_pinned`, `failed`, `frozen` or `held`.
    pub state: &'static str,
    /// What it means and what to do, for the reader's detail.
    pub text: String,
}

/// The pinned device list as this host committed it (`membership.json`,
/// verified as the runtime's start verifies it), for a reader that judges
/// signers at the committed head outside the runtime: account Credentials
/// (e2e-encryption.md "Reading" step 1; `atem cred get`, the cred agent's
/// credential ops). Refused, naming the list's state, when none is pinned
/// (`atem pair` pins one), when it doesn't read, when it is frozen
/// (a fork: it verifies nothing), or while a recorded write fault holds it.
/// An unfinished write a plain crash left (a carriage or an intent) is no
/// refusal: `membership.json` is still the committed head, and the runtime's
/// next start replays the write. Read only, and silent (no runtime.log
/// line: the caller names the state).
pub fn committed_list(pairing: &PairingPaths) -> Result<Membership, ListRefused> {
    let (list, unreconciled) = committed_head(pairing)?;
    match unreconciled {
        Some(refused) => Err(refused),
        None => Ok(list),
    }
}

/// [`committed_list`]'s files, read the same way, for a reader that judges
/// at the last committed head whatever the list's state (unlock custody:
/// the cred agent accepts grants by it, and seals no copy unless the list is
/// reconciled; e2e-encryption.md "The cred agent reads the list itself"):
/// the list as committed, and why it isn't reconciled (`frozen` or `held`),
/// if it isn't. Refused only when there is no list to judge by
/// (`not_pinned`, `failed`). Never the carriage or the intent.
pub fn committed_head(
    pairing: &PairingPaths,
) -> Result<(Membership, Option<ListRefused>), ListRefused> {
    let (m, unreconciled, _) = read_committed(pairing)?;
    Ok((m, unreconciled))
}

/// This host at its committed device list, for a reader outside the runtime
/// that deletes by it (`memory::may_hold`).
pub struct CommittedHost {
    pub list: Membership,
    pub host_id: String,
    /// Whether `list` says what this host may hold: not while a pairing
    /// waits for the account's recovery, as in [`MembershipHost::removed`].
    pub settled: bool,
}

impl CommittedHost {
    /// The projects this host is in: address by id.
    pub fn projects(&self) -> BTreeMap<String, String> {
        host_projects(&self.list, &self.host_id)
    }

    /// The projects this host is in, each with the `seq` of the entry that
    /// last put it there: one it left and is in again has a later one.
    pub fn joined(&self) -> BTreeMap<String, u64> {
        let mut joined = BTreeMap::new();
        for entry in self.list.entries() {
            match &entry.action {
                Action::ProjectSet { project } if project.hosts.contains(&self.host_id) => {
                    joined.entry(project.id.clone()).or_insert(entry.seq);
                }
                Action::ProjectSet { project } => _ = joined.remove(&project.id),
                Action::ProjectRemove { project_id } => _ = joined.remove(project_id),
                Action::RemoveHost { host_id } if *host_id == self.host_id => joined.clear(),
                _ => {}
            }
        }
        joined
    }

    /// The `seq` of its latest own `remove_host`, though it may have been
    /// paired again since.
    pub fn removal(&self) -> Option<u64> {
        last_removal(&self.list, &self.host_id)
    }
}

/// The projects `list` has the host `host_id` in: address by id.
pub fn host_projects(list: &Membership, host_id: &str) -> BTreeMap<String, String> {
    let projects = list.host_projects(host_id).into_iter();
    projects
        .map(|project| (project.id.clone(), project.address.clone()))
        .collect()
}

/// [`committed_head`]'s files with what they say of this host, in one read
/// of `membership.json`. Refused as it is.
pub fn committed_host(pairing: &PairingPaths) -> Result<CommittedHost, ListRefused> {
    let (list, _, value) = read_committed(pairing)?;
    let host_id = value["host"]["host_id"].as_str().unwrap_or_default();
    let waits = match parse_held(&value) {
        Some(held) => recovery_wait_of(&list, held.as_ref(), &host_now()).is_some(),
        None => true,
    };
    Ok(CommittedHost {
        host_id: host_id.into(),
        settled: !waits && !host_id.is_empty(),
        list,
    })
}

/// The committed list, why it isn't reconciled, and `membership.json` as it
/// was read.
fn read_committed(
    pairing: &PairingPaths,
) -> Result<(Membership, Option<ListRefused>, Value), ListRefused> {
    const REPAIR: &str = "re-pair this host: atem unpair, then atem pair";
    if !store::present(&pairing.membership) {
        return Err(ListRefused {
            state: "not_pinned",
            text: "no device list is pinned (`atem pair` pins one)".into(),
        });
    }
    let failed = || ListRefused {
        state: "failed",
        text: format!(
            "the device list failed to open ({} is damaged); {REPAIR}",
            pairing.membership.display()
        ),
    };
    let value = store::read_private(&pairing.membership)
        .ok()
        .flatten()
        .and_then(|b| parse_json(&b))
        .ok_or_else(failed)?;
    if value.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(failed());
    }
    let account = value.get("account_id").and_then(Value::as_str);
    let genesis = value
        .get("genesis_hash")
        .and_then(Value::as_str)
        .and_then(|h| Hash32::from_hex(h).ok());
    let (Some(account), Some(genesis)) = (account, genesis) else {
        return Err(failed());
    };
    let m = Membership::from_stored(account, &genesis, &value).map_err(|_| failed())?;
    if m.frozen().is_some() || store::present(&pairing.freeze) {
        let frozen = ListRefused {
            state: "frozen",
            text: format!("the device list is frozen (conflicting signed history); {REPAIR}"),
        };
        return Ok((m, Some(frozen), value));
    }
    if fault_recorded(&Store::new(pairing, &journal_of(pairing))) {
        let held = ListRefused {
            state: "held",
            text: "the device list is held (a device-list write fault is recorded); a managing device reconciles it when it connects".into(),
        };
        return Ok((m, Some(held), value));
    }
    Ok((m, None, value))
}

/// The latest wall time a pinned device list vouches for (§R9.6): its
/// clean checkpoint's `at_wall` and the newest modification time in
/// `pairing/`. `None` without a pinned list (`membership.json` absent): a
/// host that never pinned one.
pub fn pin_wall_floor(pairing: &PairingPaths) -> Option<u64> {
    if !store::present(&pairing.membership) {
        return None;
    }
    let at_wall = store::read_private(&pairing.membership)
        .ok()
        .flatten()
        .and_then(|b| parse_json(&b))
        .and_then(|v| v.get("checkpoint")?.get("at_wall")?.as_u64())
        .unwrap_or(0);
    let ms = |m: std::fs::Metadata| {
        m.modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis() as u64)
    };
    let newest = std::fs::read_dir(pairing.dir())
        .map(|d| {
            d.filter_map(Result::ok)
                .filter_map(|e| std::fs::symlink_metadata(e.path()).ok())
                .map(ms)
                .max()
                .unwrap_or(0)
        })
        .unwrap_or(0);
    Some(at_wall.max(newest))
}

/// The public half `host_channel_key` names (b64u), read without checks.
pub fn peek_host_pub(pairing: &PairingPaths) -> Option<String> {
    let bytes = store::read_private(&pairing.host_channel_key).ok()??;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    value.get("pub")?.as_str().map(str::to_string)
}

/// What identifies the device-list files on disk now (inode, size, mtime
/// of `membership.json` and `host_channel_key`): a change means a pin, an
/// unpair or a write happened since.
pub fn list_stamp(pairing: &PairingPaths) -> Vec<Option<(u64, u64, i64, i64)>> {
    use std::os::unix::fs::MetadataExt;
    [&pairing.membership, &pairing.host_channel_key]
        .into_iter()
        .map(|p| {
            std::fs::symlink_metadata(p)
                .ok()
                .map(|m| (m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
        })
        .collect()
}

/// Deletes `host_channel_key` of a host its account removed: every channel
/// ended with the removal, it proves no route any more, and a pairing makes
/// a new one. So does its machine proof's key on a Mac (`machine_proof`).
/// (`host_enc_key`'s keys went when the list voided them: `r9::host_enc`.)
pub fn forget_host_key(pairing: &PairingPaths) -> anyhow::Result<()> {
    let mut store = Store::new(pairing, &journal_of(pairing));
    let _lock = store.lock()?;
    for file in [DlFile::HostChannelKey, DlFile::EnclaveKey] {
        store
            .remove(file)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
    }
    Ok(())
}

/// Whether the profile holds a device list or any r9 leftover.
pub fn has_device_list_files(pairing: &PairingPaths) -> bool {
    let store = Store::new(pairing, &journal_of(pairing));
    store::present(&pairing.membership) || LEFTOVERS.into_iter().any(|f| store.present(f))
}

/// Whether the profile holds a file removed with a device list that is no
/// leftover (`DELETE_ONLY`: the host encryption key, its record, a Mac's
/// machine proof key): only `atem unpair` asks, to remove them where nothing
/// else would.
pub fn has_delete_only_files(pairing: &PairingPaths) -> bool {
    let store = Store::new(pairing, &journal_of(pairing));
    DELETE_ONLY.into_iter().any(|f| store.present(f))
}

/// The journal directory of the runtime this profile's `atem runtime`
/// uses (`<config>/runtime/journal`).
pub(crate) fn journal_of(pairing: &PairingPaths) -> std::path::PathBuf {
    pairing
        .dir()
        .parent()
        .map(|config| crate::runtime::state_dir(config).join("journal"))
        .unwrap_or_else(|| pairing.dir().to_path_buf())
}
