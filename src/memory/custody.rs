//! Unlock custody, the cred agent's part (e2e-encryption.md "Unlock custody
//! (#234)": "The cred agent reads the list itself", "Order", "The host's
//! reading of the answers", "The host's lifecycle"; agreed with Astation,
//! #120 7727695614; plan row 8). The agent holds the keys, so it decides
//! who receives them: it reads the committed device list itself, draws each
//! rotation's storage key and epoch, seals one copy per custodian, keeps the
//! write log, reads the Station's answers and promotes the new sealed file.
//! The runtime (row 9) only signs the bodies with `host_channel_key`, puts
//! them, and hands the answers back; no request takes an `enc_key` from it.
//!
//! The requests (`cred_agent::Request`), refused with `custody_off` unless
//! this build serves custody ([`served`]: debug builds until the cutover,
//! like the runtime's custody gate), and, but for `custody_status`, while
//! locked (`cred_locked`):
//! - `custody_begin{created_at, reason}`: a rotation. `created_at` is a
//!   reading of the delegated clock `D` the runtime passes in, since it is
//!   in the seal's `info` (plan ruling O2). Refused unless the list is
//!   reconciled and holds a custodian, with no rotation running, no alarm in
//!   this generation (O24) and the keys not opened from `.prev`. The epoch
//!   and kid, the copies' write-log entries and the rotation are written to
//!   `cred/state.json` before `device_keys.sealed.next` (O1); the copies
//!   (bodies without `sig`, their sealed parts) come back to be signed.
//! - `custody_seal_for{device_id}`: the running rotation's copy for one
//!   custodian at the committed head now: the one already sealed (the same
//!   bytes), or a fresh one for a custodian that joined, logged first.
//! - `custody_answer{device_id, epoch, storage_kid, outcome, stored?}`: a
//!   Station answer to that copy's put, read by the shared core's
//!   `read_answer` with this agent's write log and held keys (the current
//!   file's and `.next`'s): `done` (recorded), `next_epoch` (the rotation is
//!   abandoned, the epoch kept durably), `alarm` (durable, the rotation
//!   abandoned) or `retry`.
//! - `custody_complete{excused}`: once every custodian at the committed head
//!   is done (one refused `not_a_custodian` after a fresh fetch, which the
//!   runtime names, doesn't hold it back), `device_keys.sealed` becomes
//!   `.prev` and `.next` becomes `device_keys.sealed`; `.prev` is deleted
//!   after a rotation that followed a custodian's removal or demotion, and
//!   a plain `device_keys` at the first completion. Decided durably first,
//!   then rolled forward (at the agent's next start too).
//! - `custody_status`: the state, read only (resent on a dropped
//!   connection).
//!
//! **Files across a crash.** Every step is a write that the next start
//! reads correctly: a rotation recorded but not live (its key went with the
//! process) is abandoned at the next `custody_begin`, its `.next` kept as
//! `.prev` (a custodian's newest copy may name its kid: the file table's
//! "the unfinished `.next` becomes `.prev`"); a completion recorded
//! (`completing`) is rolled forward by [`roll_forward`] at the agent's start,
//! every step idempotent.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, bail};
use atem_client::canonical::MAX_SAFE_INTEGER;
use atem_client::custody::{
    Alarm, AnswerAction, Order, Outcome, PutRef, Retry, Rotation, SealedCopy, WriteLog, Written,
    custodian, custodians, read_answer, seal_body, seal_rotation,
};
use atem_client::encoding::{Hash32, b64u, b64u_decode};
use atem_client::membership::Membership;
use serde::{Deserialize, Serialize};

use crate::memory::account_keys::AccountKeys;
use crate::memory::cred_keys::{Coded, LIST_UNAVAILABLE};
use crate::memory::device_keys::DeviceKeys;
use crate::memory::storage_key::{
    SealedDeviceKeys, StorageKey, new_storage_key, new_storage_kid, promote_next,
};
use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;
use crate::session_protocol::membership::{ListRefused, committed_head};

/// The custody ops this agent serves: `"custody": 1` in its `status`.
pub const CUSTODY_VERSION: u32 = 1;

/// Whether this build serves the custody requests. Off in release builds
/// until the cutover (plan row 13) turns custody on everywhere, as the
/// runtime's custody gate is; on in debug builds, where the runtime asks
/// for them only behind its debug hook.
pub fn served() -> bool {
    cfg!(any(test, debug_assertions))
}

// The refusals' codes (`cred_keys::Coded`), stable for the runtime.
/// Not served by this build.
pub const CUSTODY_OFF: &str = "custody_off";
/// The keys were opened from `.prev`: no rotation until an unlock opens the
/// current file.
pub const VIA_PREV: &str = "via_prev";
/// The committed list is frozen or held: no new copies until it is
/// reconciled.
pub const LIST_NOT_RECONCILED: &str = "list_not_reconciled";
/// This device isn't verified, or its list isn't its verified account's.
pub const NOT_VERIFIED: &str = "not_verified";
/// This host has no `add_host` in effect at its committed head (or not at
/// the running rotation's generation).
pub const HOST_NOT_CURRENT: &str = "host_not_current";
/// No custodian at the committed head: nothing is written.
pub const NO_CUSTODIAN: &str = "no_custodian";
/// A rotation is running (or its completion is unfinished).
pub const ROTATION_RUNNING: &str = "rotation_running";
/// A `.next` file no custody rotation wrote (an earlier rotation's, which
/// its own flow settles), or a storage-key rotation of that flow pending.
pub const NEXT_IN_THE_WAY: &str = "next_in_the_way";
/// An alarm in this generation stops new copies until `atem pair verify
/// --again` (plan ruling O24).
pub const CUSTODY_ALARM: &str = "custody_alarm";
/// The custody state in cred/state.json doesn't read.
pub const CUSTODY_STATE: &str = "custody_state";
/// The sealed files aren't the ones this agent holds the key for.
pub const FILES_CHANGED: &str = "files_changed";
/// No rotation is running in this agent (none began, or it was abandoned,
/// completed, or lost with an earlier process).
pub const NO_ROTATION: &str = "no_rotation";
/// An answer to a put of another rotation than the running one.
pub const NOT_THIS_ROTATION: &str = "not_this_rotation";
/// An answer for a device this rotation sealed no copy for.
pub const NOT_PUT: &str = "not_put";
/// Not a custodian at the committed head.
pub const NOT_A_CUSTODIAN: &str = "not_a_custodian";
/// Custodians at the committed head that aren't done.
pub const NOT_DONE: &str = "not_done";
/// The write log is at its bound.
pub const LOG_FULL: &str = "log_full";
/// A request's fields don't read.
pub const BAD_REQUEST: &str = "bad_request";

/// At most this many write-log entries: the running rotation's and the last
/// complete one's, one per custodian sealed to (a list holds at most 256
/// members).
pub const MAX_LOG: usize = 1024;

/// Why a rotation starts (e2e-encryption.md "The host's lifecycle", "When it
/// writes"): recorded with it, and shown in `custody_status`. The agent
/// decides nothing by it (which `.prev` goes is its own reading).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Right after an unlock.
    Unlock,
    /// The committed custodian set changed.
    Custodians,
    /// The 24-hour keep-alive.
    KeepAlive,
    /// The host's own `add_host` changed (`atem pair verify --again`).
    AddHost,
    /// A custodian left during the rotation before.
    FollowUp,
    /// An answer's `next_epoch`: the rotation again, past it.
    NextEpoch,
    /// `atem pair`'s first rotation.
    Pairing,
}

// ------------------------------------------------------- the durable state

/// An order on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OrderWire {
    pub host_trust_gen: u64,
    pub epoch: u64,
}

impl OrderWire {
    fn of(order: Order) -> Self {
        Self {
            host_trust_gen: order.host_trust_gen,
            epoch: order.epoch,
        }
    }

    fn order(self) -> Order {
        Order {
            host_trust_gen: self.host_trust_gen,
            epoch: self.epoch,
        }
    }
}

/// One write-log entry: a copy logged before its put ([`Written`]), with
/// the custodian it is sealed for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogEntry {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    /// 64 lowercase hex.
    pub sealed_hash: String,
    pub device_id: String,
}

impl LogEntry {
    fn of(copy: &SealedCopy) -> Self {
        let written = Written::of(copy.body());
        Self {
            host_trust_gen: written.host_trust_gen,
            epoch: written.epoch,
            storage_kid: written.storage_kid,
            sealed_hash: written.sealed_hash.to_hex(),
            device_id: copy.body().custodian.device_id.clone(),
        }
    }

    fn order(&self) -> Order {
        Order {
            host_trust_gen: self.host_trust_gen,
            epoch: self.epoch,
        }
    }

    fn written(&self) -> Result<Written> {
        Ok(Written {
            host_trust_gen: self.host_trust_gen,
            epoch: self.epoch,
            storage_kid: self.storage_kid.clone(),
            sealed_hash: Hash32::from_hex(&self.sealed_hash)
                .map_err(|_| anyhow!("a write-log hash isn't 64 hex"))?,
        })
    }
}

/// Where a recorded rotation stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    /// Begun: its key lives only in the agent that began it. Recorded
    /// with no live rotation in this agent, it was abandoned (or lost with
    /// an earlier process).
    Running,
    /// Every custodian done: the promotion is decided and rolled forward
    /// ([`roll_forward`]).
    Completing,
}

/// The rotation recorded before its `.next` is written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotationRecord {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_storage_kid: Option<String>,
    pub created_at: u64,
    pub reason: Reason,
    /// The committed head it began at.
    pub head_seq: u64,
    pub head_hash: String,
    pub phase: Phase,
    /// At its completion `.prev` is deleted: a custodian the last complete
    /// rotation sealed to (who may hold the current file's key) was no
    /// custodian when this one began.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub drop_prev: bool,
}

impl RotationRecord {
    fn order(&self) -> Order {
        Order {
            host_trust_gen: self.host_trust_gen,
            epoch: self.epoch,
        }
    }
}

/// The last complete rotation: its key is the current file's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompleteRecord {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    pub created_at: u64,
    /// Every custodian it sealed a copy for: who may hold its key.
    pub custodians: Vec<String>,
}

/// An alarm (e2e-encryption.md "The host's reading of the answers",
/// "Alarm"): no copies in its generation until `atem pair verify --again`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmRecord {
    /// `never_written`, `forged_key_check` or `epoch_overflow`.
    pub code: String,
    pub host_trust_gen: u64,
    /// Wall-clock ms when the agent raised it.
    pub raised_at: u64,
}

/// cred/state.json's `custody` object (plan ruling O1), read strictly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyState {
    pub v: u8,
    /// The write log: the running rotation's copies and the last complete
    /// one's (pruned at each begin and completion).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub log: Vec<LogEntry>,
    /// The highest order ever written or seen as its own, which pruning
    /// keeps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest: Option<OrderWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<RotationRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_complete: Option<CompleteRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm: Option<AlarmRecord>,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128
}

impl CustodyState {
    fn new() -> Self {
        Self {
            v: 1,
            ..Self::default()
        }
    }

    /// The state cred/state.json holds (a fresh one when none), read
    /// strictly: anything else is `custody_state`, and custody stops.
    fn of(trust: &TrustStore) -> Result<Self> {
        let Some(value) = trust.custody() else {
            return Ok(Self::new());
        };
        let state: Self = serde_json::from_value(value.clone()).map_err(|e| {
            Coded::error(
                CUSTODY_STATE,
                format!("cred/state.json's custody state doesn't read ({e})"),
            )
        })?;
        state.check().map_err(|e| {
            Coded::error(
                CUSTODY_STATE,
                format!("cred/state.json's custody state doesn't read ({e})"),
            )
        })?;
        Ok(state)
    }

    /// The bounds of every field.
    fn check(&self) -> Result<()> {
        let kid = crate::memory::crypto::valid_kid;
        let safe = |n: u64| n <= MAX_SAFE_INTEGER;
        if self.v != 1 {
            bail!("version {}", self.v);
        }
        if self.log.len() > MAX_LOG {
            bail!("more than {MAX_LOG} write-log entries");
        }
        for entry in &self.log {
            if !kid(&entry.storage_kid)
                || !safe(entry.host_trust_gen)
                || !safe(entry.epoch)
                || !id_ok(&entry.device_id)
            {
                bail!("a write-log entry");
            }
            entry.written()?;
        }
        if let Some(r) = &self.rotation
            && (!kid(&r.storage_kid)
                || r.prev_storage_kid
                    .as_deref()
                    .is_some_and(|p| !kid(p) || p == r.storage_kid)
                || Hash32::from_hex(&r.head_hash).is_err()
                || !safe(r.created_at))
        {
            bail!("the rotation");
        }
        if let Some(c) = &self.last_complete
            && (!kid(&c.storage_kid) || c.custodians.iter().any(|d| !id_ok(d)))
        {
            bail!("the last complete rotation");
        }
        Ok(())
    }

    fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("the custody state serializes")
    }

    /// The core's write log: the entries and the highest order.
    fn write_log(&self) -> Result<WriteLog> {
        let mut log = WriteLog::default();
        for entry in &self.log {
            log.write(entry.written()?);
        }
        if let Some(highest) = self.highest {
            log.raise_highest(highest.order());
        }
        Ok(log)
    }

    /// Logs `entries`, raising the highest order.
    fn log(&mut self, entries: impl IntoIterator<Item = LogEntry>) -> Result<()> {
        for entry in entries {
            if !self.log.contains(&entry) {
                self.log.push(entry);
            }
        }
        if self.log.len() > MAX_LOG {
            return Err(Coded::error(
                LOG_FULL,
                format!("the custody write log is full ({MAX_LOG} entries)"),
            ));
        }
        let top = self.log.iter().map(LogEntry::order).max();
        self.raise(top);
        Ok(())
    }

    /// Raises the highest order to `order` (never lowers it).
    fn raise(&mut self, order: Option<Order>) {
        let Some(order) = order else { return };
        if self.highest.is_none_or(|h| order > h.order()) {
            self.highest = Some(OrderWire::of(order));
        }
    }

    /// Every storage kid custody ever named here and still records.
    fn kids(&self) -> BTreeSet<String> {
        let mut kids: BTreeSet<String> = self.log.iter().map(|e| e.storage_kid.clone()).collect();
        kids.extend(self.rotation.iter().map(|r| r.storage_kid.clone()));
        kids.extend(self.last_complete.iter().map(|c| c.storage_kid.clone()));
        kids
    }

    fn alarm_in(&self, host_trust_gen: u64) -> Option<&AlarmRecord> {
        self.alarm
            .as_ref()
            .filter(|a| a.host_trust_gen == host_trust_gen)
    }
}

/// Reads, changes and writes the custody state under `state.lock` (the
/// rest of cred/state.json as another writer left it). Nothing is written
/// when `change` fails.
fn update_state<T>(
    paths: &CredPaths,
    change: impl FnOnce(&mut CustodyState) -> Result<T>,
) -> Result<T> {
    TrustStore::update(&paths.trust, |store| {
        let mut state = CustodyState::of(store)?;
        let out = change(&mut state)?;
        state.check()?;
        store.set_custody(state.to_value());
        Ok(out)
    })
}

fn load_state(paths: &CredPaths) -> Result<CustodyState> {
    CustodyState::of(&TrustStore::load_from(&paths.trust)?)
}

// ----------------------------------------------------- the live rotation

/// What an answer last said for a custodian (`custody_complete`'s excuse
/// needs a `not_a_custodian` refusal).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Last {
    Done,
    Refused(Outcome),
    Retry,
}

/// The rotation this agent began: its key (only here), and its copies. No
/// `Debug`: the key never shows.
pub struct Live {
    /// The rotation as begun (its head the begin's).
    base: Rotation,
    key: StorageKey,
    copies: BTreeMap<String, SealedCopy>,
    answers: BTreeMap<String, Last>,
}

impl Live {
    pub fn storage_kid(&self) -> &str {
        &self.base.storage_kid
    }

    pub fn storage_key(&self) -> &[u8; 32] {
        &self.key
    }

    fn order(&self) -> Order {
        self.base.order()
    }

    fn done(&self, device_id: &str) -> bool {
        self.answers.get(device_id) == Some(&Last::Done)
    }
}

/// The unlocked keys a custody request works with (the agent's).
pub struct Keys<'a> {
    pub device: &'a DeviceKeys,
    pub accounts: &'a AccountKeys,
    pub device_id: &'a str,
    pub storage_kid: &'a str,
    pub storage_key: &'a [u8; 32],
    /// The current key is held outside this host (a custodian or the home).
    pub escrowed: bool,
    pub via_prev: bool,
}

// ---------------------------------------------------------- on the wire

/// One copy as the agent hands it to the runtime: the body's compact JSON
/// (no `sig`), its sealed part base64url without padding. Nothing secret:
/// the key is sealed to the custodian.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CopyWire {
    pub device_id: String,
    pub body: String,
    pub enc: String,
    pub ct: String,
}

impl CopyWire {
    fn of(copy: &SealedCopy) -> Self {
        Self {
            device_id: copy.body().custodian.device_id.clone(),
            body: copy.body_json(),
            enc: b64u(copy.enc()),
            ct: b64u(copy.ct()),
        }
    }

    /// The runtime's read-back (`SealedCopy::from_parts`), which it signs
    /// (the rotation driver, plan row 9, calls it).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn sealed(&self) -> Result<SealedCopy> {
        let decode = |text: &str| {
            b64u_decode(text).map_err(|_| anyhow!("a copy's sealed part isn't base64url"))
        };
        SealedCopy::from_parts(
            self.body.as_bytes(),
            &decode(&self.enc)?,
            &decode(&self.ct)?,
        )
        .map_err(|refusal| anyhow!("a copy doesn't read: {refusal}"))
    }
}

/// `custody_begin`'s and `custody_seal_for`'s reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Copies {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    pub created_at: u64,
    pub copies: Vec<CopyWire>,
}

/// `custody_answer`'s reply: the core's action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Answered {
    /// `done`, `next_epoch`, `alarm` or `retry`.
    pub action: String,
    /// The next rotation's epoch (`next_epoch`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    /// The alarm's code (`alarm`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm: Option<String>,
    pub why: String,
    /// Every custodian at the committed head is done: `custody_complete`.
    pub complete: bool,
}

/// `custody_complete`'s reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Completed {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    /// A custodian it sealed for left meanwhile: another rotation follows.
    pub follow_up: bool,
    pub left: Vec<String>,
    /// Custodians at the head it completed without (refused
    /// `not_a_custodian` by the Station after a fresh fetch).
    pub excused: Vec<String>,
    pub prev_deleted: bool,
    pub plain_deleted: bool,
}

/// The committed list as custody reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListStatus {
    /// `open`, `frozen`, `held`, `not_pinned`, `failed` or `not_verified`.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_seq: Option<u64>,
    /// This host's generation at the head (none: not current there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_trust_gen: Option<u64>,
    pub custodians: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// The recorded rotation, and what this agent knows of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RotationStatus {
    pub record: RotationRecord,
    /// Its key is held here: it can go on. Otherwise it was abandoned.
    pub live: bool,
    pub sealed: Vec<String>,
    pub done: Vec<String>,
    /// The latest refusal per custodian.
    pub refused: BTreeMap<String, String>,
}

/// `custody_status`'s reply.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub unlocked: bool,
    pub via_prev: bool,
    pub list: ListStatus,
    /// Why the custody state doesn't read (custody is stopped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<RotationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_complete: Option<CompleteRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest: Option<OrderWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm: Option<AlarmRecord>,
    /// A plain `device_keys` file is on disk (deleted at the first completion).
    pub plain_keys: bool,
}

// ------------------------------------------------------------ crash points

/// The points where the tests stop a request as a crash would (custody
/// tests: the next start reads what is left).
#[cfg(test)]
pub(crate) const CRASH_POINTS: &[&str] = &[
    "begin_after_move",
    "begin_after_state",
    "begin_after_next",
    "seal_for_after_log",
    "complete_after_decision",
    "complete_after_prev_rename",
    "complete_after_promote",
    "complete_after_files",
];

#[cfg(test)]
thread_local! {
    static CRASH: std::cell::RefCell<Option<&'static str>> = const { std::cell::RefCell::new(None) };
}

/// Test hook: the request running on this thread stops at `point` as a
/// crash would, until the guard is dropped.
#[cfg(test)]
pub(crate) fn crash_at(point: &'static str) -> CrashAt {
    assert!(CRASH_POINTS.contains(&point), "no crash point {point}");
    CRASH.with(|c| *c.borrow_mut() = Some(point));
    CrashAt
}

#[cfg(test)]
pub(crate) struct CrashAt;

#[cfg(test)]
impl Drop for CrashAt {
    fn drop(&mut self) {
        CRASH.with(|c| *c.borrow_mut() = None);
    }
}

fn crash_point(point: &'static str) -> Result<()> {
    #[cfg(test)]
    if CRASH.with(|c| *c.borrow() == Some(point)) {
        bail!("crashed at {point}");
    }
    let _ = point;
    Ok(())
}

// ------------------------------------------------------------ the requests

fn gate() -> Result<()> {
    if served() {
        Ok(())
    } else {
        Err(Coded::error(
            CUSTODY_OFF,
            "unlock custody isn't on in this atem build",
        ))
    }
}

fn locked<'a>(keys: Option<Keys<'a>>) -> Result<Keys<'a>> {
    keys.ok_or_else(Coded::locked)
}

/// The committed device list (`membership.json`, its freeze marker and
/// fault record; never the carriage or the intent: plan ruling O3), read
/// with the host's own reader (`Membership::from_stored`, the runtime's
/// decisions: O4), at its last committed head whatever its state, and why
/// it isn't reconciled; checked against the account this device was
/// verified in (cred/state.json). Its genesis is the one the verification
/// pinned in `membership.json`, which `from_stored` checks the chain from.
fn read_list(paths: &CredPaths, device_id: &str) -> Result<(Membership, Option<ListRefused>)> {
    let pairing = crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing;
    let (list, unreconciled) =
        committed_head(&pairing).map_err(|refused| Coded::error(LIST_UNAVAILABLE, refused.text))?;
    let trust = TrustStore::load_from(&paths.trust)?;
    let accounts: BTreeSet<&str> = trust
        .verified_entries()
        .filter(|entry| entry.device_id == device_id)
        .map(|entry| entry.data_account.as_str())
        .collect();
    if accounts.is_empty() {
        return Err(Coded::error(
            NOT_VERIFIED,
            format!("this device ({device_id}) isn't verified"),
        ));
    }
    if !accounts.contains(list.account_id()) {
        return Err(Coded::error(
            NOT_VERIFIED,
            format!(
                "the device list is account {}'s, not this device's verified account",
                list.account_id()
            ),
        ));
    }
    Ok((list, unreconciled))
}

/// The list, reconciled: a frozen or held one seals nothing.
fn reconciled(paths: &CredPaths, device_id: &str) -> Result<Membership> {
    let (list, unreconciled) = read_list(paths, device_id)?;
    match unreconciled {
        Some(why) => Err(Coded::error(
            LIST_NOT_RECONCILED,
            format!("{}: no new custody copies until it is reconciled", why.text),
        )),
        None => Ok(list),
    }
}

/// This host's generation at `list`'s head.
fn generation(list: &Membership, device_id: &str) -> Result<u64> {
    list.host(device_id)
        .map(|host| host.host_trust_gen)
        .ok_or_else(|| {
            Coded::error(
                HOST_NOT_CURRENT,
                format!("{device_id} has no add_host in effect at the committed head"),
            )
        })
}

/// A completion recorded and unfinished: refused while this agent's live
/// rotation is the one completing (`custody_complete` finishes it). With
/// none live (an earlier agent decided it, or this one was locked), it is
/// finished here when the current file already carries its key (what is
/// left needs no key), else refused: the agent's next start rolls it
/// forward (`atem cred lock`, then `atem cred unlock`).
fn settle_completion(
    paths: &CredPaths,
    state: &CustodyState,
    live: Option<&Live>,
    held_kid: &str,
) -> Result<()> {
    let Some(record) = state
        .rotation
        .as_ref()
        .filter(|r| r.phase == Phase::Completing)
    else {
        return Ok(());
    };
    let refused = |text: String| Err(Coded::error(ROTATION_RUNNING, text));
    if live.is_some_and(|l| l.storage_kid() == record.storage_kid) {
        return refused(format!(
            "the completion of custody epoch {} is unfinished; custody_complete finishes it",
            record.epoch
        ));
    }
    if held_kid == record.storage_kid
        && kid_of(&paths.device_keys_sealed).as_deref() == Some(held_kid)
    {
        finish(paths, record)?;
        return Ok(());
    }
    refused(format!(
        "the completion of custody epoch {} is unfinished; the cred agent's next start finishes it (`atem cred lock`, then `atem cred unlock`)",
        record.epoch
    ))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// The kid of a sealed file, if it reads.
fn kid_of(path: &std::path::Path) -> Option<String> {
    SealedDeviceKeys::load_from(path)
        .ok()
        .flatten()
        .map(|s| s.storage_kid)
}

/// Renames `from` over `to` and syncs the directory.
fn move_file(from: &std::path::Path, to: &std::path::Path) -> Result<()> {
    promote_next(from, to)
}

/// Removes `path` (absent is fine) and syncs its directory.
fn remove_synced(path: &std::path::Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error.into()),
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(true)
}

/// `custody_begin`: a rotation (module docs). `v1_pending`: a storage-key
/// rotation of the home-Astation flow is pending in this agent.
pub fn begin(
    paths: &CredPaths,
    keys: Option<Keys<'_>>,
    live: &mut Option<Live>,
    v1_pending: bool,
    created_at: u64,
    reason: Reason,
) -> Result<Copies> {
    gate()?;
    let keys = locked(keys)?;
    if keys.via_prev {
        return Err(Coded::error(
            VIA_PREV,
            "the keys were opened from device_keys.sealed.prev: no rotation until an unlock opens the current file",
        ));
    }
    if created_at > MAX_SAFE_INTEGER {
        return Err(Coded::error(BAD_REQUEST, "created_at is beyond 2^53-1"));
    }
    let list = reconciled(paths, keys.device_id)?;
    let generation = generation(&list, keys.device_id)?;
    if custodians(&list).is_empty() {
        return Err(Coded::error(
            NO_CUSTODIAN,
            "no custodian at the committed head: nothing is written",
        ));
    }
    if let Some(running) = live.as_ref() {
        if running.base.host_trust_gen == generation {
            return Err(Coded::error(
                ROTATION_RUNNING,
                format!("custody epoch {} is running", running.base.epoch),
            ));
        }
        // Its generation is no longer this host's: abandoned (its .next is
        // kept below, as any unfinished rotation's).
        *live = None;
    }
    if v1_pending {
        return Err(Coded::error(
            NEXT_IN_THE_WAY,
            "a storage-key rotation with the home Astation is pending",
        ));
    }
    settle_completion(paths, &load_state(paths)?, live.as_ref(), keys.storage_kid)?;
    let state = load_state(paths)?;
    if let Some(alarm) = state.alarm_in(generation) {
        return Err(Coded::error(
            CUSTODY_ALARM,
            format!(
                "custody alarm ({}) in generation {generation}: no new copies until `atem pair verify --again`",
                alarm.code
            ),
        ));
    }
    let current = SealedDeviceKeys::load_from(&paths.device_keys_sealed)?;
    if !current.is_some_and(|c| c.device_id == keys.device_id && c.storage_kid == keys.storage_kid)
    {
        return Err(Coded::error(
            FILES_CHANGED,
            format!(
                "device_keys.sealed isn't under the storage key this agent holds ({}); run `atem cred lock`, then `atem cred unlock`",
                keys.storage_kid
            ),
        ));
    }
    // An unfinished rotation's .next: some custodian's newest copy may name
    // its kid, so it is kept, as .prev (the older .prev goes).
    if let Some(next) = SealedDeviceKeys::load_from(&paths.device_keys_next)? {
        let unfinished = state
            .rotation
            .as_ref()
            .is_some_and(|r| r.phase == Phase::Running && r.storage_kid == next.storage_kid);
        if !unfinished || next.device_id != keys.device_id {
            return Err(Coded::error(
                NEXT_IN_THE_WAY,
                format!(
                    "device_keys.sealed.next (storage key {}) is left from a rotation custody didn't write; `atem cred unlock` settles it",
                    next.storage_kid
                ),
            ));
        }
        move_file(&paths.device_keys_next, &paths.device_keys_prev)?;
        crash_point("begin_after_move")?;
    }
    let mut log = state.write_log()?;
    // Only this generation's last complete rotation stays in the log.
    let kept = state
        .last_complete
        .as_ref()
        .filter(|c| c.host_trust_gen == generation);
    log.retain(|w| {
        kept.is_some_and(|c| {
            w.host_trust_gen == c.host_trust_gen
                && w.epoch == c.epoch
                && w.storage_kid == c.storage_kid
        })
    });
    let Some(epoch) = log.next_epoch(generation, None) else {
        raise_alarm(paths, Alarm::EpochOverflow, generation)?;
        return Err(Coded::error(CUSTODY_ALARM, Alarm::EpochOverflow.why()));
    };
    let mut used = state.kids();
    used.extend(
        [&paths.device_keys_prev, &paths.device_keys_next]
            .into_iter()
            .filter_map(|p| kid_of(p)),
    );
    let trust = TrustStore::load_from(&paths.trust)?;
    let storage_kid = trust.pick_storage_kid(keys.storage_kid, || {
        loop {
            let kid = new_storage_kid();
            if !used.contains(&kid) {
                return kid;
            }
        }
    });
    let key = new_storage_key();
    // The current key was held outside this host (a custodian or the home):
    // the copies name it; a host's first sealing names none.
    let held_outside = keys.escrowed
        || state
            .last_complete
            .as_ref()
            .is_some_and(|c| c.storage_kid == keys.storage_kid);
    let rotation = Rotation {
        account_id: list.account_id().to_string(),
        genesis_hash: list.genesis_hash(),
        host_id: keys.device_id.to_string(),
        host_trust_gen: generation,
        unlock_auth_pub: keys.device.unlock_auth_pub(),
        epoch,
        storage_kid: storage_kid.clone(),
        prev_storage_kid: held_outside.then(|| keys.storage_kid.to_string()),
        created_at,
        signed_at_head: list.head(),
    };
    let sealed = seal_rotation(&list, &rotation, &key)
        .map_err(|e| anyhow!("custody copies couldn't be sealed: {e}"))?;
    // Who may hold the current file's key is no custodian now: its .prev goes
    // once this rotation is complete.
    let drop_prev = state
        .last_complete
        .as_ref()
        .is_some_and(|c| c.custodians.iter().any(|d| custodian(&list, d).is_none()));
    let record = RotationRecord {
        host_trust_gen: generation,
        epoch,
        storage_kid: storage_kid.clone(),
        prev_storage_kid: rotation.prev_storage_kid.clone(),
        created_at,
        reason,
        head_seq: rotation.signed_at_head.seq,
        head_hash: rotation.signed_at_head.hash.to_hex(),
        phase: Phase::Running,
        drop_prev,
    };
    // The epoch, the kid and every copy's entry, durably, before .next and
    // before any put.
    update_state(paths, |state| {
        state.log.retain(|w| {
            kept.is_some_and(|c| {
                w.host_trust_gen == c.host_trust_gen
                    && w.epoch == c.epoch
                    && w.storage_kid == c.storage_kid
            })
        });
        state.log(sealed.iter().map(LogEntry::of))?;
        state.rotation = Some(record);
        if state
            .alarm
            .as_ref()
            .is_some_and(|a| a.host_trust_gen < generation)
        {
            state.alarm = None;
        }
        Ok(())
    })?;
    crash_point("begin_after_state")?;
    SealedDeviceKeys::seal_with(
        keys.device,
        keys.accounts,
        keys.device_id,
        &storage_kid,
        &key,
    )?
    .save_to(&paths.device_keys_next)?;
    crash_point("begin_after_next")?;
    let copies = Copies {
        host_trust_gen: generation,
        epoch,
        storage_kid,
        created_at,
        copies: sealed.iter().map(CopyWire::of).collect(),
    };
    *live = Some(Live {
        base: rotation,
        key,
        copies: sealed
            .into_iter()
            .map(|copy| (copy.body().custodian.device_id.clone(), copy))
            .collect(),
        answers: BTreeMap::new(),
    });
    Ok(copies)
}

/// Records an alarm in `generation`, durably.
fn raise_alarm(paths: &CredPaths, alarm: Alarm, generation: u64) -> Result<()> {
    update_state(paths, |state| {
        state.alarm = Some(AlarmRecord {
            code: alarm.code().to_string(),
            host_trust_gen: generation,
            raised_at: now_ms(),
        });
        Ok(())
    })
}

/// The live rotation, or `no_rotation`.
fn running(live: &mut Option<Live>) -> Result<&mut Live> {
    live.as_mut()
        .ok_or_else(|| Coded::error(NO_ROTATION, "no custody rotation is running in this agent"))
}

/// `custody_seal_for`: the running rotation's copy for `device_id`, a
/// custodian at the committed head now (one that left gets no more puts):
/// the copy sealed already, or a fresh one, logged before it is handed out.
pub fn seal_for(
    paths: &CredPaths,
    keys: Option<Keys<'_>>,
    live: &mut Option<Live>,
    device_id: &str,
) -> Result<Copies> {
    gate()?;
    let keys = locked(keys)?;
    let running = running(live)?;
    let list = reconciled(paths, keys.device_id)?;
    if generation(&list, keys.device_id)? != running.base.host_trust_gen {
        return Err(Coded::error(
            HOST_NOT_CURRENT,
            "this host's generation moved since the rotation began",
        ));
    }
    settle_completion(
        paths,
        &load_state(paths)?,
        Some(&*running),
        keys.storage_kid,
    )?;
    let custodian = custodian(&list, device_id).ok_or_else(|| {
        Coded::error(
            NOT_A_CUSTODIAN,
            format!("{device_id} isn't a custodian at the committed head"),
        )
    })?;
    let copy = match running.copies.get(device_id) {
        Some(copy) => copy.clone(),
        None => {
            // The custodians were judged at this head, so the copy names it.
            let rotation = Rotation {
                signed_at_head: list.head(),
                ..running.base.clone()
            };
            let copy = seal_body(&rotation, &custodian, &running.key)
                .map_err(|e| anyhow!("the custody copy couldn't be sealed: {e}"))?;
            update_state(paths, |state| state.log([LogEntry::of(&copy)]))?;
            crash_point("seal_for_after_log")?;
            running.copies.insert(device_id.to_string(), copy.clone());
            copy
        }
    };
    Ok(Copies {
        host_trust_gen: running.base.host_trust_gen,
        epoch: running.base.epoch,
        storage_kid: running.base.storage_kid.clone(),
        created_at: running.base.created_at,
        copies: vec![CopyWire::of(&copy)],
    })
}

/// A Station answer to a put, as `custody_answer` carries it: the copy's
/// custodian, its rotation (`epoch`, `storage_kid`), the `outcome` and the
/// `stored` object's exact text.
pub struct StationAnswer<'a> {
    pub device_id: &'a str,
    pub epoch: u64,
    pub storage_kid: &'a str,
    pub outcome: &'a str,
    pub stored: Option<&'a str>,
}

/// `custody_answer`: a Station answer to the running rotation's put for
/// `device_id`, read by the shared core (module docs).
pub fn answer(
    paths: &CredPaths,
    keys: Option<Keys<'_>>,
    live: &mut Option<Live>,
    answer: StationAnswer<'_>,
) -> Result<Answered> {
    let StationAnswer {
        device_id,
        epoch,
        storage_kid,
        outcome,
        stored,
    } = answer;
    gate()?;
    let keys = locked(keys)?;
    let running = running(live)?;
    if epoch != running.base.epoch || storage_kid != running.base.storage_kid {
        return Err(Coded::error(
            NOT_THIS_ROTATION,
            format!(
                "the answer is to custody epoch {epoch} ({storage_kid}), not the running epoch {} ({})",
                running.base.epoch, running.base.storage_kid
            ),
        ));
    }
    if !running.copies.contains_key(device_id) {
        return Err(Coded::error(
            NOT_PUT,
            format!("no copy of this rotation was sealed for {device_id}"),
        ));
    }
    let outcome = Outcome::of_str(outcome).ok_or_else(|| {
        Coded::error(
            BAD_REQUEST,
            format!("{outcome:?} isn't a custody_put outcome"),
        )
    })?;
    // Judged at the last committed head whatever the list's state.
    let (list, unreconciled) = read_list(paths, keys.device_id)?;
    settle_completion(
        paths,
        &load_state(paths)?,
        Some(&*running),
        keys.storage_kid,
    )?;
    let log = load_state(paths)?.write_log()?;
    let mut held = atem_client::custody::HeldKeys::default();
    if !keys.via_prev {
        held.hold(keys.storage_kid, keys.storage_key);
    }
    held.hold(running.base.storage_kid.clone(), &running.key);
    let put = PutRef {
        host_id: keys.device_id.to_string(),
        order: running.order(),
        storage_kid: running.base.storage_kid.clone(),
        device_id: device_id.to_string(),
    };
    let action = read_answer(outcome, stored.map(str::as_bytes), &put, &log, &held, &list);
    let generation = running.base.host_trust_gen;
    let mut reply = Answered {
        action: action.code().to_string(),
        epoch: None,
        alarm: None,
        why: action.why().to_string(),
        complete: false,
    };
    match action {
        AnswerAction::Done => {
            running.answers.insert(device_id.to_string(), Last::Done);
            reply.complete = unreconciled.is_none()
                && list.host(keys.device_id).map(|h| h.host_trust_gen) == Some(generation)
                && custodians(&list).iter().all(|c| running.done(&c.device_id));
        }
        AnswerAction::NextEpoch(next) => {
            // The epoch it saw, durably, so the next begin draws past it;
            // this rotation is abandoned (its .next kept at that begin).
            update_state(paths, |state| {
                state.raise(Some(Order {
                    host_trust_gen: generation,
                    epoch: next.saturating_sub(1),
                }));
                Ok(())
            })?;
            *live = None;
            reply.epoch = Some(next);
        }
        AnswerAction::Alarm(alarm) => {
            raise_alarm(paths, alarm, generation)?;
            *live = None;
            reply.alarm = Some(alarm.code().to_string());
        }
        AnswerAction::Retry(retry) => {
            // A done custodian stays done (its copy is stored).
            if !running.done(device_id) {
                let last = match retry {
                    Retry::Refused(outcome) => Last::Refused(outcome),
                    _ => Last::Retry,
                };
                running.answers.insert(device_id.to_string(), last);
            }
        }
    }
    Ok(reply)
}

/// `custody_complete`: the promotion, once every custodian at the
/// committed head is done (module docs). On success the agent holds the
/// new key: its kid and key come back with the reply.
pub fn complete(
    paths: &CredPaths,
    keys: Option<Keys<'_>>,
    live: &mut Option<Live>,
    excused: &[String],
) -> Result<(Completed, String, StorageKey)> {
    gate()?;
    let keys = locked(keys)?;
    let running = running(live)?;
    let state = load_state(paths)?;
    let record = state
        .rotation
        .clone()
        .filter(|r| r.storage_kid == running.base.storage_kid && r.order() == running.order())
        .ok_or_else(|| {
            Coded::error(
                CUSTODY_STATE,
                "cred/state.json doesn't record the running rotation",
            )
        })?;
    let (list, unreconciled) = read_list(paths, keys.device_id)?;
    let at_head: Vec<String> = custodians(&list).into_iter().map(|c| c.device_id).collect();
    let not_a_custodian =
        Last::Refused(Outcome::Refused(atem_client::custody::Code::NotACustodian));
    let excused_now: Vec<String> = at_head
        .iter()
        .filter(|d| !running.done(d))
        .filter(|d| excused.contains(d) && running.answers.get(*d) == Some(&not_a_custodian))
        .cloned()
        .collect();
    let left: Vec<String> = running
        .copies
        .keys()
        .filter(|d| custodian(&list, d).is_none())
        .cloned()
        .collect();
    // The decision, once: a retry after a failed step only finishes it.
    if record.phase == Phase::Running {
        if let Some(why) = unreconciled {
            return Err(Coded::error(
                LIST_NOT_RECONCILED,
                format!("{}: the rotation completes once it is reconciled", why.text),
            ));
        }
        if generation(&list, keys.device_id)? != record.host_trust_gen {
            return Err(Coded::error(
                HOST_NOT_CURRENT,
                "this host's generation moved since the rotation began",
            ));
        }
        let missing: Vec<&str> = at_head
            .iter()
            .filter(|d| !running.done(d) && !excused_now.contains(d))
            .map(String::as_str)
            .collect();
        if !missing.is_empty() {
            return Err(Coded::error(
                NOT_DONE,
                format!("not done: {}", missing.join(", ")),
            ));
        }
        // Never a key nobody holds.
        if !at_head.iter().any(|d| running.done(d)) {
            return Err(Coded::error(
                NOT_DONE,
                "no custodian at the committed head holds this rotation's key",
            ));
        }
        update_state(paths, |state| {
            if let Some(r) = state
                .rotation
                .as_mut()
                .filter(|r| r.storage_kid == record.storage_kid)
            {
                r.phase = Phase::Completing;
            }
            Ok(())
        })?;
    }
    crash_point("complete_after_decision")?;
    // A step that fails keeps the rotation live: custody_complete again (or
    // the agent's next start) finishes it.
    let finished = finish(paths, &record)?;
    let running = live.take().expect("running above");
    Ok((
        Completed {
            host_trust_gen: record.host_trust_gen,
            epoch: record.epoch,
            storage_kid: record.storage_kid.clone(),
            follow_up: !left.is_empty(),
            left,
            excused: excused_now,
            prev_deleted: finished.prev_deleted,
            plain_deleted: finished.plain_deleted,
        },
        record.storage_kid,
        running.key,
    ))
}

/// What the promotion's last steps did.
#[derive(Debug, Default)]
struct Finished {
    prev_deleted: bool,
    plain_deleted: bool,
}

/// A decided completion rolled forward, each step idempotent: `.next` over
/// `device_keys.sealed` (the current file kept as `.prev`), the `.prev` a
/// removed or demoted custodian may hold, the plain file, then the state
/// (the last complete rotation, the log pruned to it).
fn finish(paths: &CredPaths, record: &RotationRecord) -> Result<Finished> {
    let kid = record.storage_kid.as_str();
    if kid_of(&paths.device_keys_next).as_deref() == Some(kid) {
        if paths.device_keys_sealed.exists() {
            move_file(&paths.device_keys_sealed, &paths.device_keys_prev)?;
        }
        crash_point("complete_after_prev_rename")?;
        move_file(&paths.device_keys_next, &paths.device_keys_sealed)?;
    } else if kid_of(&paths.device_keys_sealed).as_deref() != Some(kid) {
        bail!(
            "neither device_keys.sealed nor its .next carries storage key {kid}; the custody completion can't finish"
        );
    }
    crash_point("complete_after_promote")?;
    let mut finished = Finished::default();
    if record.drop_prev && kid_of(&paths.device_keys_prev).as_deref() != Some(kid) {
        finished.prev_deleted = remove_synced(&paths.device_keys_prev)?;
    }
    finished.plain_deleted = remove_synced(&paths.device_keys)?;
    crash_point("complete_after_files")?;
    update_state(paths, |state| {
        if state
            .rotation
            .as_ref()
            .is_some_and(|r| r.storage_kid == record.storage_kid && r.phase == Phase::Completing)
        {
            let order = record.order();
            let mut sealed: Vec<String> = state
                .log
                .iter()
                .filter(|w| w.order() == order && w.storage_kid == record.storage_kid)
                .map(|w| w.device_id.clone())
                .collect();
            sealed.sort();
            sealed.dedup();
            state.last_complete = Some(CompleteRecord {
                host_trust_gen: record.host_trust_gen,
                epoch: record.epoch,
                storage_kid: record.storage_kid.clone(),
                created_at: record.created_at,
                custodians: sealed,
            });
            state.rotation = None;
            state
                .log
                .retain(|w| w.order() == order && w.storage_kid == record.storage_kid);
        }
        Ok(())
    })?;
    Ok(finished)
}

/// At the agent's start, before anything else reads the key files: a
/// completion decided and not finished (a crash) is rolled forward. `true`
/// when there was one.
pub fn roll_forward(paths: &CredPaths) -> Result<bool> {
    let state = match TrustStore::load_from(&paths.trust) {
        Ok(trust) if trust.custody().is_none() => return Ok(false),
        Ok(trust) => CustodyState::of(&trust)?,
        Err(error) => return Err(error),
    };
    match state.rotation {
        Some(record) if record.phase == Phase::Completing => {
            finish(paths, &record)?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Whether custody names `storage_kid` (the live rotation, or the state's
/// rotation, last complete one or log): another flow must never abandon or
/// delete its file. A state that doesn't read names every kid.
pub fn names_kid(paths: &CredPaths, live: Option<&Live>, storage_kid: &str) -> bool {
    if live.is_some_and(|l| l.storage_kid() == storage_kid) {
        return true;
    }
    match load_state(paths) {
        Ok(state) => state.kids().contains(storage_kid),
        Err(_) => true,
    }
}

/// `custody_status`: what the runtime and `atem status` need, read only.
pub fn status(paths: &CredPaths, keys: Option<Keys<'_>>, live: Option<&Live>) -> Result<Status> {
    gate()?;
    let trust = TrustStore::load_from(&paths.trust)?;
    // This device: the unlocked one's, else the one it was verified as.
    let device_id = keys
        .as_ref()
        .map(|k| k.device_id.to_string())
        .or_else(|| trust.verified_entries().map(|e| e.device_id.clone()).next());
    let list = match device_id.as_deref() {
        None => ListStatus {
            state: "not_verified".into(),
            head_seq: None,
            host_trust_gen: None,
            custodians: vec![],
            text: Some("this device isn't verified".into()),
        },
        Some(device_id) => match read_list(paths, device_id) {
            Ok((list, unreconciled)) => ListStatus {
                state: unreconciled.as_ref().map_or("open", |w| w.state).into(),
                head_seq: Some(list.head().seq),
                host_trust_gen: list.host(device_id).map(|h| h.host_trust_gen),
                custodians: custodians(&list).into_iter().map(|c| c.device_id).collect(),
                text: unreconciled.map(|w| w.text),
            },
            Err(error) => ListStatus {
                state: error
                    .downcast_ref::<Coded>()
                    .map_or("failed", |c| {
                        if c.code == NOT_VERIFIED {
                            "not_verified"
                        } else {
                            "unavailable"
                        }
                    })
                    .into(),
                head_seq: None,
                host_trust_gen: None,
                custodians: vec![],
                text: Some(format!("{error:#}")),
            },
        },
    };
    let (state, state_error) = match CustodyState::of(&trust) {
        Ok(state) => (state, None),
        Err(error) => (CustodyState::new(), Some(format!("{error:#}"))),
    };
    let rotation = state.rotation.clone().map(|record| {
        let live =
            live.filter(|l| l.storage_kid() == record.storage_kid && l.order() == record.order());
        RotationStatus {
            live: live.is_some(),
            sealed: live.map_or_else(
                || {
                    state
                        .log
                        .iter()
                        .filter(|w| {
                            w.order() == record.order() && w.storage_kid == record.storage_kid
                        })
                        .map(|w| w.device_id.clone())
                        .collect()
                },
                |l| l.copies.keys().cloned().collect(),
            ),
            done: live.map_or_else(Vec::new, |l| {
                l.answers
                    .iter()
                    .filter(|(_, last)| **last == Last::Done)
                    .map(|(d, _)| d.clone())
                    .collect()
            }),
            refused: live.map_or_else(BTreeMap::new, |l| {
                l.answers
                    .iter()
                    .filter_map(|(d, last)| match last {
                        Last::Refused(o) => Some((d.clone(), o.as_str().to_string())),
                        _ => None,
                    })
                    .collect()
            }),
            record,
        }
    });
    Ok(Status {
        unlocked: keys.is_some(),
        via_prev: keys.as_ref().is_some_and(|k| k.via_prev),
        list,
        state_error,
        rotation,
        last_complete: state.last_complete,
        highest: state.highest,
        alarm: state.alarm,
        plain_keys: paths.device_keys.exists(),
    })
}

/// Test-only: a live rotation as a vector names it (the custody tests
/// replay `host_answers` through the agent): its record and log written as
/// given, its key held, a copy registered for `device_id`.
#[cfg(test)]
pub(crate) fn test_live(
    paths: &CredPaths,
    base: Rotation,
    key: [u8; 32],
    copy: SealedCopy,
    log: Vec<LogEntry>,
) -> Live {
    update_state(paths, |state| {
        state.log = log;
        let top = state.log.iter().map(LogEntry::order).max();
        state.raise(top);
        state.rotation = Some(RotationRecord {
            host_trust_gen: base.host_trust_gen,
            epoch: base.epoch,
            storage_kid: base.storage_kid.clone(),
            prev_storage_kid: base.prev_storage_kid.clone(),
            created_at: base.created_at,
            reason: Reason::Unlock,
            head_seq: base.signed_at_head.seq,
            head_hash: base.signed_at_head.hash.to_hex(),
            phase: Phase::Running,
            drop_prev: false,
        });
        Ok(())
    })
    .unwrap();
    Live {
        key: zeroize::Zeroizing::new(key),
        copies: BTreeMap::from([(copy.body().custodian.device_id.clone(), copy)]),
        answers: BTreeMap::new(),
        base,
    }
}

/// The head a record names (tests).
#[cfg(test)]
pub(crate) fn head_of(record: &RotationRecord) -> atem_client::membership::Head {
    atem_client::membership::Head {
        seq: record.head_seq,
        hash: Hash32::from_hex(&record.head_hash).unwrap(),
    }
}

/// The custody state on disk (tests).
#[cfg(test)]
pub(crate) fn state_of(paths: &CredPaths) -> CustodyState {
    load_state(paths).unwrap()
}
