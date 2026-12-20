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
//! The requests (`cred_agent::Request`), served by every build since the
//! cutover (the custody plan's row 13), refused, but for `custody_status`,
//! while locked (`cred_locked`), and on a host paired before custody
//! ([`paired_before_custody`], `before_custody`: its keys were never
//! custody's, and v1's home may hold its storage key; it pairs again):
//! - `custody_begin{created_at, reason}`: a rotation. `created_at` is a
//!   reading of the delegated clock `D` the runtime passes in, since it is
//!   in the seal's `info` (plan ruling O2). Refused unless the list is
//!   reconciled and holds a custodian, the keys are this device's pinned
//!   keys and weren't opened from `.prev`, with no rotation running and no
//!   alarm in this generation (O24). The epoch and kid, the copies'
//!   write-log entries and the rotation are written to `cred/state.json`
//!   (after the floor, `cred/custody_floor`) before
//!   `device_keys.sealed.next` (O1); the copies (bodies without `sig`,
//!   their sealed parts) come back to be signed. With `supersede` (the
//!   runtime's driver, for a rotation that can't complete: plan row 9's
//!   R53 ruling) a running rotation of this generation is abandoned first,
//!   as one of an older generation always is; never one whose completion is
//!   decided (`rotation_running`), and never while the `.prev` it would drop
//!   is an abandoned rotation's whose key a custodian at the head may hold
//!   and that custodian isn't done in the running one (`prev_held`: two
//!   supersessions in a row never delete the only file custodians hold).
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
//!   a plain `device_keys` at the first completion. Decided durably first
//!   (and only once `.next` carries the rotation's key), then rolled
//!   forward (at the agent's next start too).
//! - `custody_status`: the state, read only (resent on a dropped
//!   connection), with `unlock_owed`: an unlock in this agent process since
//!   its last complete rotation (set by the agent at every unlock, cleared
//!   at a completion and a lock; the runtime owes a rotation exactly then).
//!
//! **Who holds which file's key.** The state records the custodians each
//! custody file's key was sealed for: the current file's (`last_complete`)
//! and the `.prev` custody keeps (`kept_prev`). An unlock may promote a
//! custody file another way (a `.next` an earlier process left, or a kept
//! `.prev`): the next begin finds it current and takes its record for the
//! current file's. That set decides which `.prev` goes and what the copies
//! name as `prev_storage_kid`.
//!
//! **Files across a crash.** Every step is a write that the next start
//! reads correctly: a rotation recorded but not live (its key went with the
//! process) is abandoned at the next `custody_begin`, its `.next` kept as
//! `.prev` (a custodian's newest copy may name its kid: the file table's
//! "the unfinished `.next` becomes `.prev`"); a completion recorded
//! (`completing`) is rolled forward by [`roll_forward`] at the agent's start,
//! every step idempotent, or abandoned when no file carries its key.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, anyhow, bail};
use atem_client::canonical::MAX_SAFE_INTEGER;
use atem_client::custody::{
    Alarm, AnswerAction, Order, Outcome, PutRef, Retry, Rotation, SealedCopy, WriteLog, Written,
    custodian, custodians, read_answer, seal_body, seal_rotation,
};
use atem_client::encoding::{Hash32, b64u, b64u_decode};
use atem_client::membership::Membership;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};

use crate::memory::account_keys::AccountKeys;
use crate::memory::cred_keys::{Coded, LIST_UNAVAILABLE};
use crate::memory::device_keys::DeviceKeys;
use crate::memory::storage_key::{
    SealedDeviceKeys, StorageKey, new_storage_key, new_storage_kid, promote_next,
};
use crate::memory::trust::{AstationTrust, TrustStore};
use crate::paths::{CredPaths, PairingPaths};
use crate::session_protocol::membership::committed_head;

/// The custody ops this agent serves: `"custody": 1` in its `status`.
pub const CUSTODY_VERSION: u32 = 1;

// The refusals' codes (`cred_keys::Coded`), stable for the runtime.
/// This host was paired before custody ([`paired_before_custody`]): no
/// copy is written and no unlock asked for; it pairs again.
pub const BEFORE_CUSTODY: &str = "before_custody";
/// The keys were opened from `.prev`: no rotation until an unlock opens the
/// current file.
pub const VIA_PREV: &str = "via_prev";
/// The committed list is frozen or held, or an unfinished device-list write
/// waits for the runtime's replay: no new copies until it is reconciled.
pub const LIST_NOT_RECONCILED: &str = "list_not_reconciled";
/// The list is another account's or genesis's than the running rotation's.
pub const LIST_CHANGED: &str = "list_changed";
/// This device isn't verified, or its list isn't its verified account's.
pub const NOT_VERIFIED: &str = "not_verified";
/// The keys the agent holds aren't the ones pinned for this device.
pub const KEYS_NOT_PINNED: &str = "keys_not_pinned";
/// This host has no `add_host` in effect at its committed head (or not at
/// the running rotation's generation).
pub const HOST_NOT_CURRENT: &str = "host_not_current";
/// No custodian at the committed head: nothing is written.
pub const NO_CUSTODIAN: &str = "no_custodian";
/// A rotation is running (or its completion is unfinished).
pub const ROTATION_RUNNING: &str = "rotation_running";
/// A superseding begin would drop the `.prev` an abandoned rotation left,
/// whose key a custodian at the committed head may hold and isn't done in
/// the running rotation (row 9's re-review, N1).
pub const PREV_HELD: &str = "prev_held";
/// A `.next` file no custody rotation wrote (an earlier rotation's, which
/// its own flow settles), or a storage-key rotation of that flow pending.
pub const NEXT_IN_THE_WAY: &str = "next_in_the_way";
/// An alarm in this generation stops new copies until the host is paired
/// again (`atem unpair`, then `atem pair`: plan ruling O24, with `atem pair
/// verify --again` dropped, owner decision 2026-12-16).
pub const CUSTODY_ALARM: &str = "custody_alarm";
/// The custody state in cred/state.json, or its floor, doesn't read.
pub const CUSTODY_STATE: &str = "custody_state";
/// The sealed files aren't the ones this agent holds the keys for (a
/// rotation whose `.next` is gone is abandoned with it).
pub const FILES_CHANGED: &str = "files_changed";
/// A sealed file custody must read doesn't (an I/O error, damage): nothing
/// is decided or abandoned until it does.
pub const FILES_UNREADABLE: &str = "files_unreadable";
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
/// At most this many custodians recorded for one file's key.
pub const MAX_HOLDERS: usize = 256;
/// A `created_at` more than this far past the agent's own wall clock is
/// refused (a unit error in the runtime's `D` reading would date copies
/// every custodian refuses `created_in_future`): 30 days.
pub const MAX_AHEAD_MS: u64 = 30 * 24 * 60 * 60 * 1000;
/// A `reason` the agent doesn't know is kept as given, up to this long.
pub const MAX_REASON_BYTES: usize = 64;

/// Why a rotation starts (e2e-encryption.md "The host's lifecycle", "When it
/// writes"): recorded with it, and shown in `custody_status`. The agent
/// decides nothing by it (which `.prev` goes is its own reading), so a
/// value it doesn't know (a newer runtime's) is kept as it is: 1 to 64
/// bytes of `[a-z0-9_]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// Right after an unlock.
    Unlock,
    /// The committed custodian set changed.
    Custodians,
    /// The 24-hour keep-alive.
    KeepAlive,
    /// The host's own `add_host` changed.
    AddHost,
    /// A custodian left during the rotation before.
    FollowUp,
    /// An answer's `next_epoch`: the rotation again, past it.
    NextEpoch,
    /// `atem pair`'s first rotation.
    Pairing,
    /// One this agent doesn't know.
    #[serde(untagged)]
    Other(String),
}

impl Reason {
    fn valid(&self) -> bool {
        match self {
            Reason::Other(text) => {
                !text.is_empty()
                    && text.len() <= MAX_REASON_BYTES
                    && text
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            }
            _ => true,
        }
    }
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

    fn ok(self) -> bool {
        order_ok(self.host_trust_gen, self.epoch)
    }
}

/// A generation and epoch each 1 to 2^53−1.
fn order_ok(host_trust_gen: u64, epoch: u64) -> bool {
    (1..=MAX_SAFE_INTEGER).contains(&host_trust_gen) && (1..=MAX_SAFE_INTEGER).contains(&epoch)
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
    /// Every custodian done and `.next` carrying its key: the promotion is
    /// decided and rolled forward ([`roll_forward`]).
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
    /// At its completion `.prev` is deleted: a custodian the current file's
    /// key was sealed for (who may hold it) was no custodian when this
    /// rotation began.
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

/// A custody file: the rotation whose key it is under, and every custodian
/// that key was sealed for (who may hold it).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldFile {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    pub created_at: u64,
    pub custodians: Vec<String>,
}

/// An alarm (e2e-encryption.md "The host's reading of the answers",
/// "Alarm"): no copies in its generation until the host is paired again
/// (`atem unpair`, then `atem pair`; owner decision 2026-12-16).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlarmRecord {
    /// `never_written`, `forged_key_check` or `epoch_overflow`.
    pub code: String,
    pub host_trust_gen: u64,
    /// Wall-clock ms when the agent raised it.
    pub raised_at: u64,
}

const ALARM_CODES: [&str; 3] = ["never_written", "forged_key_check", "epoch_overflow"];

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
    /// The current file's: the last complete rotation, or a custody file an
    /// unlock promoted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_complete: Option<HeldFile>,
    /// The `.prev` custody keeps: the file the current one replaced, or an
    /// unfinished rotation's `.next`, kept because a custodian's newest copy
    /// may name its kid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_prev: Option<HeldFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm: Option<AlarmRecord>,
    /// When a begin found this state lost (cred/state.json rewritten
    /// without it) and drew past the floor: wall-clock ms; cleared by the
    /// next complete rotation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_at: Option<u64>,
}

fn id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128
}

fn custody_state_error(error: impl std::fmt::Display) -> anyhow::Error {
    Coded::error(
        CUSTODY_STATE,
        format!("cred/state.json's custody state doesn't read ({error})"),
    )
}

impl HeldFile {
    fn ok(&self) -> bool {
        crate::memory::crypto::valid_kid(&self.storage_kid)
            && order_ok(self.host_trust_gen, self.epoch)
            && self.created_at <= MAX_SAFE_INTEGER
            && self.custodians.len() <= MAX_HOLDERS
            && self.custodians.iter().all(|d| id_ok(d))
    }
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
        let state: Self = serde_json::from_value(value.clone()).map_err(custody_state_error)?;
        state.check().map_err(custody_state_error)?;
        Ok(state)
    }

    /// The bounds of every field.
    fn check(&self) -> Result<()> {
        let kid = crate::memory::crypto::valid_kid;
        if self.v != 1 {
            bail!("version {}", self.v);
        }
        if self.log.len() > MAX_LOG {
            bail!("more than {MAX_LOG} write-log entries");
        }
        for entry in &self.log {
            if !kid(&entry.storage_kid)
                || !order_ok(entry.host_trust_gen, entry.epoch)
                || !id_ok(&entry.device_id)
            {
                bail!("a write-log entry");
            }
            entry.written()?;
        }
        if self.highest.is_some_and(|h| !h.ok()) {
            bail!("the highest order");
        }
        if let Some(r) = &self.rotation
            && (!kid(&r.storage_kid)
                || !order_ok(r.host_trust_gen, r.epoch)
                || r.prev_storage_kid
                    .as_deref()
                    .is_some_and(|p| !kid(p) || p == r.storage_kid)
                || !(1..=MAX_SAFE_INTEGER).contains(&r.head_seq)
                || Hash32::from_hex(&r.head_hash).is_err()
                || r.created_at > MAX_SAFE_INTEGER
                || !r.reason.valid())
        {
            bail!("the rotation");
        }
        if self.last_complete.as_ref().is_some_and(|f| !f.ok()) {
            bail!("the last complete rotation");
        }
        if self.kept_prev.as_ref().is_some_and(|f| !f.ok()) {
            bail!("the kept .prev");
        }
        if self.alarm.as_ref().is_some_and(|a| {
            !ALARM_CODES.contains(&a.code.as_str())
                || !(1..=MAX_SAFE_INTEGER).contains(&a.host_trust_gen)
        }) {
            bail!("the alarm");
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
        kids.extend(self.kept_prev.iter().map(|c| c.storage_kid.clone()));
        kids
    }

    fn alarm_in(&self, host_trust_gen: u64) -> Option<&AlarmRecord> {
        self.alarm
            .as_ref()
            .filter(|a| a.host_trust_gen == host_trust_gen)
    }

    /// `record`'s file: its rotation, and the custodians the log says it
    /// sealed for.
    fn file_of(&self, record: &RotationRecord) -> HeldFile {
        let mut custodians: Vec<String> = self
            .log
            .iter()
            .filter(|w| w.order() == record.order() && w.storage_kid == record.storage_kid)
            .map(|w| w.device_id.clone())
            .collect();
        custodians.sort();
        custodians.dedup();
        HeldFile {
            host_trust_gen: record.host_trust_gen,
            epoch: record.epoch,
            storage_kid: record.storage_kid.clone(),
            created_at: record.created_at,
            custodians,
        }
    }

    /// The custody file under `kid`, if one is recorded.
    fn file_under(&self, kid: Option<&str>) -> Option<HeldFile> {
        let kid = kid?;
        [&self.last_complete, &self.kept_prev]
            .into_iter()
            .flatten()
            .find(|f| f.storage_kid == kid)
            .cloned()
    }
}

// ------------------------------------------------------------- the floor

/// `cred/custody_floor`, beside cred/state.json's custody state and written
/// before it, only ever raised (as `cred/trust_gen_floor` is the host trust
/// generation's): the highest order the host wrote (its generation is the
/// floor's), its latest rotation's kid, the alarm of its highest generation,
/// and the current file's rotation (the last complete one, as the state
/// last named it). A rewrite of cred/state.json by a build that drops the
/// custody state (one released before it kept the fields it doesn't know)
/// can then pull no epoch back, hide no running rotation's `.next`, lift no
/// alarm, and leave custody pending no falser than it is. Builds released
/// before it never touch this file. A floor of another generation than the
/// host's (one a reset left behind) counts for nothing but its kids.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Floor {
    pub v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest: Option<OrderWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<FloorRotation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm: Option<FloorAlarm>,
    /// The current file's rotation: the state's `last_complete`, followed
    /// as it changes (a file, not an order).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current: Option<FloorRotation>,
}

/// A rotation's order and kid (the latest begun, or the current file's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorRotation {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
}

/// The alarm of the highest generation alarmed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FloorAlarm {
    pub code: String,
    pub host_trust_gen: u64,
}

impl Floor {
    fn check(&self) -> Result<()> {
        if self.v != 1 {
            bail!("version {}", self.v);
        }
        if self.highest.is_some_and(|h| !h.ok())
            || self.rotation.as_ref().is_some_and(|r| {
                !order_ok(r.host_trust_gen, r.epoch)
                    || !crate::memory::crypto::valid_kid(&r.storage_kid)
            })
            || self.alarm.as_ref().is_some_and(|a| {
                !ALARM_CODES.contains(&a.code.as_str())
                    || !(1..=MAX_SAFE_INTEGER).contains(&a.host_trust_gen)
            })
            || self.current.as_ref().is_some_and(|r| {
                !order_ok(r.host_trust_gen, r.epoch)
                    || !crate::memory::crypto::valid_kid(&r.storage_kid)
            })
        {
            bail!("a field out of bounds");
        }
        Ok(())
    }

    /// Raised to what `state` holds; whether anything rose.
    fn raise_to(&mut self, state: &CustodyState) -> bool {
        let before = self.clone();
        if let Some(h) = state.highest
            && self.highest.is_none_or(|f| h.order() > f.order())
        {
            self.highest = Some(h);
        }
        if let Some(r) = &state.rotation {
            let newer = self.rotation.as_ref().is_none_or(|f| {
                r.order()
                    > Order {
                        host_trust_gen: f.host_trust_gen,
                        epoch: f.epoch,
                    }
            });
            if newer {
                self.rotation = Some(FloorRotation {
                    host_trust_gen: r.host_trust_gen,
                    epoch: r.epoch,
                    storage_kid: r.storage_kid.clone(),
                });
            }
        }
        if let Some(a) = &state.alarm
            && self
                .alarm
                .as_ref()
                .is_none_or(|f| a.host_trust_gen > f.host_trust_gen)
        {
            self.alarm = Some(FloorAlarm {
                code: a.code.clone(),
                host_trust_gen: a.host_trust_gen,
            });
        }
        if let Some(c) = &state.last_complete {
            self.current = Some(FloorRotation {
                host_trust_gen: c.host_trust_gen,
                epoch: c.epoch,
                storage_kid: c.storage_kid.clone(),
            });
        }
        *self != before
    }

    /// The highest order, if it is of `host_trust_gen` (the host's current
    /// generation): a floor a reset left behind counts for nothing.
    fn highest_in(&self, host_trust_gen: Option<u64>) -> Option<OrderWire> {
        self.highest
            .filter(|h| Some(h.host_trust_gen) == host_trust_gen)
    }

    fn alarm_in(&self, host_trust_gen: u64) -> Option<&FloorAlarm> {
        self.alarm
            .as_ref()
            .filter(|a| a.host_trust_gen == host_trust_gen)
    }
}

/// The floor on disk (`None`: never written); one that doesn't read is
/// `custody_state`, and custody stops.
fn load_floor(paths: &CredPaths) -> Result<Option<Floor>> {
    let raw = match std::fs::read(&paths.custody_floor) {
        Ok(raw) => raw,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(custody_floor_error(error)),
    };
    let floor: Floor = serde_json::from_slice(&raw).map_err(custody_floor_error)?;
    floor.check().map_err(custody_floor_error)?;
    Ok(Some(floor))
}

fn custody_floor_error(error: impl std::fmt::Display) -> anyhow::Error {
    Coded::error(
        CUSTODY_STATE,
        format!("cred/custody_floor doesn't read ({error})"),
    )
}

// --------------------------------------------------- reading and writing

/// Reads, changes and writes the custody state under `state.lock` (the
/// rest of cred/state.json as another writer left it), raising the floor
/// first, durably. Nothing is written when `change` fails.
fn update_state<T>(
    paths: &CredPaths,
    change: impl FnOnce(&mut CustodyState) -> Result<T>,
) -> Result<T> {
    TrustStore::update(&paths.trust, |store| {
        let mut state = CustodyState::of(store)?;
        let out = change(&mut state)?;
        state.check()?;
        let mut floor = load_floor(paths)?.unwrap_or(Floor {
            v: 1,
            ..Floor::default()
        });
        if floor.raise_to(&state) {
            crate::memory::crypto::write_private(
                &paths.custody_floor,
                &serde_json::to_vec(&floor)?,
            )?;
        }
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
    /// (the rotation driver, plan row 9).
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
    /// Every custodian at the committed head (one at least) is done:
    /// `custody_complete`.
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
    /// `open`, `frozen`, `held`, `replay` (an unfinished device-list write
    /// waits for the runtime's replay), `not_pinned`, `failed` or
    /// `not_verified`.
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_seq: Option<u64>,
    /// This host's generation at the head (none: not current there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_trust_gen: Option<u64>,
    /// This host was removed from the list at its head
    /// (`membership::host_removed_at`, the one predicate the runtime's
    /// route, its custody and `atem status` read).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub host_removed: bool,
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
    /// Why the custody state or its floor doesn't read (custody is stopped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rotation: Option<RotationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_complete: Option<HeldFile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kept_prev: Option<HeldFile>,
    /// The highest order: the state's, or the floor's when higher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest: Option<OrderWire>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alarm: Option<AlarmRecord>,
    /// The custody state is gone from cred/state.json while its floor of
    /// this host's generation remains (a rewrite by a build that dropped
    /// it), or a begin found it so and no rotation has completed since
    /// (`lost_at`).
    pub log_lost: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lost_at: Option<u64>,
    /// A plain `device_keys` file is on disk (deleted at the first completion).
    pub plain_keys: bool,
    /// An unlock since the last complete rotation, in this agent process
    /// (the agent's `handle` fills it in): the runtime's driver owes a
    /// rotation exactly while it is set (plan row 9's review, R48).
    #[serde(default)]
    pub unlock_owed: bool,
    /// Custody pending (Astation's answer on #234, 7777373284 item 7):
    /// this host's current key is no custody rotation's yet, or the plain
    /// `device_keys` is still on disk, so a copy of this disk opens without
    /// any custodian. True from `atem pair` until its first rotation
    /// completes; `atem status` says so (the runtime's line, plan row 9).
    pub pending: bool,
    /// This host was paired before custody ([`paired_before_custody`]: the
    /// custody plan's row 13): no copy is ever written and no unlock asked
    /// for; it pairs again (`atem status`: [`BEFORE_CUSTODY_LINE`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub before_custody: bool,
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

/// `atem status`'s `Custody:` value on a host paired before custody
/// ([`paired_before_custody`]; the custody plan's row 13, owner decision
/// 2026-12-16: no migration, every existing host pairs again with fresh
/// device keys, and `K` is granted again).
pub const BEFORE_CUSTODY_LINE: &str = "not set up on this host (paired before custody): let running work finish, then `atem unpair`, then `atem pair`";

/// The same, said alone: the runtime's start line and a refused unlock.
pub const BEFORE_CUSTODY_TEXT: &str = "custody: not set up on this host (paired before custody): let running work finish, then `atem unpair`, then `atem pair`";

/// Starts this device's custody state, as every pairing's verification does
/// at the pin since the cutover (an empty one; one already there, of an
/// earlier generation, is kept): its keys are custody's from the first
/// rotation on, and a host without it holding keys was paired before custody
/// ([`paired_before_custody`]).
pub fn start_state(trust: &mut TrustStore) {
    if trust.custody().is_none() {
        trust.set_custody(CustodyState::new().to_value());
    }
}

/// Whether this host was paired before custody (the custody plan's row
/// 13): it holds key files and a verified Astation's pins, and no custody
/// state at all (none in `cred/state.json`, no `cred/custody_floor`), which
/// every pairing since the cutover starts at its pin ([`start_state`]). Its
/// keys were never sealed to custodians, and v1's home may hold its storage
/// key: it must pair again (fresh device keys, `K` granted again). A store
/// that doesn't read counts as not.
pub fn paired_before_custody(paths: &CredPaths) -> bool {
    TrustStore::load_from(&paths.trust).is_ok_and(|trust| before_custody(paths, &trust))
}

fn before_custody(paths: &CredPaths, trust: &TrustStore) -> bool {
    trust.custody().is_none()
        && paths.custody_floor.symlink_metadata().is_err()
        && trust.verified_entries().next().is_some()
        && crate::memory::verification::has_device_keys(paths)
}

/// [`BEFORE_CUSTODY`]'s refusal, when this host was paired before custody.
pub(crate) fn refuse_before_custody(paths: &CredPaths) -> Result<()> {
    if paired_before_custody(paths) {
        return Err(Coded::error(BEFORE_CUSTODY, BEFORE_CUSTODY_TEXT));
    }
    Ok(())
}

fn locked<'a>(keys: Option<Keys<'a>>) -> Result<Keys<'a>> {
    keys.ok_or_else(Coded::locked)
}

pub(crate) fn pairing_of(paths: &CredPaths) -> PairingPaths {
    crate::paths::ProfilePaths::in_dir(paths.profile_dir()).pairing
}

/// The committed list as this device reads it, and its verified pins.
pub(crate) struct ListRead {
    pub(crate) list: Membership,
    /// Why it isn't reconciled (`frozen`, `held`), if it isn't.
    unreconciled: Option<(&'static str, String)>,
    /// The verified Astation entries that pinned this device in the list's
    /// account.
    pub(crate) pins: Vec<AstationTrust>,
}

/// The committed device list (`membership.json`, its freeze marker and
/// fault record; never the carriage or the intent: plan ruling O3), read
/// with the host's own reader (`Membership::from_stored`, the runtime's
/// decisions: O4), at its last committed head whatever its state, and why
/// it isn't reconciled; checked against the account this device was
/// verified in (cred/state.json). Its genesis is the one membership.json
/// carries, which the pin wrote and `from_stored` checks the chain from:
/// cred/state.json keeps no genesis of its own.
pub(crate) fn read_list(paths: &CredPaths, device_id: &str) -> Result<ListRead> {
    let (list, unreconciled) = committed_head(&pairing_of(paths))
        .map_err(|refused| Coded::error(LIST_UNAVAILABLE, refused.text))?;
    let trust = TrustStore::load_from(&paths.trust)?;
    let mine: Vec<&AstationTrust> = trust
        .verified_entries()
        .filter(|entry| entry.device_id == device_id)
        .collect();
    if mine.is_empty() {
        return Err(Coded::error(
            NOT_VERIFIED,
            format!("this device ({device_id}) isn't verified"),
        ));
    }
    let pins: Vec<AstationTrust> = mine
        .into_iter()
        .filter(|entry| entry.data_account == list.account_id())
        .cloned()
        .collect();
    if pins.is_empty() {
        return Err(Coded::error(
            NOT_VERIFIED,
            format!(
                "the device list is account {}'s, not this device's verified account",
                list.account_id()
            ),
        ));
    }
    Ok(ListRead {
        list,
        unreconciled: unreconciled.map(|r| (r.state, r.text)),
        pins,
    })
}

/// An unfinished device-list write (a carriage or an intent) is on disk:
/// the runtime replays it at its next start, and may hold the list in
/// memory meanwhile (review M9). Only its presence is looked at.
fn write_pending(paths: &CredPaths) -> bool {
    let pairing = pairing_of(paths);
    [&pairing.carriage, &pairing.intent]
        .into_iter()
        .any(|path| path.symlink_metadata().is_ok())
}

/// The list, reconciled: a frozen or held one, or one with a write pending,
/// seals nothing.
fn reconciled(paths: &CredPaths, device_id: &str) -> Result<ListRead> {
    let read = read_list(paths, device_id)?;
    if let Some((_, text)) = &read.unreconciled {
        return Err(Coded::error(
            LIST_NOT_RECONCILED,
            format!("{text}: no new custody copies until it is reconciled"),
        ));
    }
    if write_pending(paths) {
        return Err(Coded::error(
            LIST_NOT_RECONCILED,
            "an unfinished device-list write waits for the runtime's replay: no new custody copies until then",
        ));
    }
    Ok(read)
}

/// The keys the agent holds are this device's pinned keys: one verified
/// entry names the same device key, device signing key and unlock-auth
/// key. Otherwise refused, naming which of the first entry's differ: no
/// copy names an unlock-auth key no verified Astation pinned, nor does
/// `.next` hold a device key it didn't.
pub(crate) fn check_pins(pins: &[AstationTrust], keys: &Keys<'_>) -> Result<()> {
    let ours = [
        ("device_pub", STANDARD.encode(keys.device.device_pub())),
        (
            "device_sign_pub",
            STANDARD.encode(keys.device.device_sign_pub()),
        ),
        (
            "unlock_auth_pub",
            STANDARD.encode(keys.device.unlock_auth_pub()),
        ),
    ];
    let pinned = |entry: &AstationTrust| {
        [
            entry.device_pub.clone(),
            entry.device_sign_pub.clone(),
            entry.unlock_auth_pub.clone(),
        ]
    };
    if pins
        .iter()
        .any(|entry| pinned(entry).iter().zip(&ours).all(|(p, (_, o))| p == o))
    {
        return Ok(());
    }
    let differ: Vec<&str> = pins
        .first()
        .map(|entry| {
            pinned(entry)
                .iter()
                .zip(&ours)
                .filter(|(p, (_, o))| *p != o)
                .map(|(_, (name, _))| *name)
                .collect()
        })
        .unwrap_or_default();
    Err(Coded::error(
        KEYS_NOT_PINNED,
        format!(
            "the keys this agent holds aren't this device's pinned keys ({} differ); run `atem cred lock`, then `atem cred unlock`",
            differ.join(", ")
        ),
    ))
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

/// Which file carries a completion's key.
#[derive(Debug, PartialEq, Eq)]
enum Carried {
    /// `.next`: the promotion is still to do.
    Next,
    /// The current file: promoted.
    Current,
    /// Neither (absent, set aside, or carrying another kid): it can't
    /// finish.
    Neither,
}

/// The kid of the sealed file at `path`: `None` when absent; a file that
/// doesn't read (an I/O error, damage) is a refusal, `files_unreadable`,
/// never taken for an absent one.
fn file_kid(path: &std::path::Path) -> Result<Option<String>> {
    SealedDeviceKeys::load_from(path)
        .map(|file| file.map(|f| f.storage_kid))
        .map_err(|error| {
            Coded::error(
                FILES_UNREADABLE,
                format!(
                    "{} doesn't read ({error:#}); custody waits until it does",
                    path.display()
                ),
            )
        })
}

fn carried(paths: &CredPaths, kid: &str) -> Result<Carried> {
    Ok(
        if file_kid(&paths.device_keys_next)?.as_deref() == Some(kid) {
            Carried::Next
        } else if file_kid(&paths.device_keys_sealed)?.as_deref() == Some(kid) {
            Carried::Current
        } else {
            Carried::Neither
        },
    )
}

/// A completion recorded and unfinished, before a request that would write
/// or judge: refused while this agent's live rotation is the one completing
/// (`custody_complete` finishes it). With none live (an earlier agent
/// decided it, or this one was locked): finished here when the current file
/// already carries its key (what is left needs no key); abandoned when no
/// file carries it; else refused, and the agent's next start finishes it.
fn settle_completion(paths: &CredPaths, live: Option<&Live>) -> Result<()> {
    let state = load_state(paths)?;
    let Some(record) = state
        .rotation
        .as_ref()
        .filter(|r| r.phase == Phase::Completing)
    else {
        return Ok(());
    };
    if live.is_some_and(|l| l.storage_kid() == record.storage_kid) {
        return Err(Coded::error(
            ROTATION_RUNNING,
            format!(
                "the completion of custody epoch {} is unfinished; custody_complete finishes it",
                record.epoch
            ),
        ));
    }
    match carried(paths, &record.storage_kid)? {
        Carried::Current | Carried::Neither => finish(paths, record).map(|_| ()),
        Carried::Next => Err(Coded::error(
            ROTATION_RUNNING,
            format!(
                "the completion of custody epoch {} is unfinished; the cred agent's next start finishes it (`atem cred lock`, then `atem cred unlock`)",
                record.epoch
            ),
        )),
    }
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
pub(crate) fn move_file(from: &std::path::Path, to: &std::path::Path) -> Result<()> {
    promote_next(from, to)
}

/// Removes `path` (absent is fine) and syncs its directory.
pub(crate) fn remove_synced(path: &std::path::Path) -> Result<bool> {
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

/// `custody_begin`: a rotation (module docs).
pub fn begin(
    paths: &CredPaths,
    keys: Option<Keys<'_>>,
    live: &mut Option<Live>,
    created_at: u64,
    reason: Reason,
    supersede: bool,
) -> Result<Copies> {
    let keys = locked(keys)?;
    refuse_before_custody(paths)?;
    if keys.via_prev {
        return Err(Coded::error(
            VIA_PREV,
            "the keys were opened from device_keys.sealed.prev: no rotation until an unlock opens the current file",
        ));
    }
    if !reason.valid() {
        return Err(Coded::error(
            BAD_REQUEST,
            "reason must be 1 to 64 bytes of [a-z0-9_]",
        ));
    }
    if created_at > MAX_SAFE_INTEGER || created_at > now_ms().saturating_add(MAX_AHEAD_MS) {
        return Err(Coded::error(
            BAD_REQUEST,
            "created_at is beyond 2^53-1, or more than 30 days past this host's clock",
        ));
    }
    let read = reconciled(paths, keys.device_id)?;
    let list = &read.list;
    let generation = generation(list, keys.device_id)?;
    check_pins(&read.pins, &keys)?;
    if custodians(list).is_empty() {
        return Err(Coded::error(
            NO_CUSTODIAN,
            "no custodian at the committed head: nothing is written",
        ));
    }
    if let Some(running) = live.as_ref() {
        if running.base.host_trust_gen == generation {
            if !supersede {
                return Err(Coded::error(
                    ROTATION_RUNNING,
                    format!("custody epoch {} is running", running.base.epoch),
                ));
            }
            supersedable(paths, list, running)?;
        }
        // Its generation is no longer this host's, or the runtime asked to
        // supersede it (one that can't complete: plan row 9's R53 ruling):
        // abandoned (its .next is kept below, as any unfinished rotation's).
        *live = None;
    }
    let floor = load_floor(paths)?;
    settle_completion(paths, live.as_ref())?;
    let trust = TrustStore::load_from(&paths.trust)?;
    // Lost: no custody state, while the floor names this generation's
    // highest (a floor a reset left behind, of another generation, isn't).
    let lost = trust.custody().is_none()
        && floor
            .as_ref()
            .and_then(|f| f.highest_in(Some(generation)))
            .is_some();
    if lost {
        eprintln!(
            "cred agent: the custody log was lost (cred/state.json was rewritten without it); the next rotation draws past its floor"
        );
    }
    let state = CustodyState::of(&trust)?;
    let alarm = state
        .alarm_in(generation)
        .map(|a| a.code.clone())
        .or_else(|| {
            floor
                .as_ref()
                .and_then(|f| f.alarm_in(generation))
                .map(|a| a.code.clone())
        });
    if let Some(code) = alarm {
        return Err(Coded::error(
            CUSTODY_ALARM,
            format!(
                "custody alarm ({code}) in generation {generation}: no new copies; let running work finish, then `atem unpair` and `atem pair`"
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
    // Who holds which file's key now. Each file's record is the recorded
    // one under its kid: the last complete rotation, the kept `.prev`, or a
    // rotation recorded and not live (abandoned, or lost with its process),
    // which an unlock may have promoted to the current file or which was
    // moved to `.prev` below or before a crash.
    let record_file = state
        .rotation
        .as_ref()
        .filter(|r| r.phase == Phase::Running)
        .map(|r| state.file_of(r));
    let recorded: Vec<HeldFile> = [
        record_file.clone(),
        state.last_complete.clone(),
        state.kept_prev.clone(),
    ]
    .into_iter()
    .flatten()
    .collect();
    let under = |kid: Option<&str>| {
        recorded
            .iter()
            .find(|f| Some(f.storage_kid.as_str()) == kid)
            .cloned()
    };
    let floor_kid = floor
        .as_ref()
        .and_then(|f| f.rotation.as_ref())
        .map(|r| r.storage_kid.clone());
    let current_file = under(Some(keys.storage_kid));
    // An unfinished rotation's .next: some custodian's newest copy may name
    // its kid, so it is kept, as .prev (the older .prev goes).
    let next = SealedDeviceKeys::load_from(&paths.device_keys_next).map_err(|error| {
        Coded::error(
            FILES_UNREADABLE,
            format!("device_keys.sealed.next doesn't read ({error:#})"),
        )
    })?;
    let kept_prev = match next {
        Some(next) => {
            let recorded_next = record_file
                .clone()
                .filter(|f| f.storage_kid == next.storage_kid);
            let floored = floor_kid.as_deref() == Some(next.storage_kid.as_str());
            if (recorded_next.is_none() && !floored) || next.device_id != keys.device_id {
                return Err(Coded::error(
                    NEXT_IN_THE_WAY,
                    format!(
                        "device_keys.sealed.next (storage key {}) is left from a rotation custody didn't write (a build before unlock custody's): let running work finish, then `atem unpair`, then `atem pair`",
                        next.storage_kid
                    ),
                ));
            }
            let kept = recorded_next.unwrap_or_else(|| {
                // The state is lost: only the floor names it, and who holds
                // its key isn't known any more.
                let f = floor
                    .as_ref()
                    .and_then(|f| f.rotation.as_ref())
                    .expect("floored above");
                HeldFile {
                    host_trust_gen: f.host_trust_gen,
                    epoch: f.epoch,
                    storage_kid: f.storage_kid.clone(),
                    created_at: 0,
                    custodians: vec![],
                }
            });
            move_file(&paths.device_keys_next, &paths.device_keys_prev)?;
            crash_point("begin_after_move")?;
            Some(kept)
        }
        None => under(kid_of(&paths.device_keys_prev).as_deref())
            .filter(|f| f.storage_kid != keys.storage_kid),
    };
    let mut log = state.write_log()?;
    if let Some(highest) = floor.as_ref().and_then(|f| f.highest) {
        log.raise_highest(highest.order());
    }
    // Only this generation's current file's entries stay in the log.
    let kept = current_file
        .clone()
        .filter(|c| c.host_trust_gen == generation);
    let keep = |w: &atem_client::custody::Written| {
        kept.as_ref().is_some_and(|c| {
            w.host_trust_gen == c.host_trust_gen
                && w.epoch == c.epoch
                && w.storage_kid == c.storage_kid
        })
    };
    log.retain(keep);
    let Some(epoch) = log.next_epoch(generation, None) else {
        raise_alarm(paths, Alarm::EpochOverflow, generation)?;
        return Err(Coded::error(CUSTODY_ALARM, Alarm::EpochOverflow.why()));
    };
    let mut used = state.kids();
    used.extend(floor_kid.clone());
    used.extend(
        [&paths.device_keys_prev, &paths.device_keys_next]
            .into_iter()
            .filter_map(|p| kid_of(p)),
    );
    let storage_kid = trust
        .pick_storage_kid_avoiding(keys.storage_kid, &used, new_storage_kid)
        .ok_or_else(|| anyhow!("no free storage key id was drawn"))?;
    let key = new_storage_key();
    // The copies name the current file's kid only when it is a recorded
    // custody file (its custodians may hold its key); a host's first sealing,
    // after a fresh pairing, names none (owner decision 2026-12-16: custody
    // always starts from a fresh pairing's first rotation, so there is no
    // home-held legacy key to name).
    let held_outside = current_file.is_some();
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
    let sealed = seal_rotation(list, &rotation, &key)
        .map_err(|e| anyhow!("custody copies couldn't be sealed: {e}"))?;
    // Who may hold the current file's key is no custodian now: its .prev goes
    // once this rotation is complete.
    let drop_prev = current_file
        .as_ref()
        .is_some_and(|c| c.custodians.iter().any(|d| custodian(list, d).is_none()));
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
    // The floor, then the epoch, the kid and every copy's entry, durably,
    // before .next and before any put.
    update_state(paths, |state| {
        state.log.retain(|w| {
            kept.as_ref().is_some_and(|c| {
                w.host_trust_gen == c.host_trust_gen
                    && w.epoch == c.epoch
                    && w.storage_kid == c.storage_kid
            })
        });
        if let Some(highest) = floor.as_ref().and_then(|f| f.highest) {
            state.raise(Some(highest.order()));
        }
        state.log(sealed.iter().map(LogEntry::of))?;
        state.rotation = Some(record);
        state.last_complete = current_file;
        state.kept_prev = kept_prev;
        if state
            .alarm
            .as_ref()
            .is_some_and(|a| a.host_trust_gen < generation)
        {
            state.alarm = None;
        }
        if lost {
            state.lost_at = Some(now_ms());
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

/// Whether this generation's running rotation may be superseded (row 9's
/// re-review), refused otherwise, its live rotation kept:
/// - its completion decided (`completing`): it finishes, never superseded
///   (`rotation_running`; N3);
/// - the `.prev` it would drop is an abandoned rotation's, newer than the
///   last complete one, and a custodian that rotation was sealed for, still
///   at the committed head, isn't done in the running rotation: that
///   custodian's newest copy may be the only one it holds, and `.prev` its
///   only file (`prev_held`; N1). The first supersession after a
///   completion goes: its `.prev` is older than the current file.
fn supersedable(paths: &CredPaths, list: &Membership, running: &Live) -> Result<()> {
    let state = load_state(paths)?;
    if state
        .rotation
        .as_ref()
        .is_some_and(|r| r.storage_kid == running.base.storage_kid && r.phase == Phase::Completing)
    {
        return Err(Coded::error(
            ROTATION_RUNNING,
            format!(
                "custody epoch {}'s completion is decided: it finishes, never superseded",
                running.base.epoch
            ),
        ));
    }
    let Some(prev) = &state.kept_prev else {
        return Ok(());
    };
    let order = |h: u64, e: u64| Order {
        host_trust_gen: h,
        epoch: e,
    };
    let abandoned = state
        .last_complete
        .as_ref()
        .is_none_or(|c| order(prev.host_trust_gen, prev.epoch) > order(c.host_trust_gen, c.epoch));
    let waiting: Vec<&str> = prev
        .custodians
        .iter()
        .filter(|d| custodian(list, d).is_some() && !running.done(d))
        .map(String::as_str)
        .collect();
    if abandoned && !waiting.is_empty() {
        return Err(Coded::error(
            PREV_HELD,
            format!(
                "superseding custody epoch {} would delete device_keys.sealed.prev (epoch {}), whose key {} may hold: it waits until they are done in epoch {}",
                running.base.epoch,
                prev.epoch,
                waiting.join(", "),
                running.base.epoch
            ),
        ));
    }
    Ok(())
}

/// Records an alarm in `generation`, durably (the floor too).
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
    let keys = locked(keys)?;
    let running = running(live)?;
    let read = reconciled(paths, keys.device_id)?;
    let list = &read.list;
    if list.account_id() != running.base.account_id
        || list.genesis_hash() != running.base.genesis_hash
    {
        return Err(Coded::error(
            LIST_CHANGED,
            "the device list is another account's or genesis's than the running rotation's",
        ));
    }
    if generation(list, keys.device_id)? != running.base.host_trust_gen {
        return Err(Coded::error(
            HOST_NOT_CURRENT,
            "this host's generation moved since the rotation began",
        ));
    }
    check_pins(&read.pins, &keys)?;
    settle_completion(paths, Some(&*running))?;
    let custodian = custodian(list, device_id).ok_or_else(|| {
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
    let read = read_list(paths, keys.device_id)?;
    let list = &read.list;
    settle_completion(paths, Some(&*running))?;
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
    let action = read_answer(outcome, stored.map(str::as_bytes), &put, &log, &held, list);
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
            let at_head = custodians(list);
            reply.complete = read.unreconciled.is_none()
                && list.host(keys.device_id).map(|h| h.host_trust_gen) == Some(generation)
                && !at_head.is_empty()
                && at_head.iter().all(|c| running.done(&c.device_id));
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
    let read = read_list(paths, keys.device_id)?;
    let list = &read.list;
    let at_head: Vec<String> = custodians(list).into_iter().map(|c| c.device_id).collect();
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
        .filter(|d| custodian(list, d).is_none())
        .cloned()
        .collect();
    // The decision, once: a retry after a failed step only finishes it.
    if record.phase == Phase::Running {
        if let Some((_, text)) = &read.unreconciled {
            return Err(Coded::error(
                LIST_NOT_RECONCILED,
                format!("{text}: the rotation completes once it is reconciled"),
            ));
        }
        if generation(list, keys.device_id)? != record.host_trust_gen {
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
        // Never a decision no file can carry out: a .next gone (deleted, set
        // aside) or carrying another kid abandons the rotation instead; one
        // that doesn't read is refused, the rotation kept (an I/O error
        // undoes nothing every custodian already holds).
        let next = SealedDeviceKeys::load_from(&paths.device_keys_next).map_err(|error| {
            Coded::error(
                FILES_UNREADABLE,
                format!(
                    "device_keys.sealed.next doesn't read ({error:#}); the completion waits until it does"
                ),
            )
        })?;
        if !next
            .is_some_and(|n| n.storage_kid == record.storage_kid && n.device_id == keys.device_id)
        {
            *live = None;
            return Err(Coded::error(
                FILES_CHANGED,
                format!(
                    "device_keys.sealed.next doesn't carry custody epoch {}'s key ({}): the rotation is abandoned; begin another",
                    record.epoch, record.storage_kid
                ),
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
    let Some(finished) = finish(paths, &record)? else {
        *live = None;
        return Err(Coded::error(
            FILES_CHANGED,
            format!(
                "no file carries custody epoch {}'s key ({}): the rotation is abandoned; begin another",
                record.epoch, record.storage_kid
            ),
        ));
    };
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
/// (the last complete rotation, the `.prev` kept and who holds it, the log
/// pruned). `None` when no file carries its key: the rotation is abandoned
/// (back to `running`, with a log line), never retried for good.
fn finish(paths: &CredPaths, record: &RotationRecord) -> Result<Option<Finished>> {
    let kid = record.storage_kid.as_str();
    match carried(paths, kid)? {
        Carried::Next => {
            if paths.device_keys_sealed.exists() {
                move_file(&paths.device_keys_sealed, &paths.device_keys_prev)?;
            }
            crash_point("complete_after_prev_rename")?;
            move_file(&paths.device_keys_next, &paths.device_keys_sealed)?;
        }
        Carried::Current => {}
        Carried::Neither => {
            eprintln!(
                "cred agent: no file carries custody epoch {}'s key ({kid}); its completion is abandoned",
                record.epoch
            );
            update_state(paths, |state| {
                if let Some(r) = state
                    .rotation
                    .as_mut()
                    .filter(|r| r.storage_kid == record.storage_kid)
                {
                    r.phase = Phase::Running;
                }
                Ok(())
            })?;
            return Ok(None);
        }
    }
    crash_point("complete_after_promote")?;
    let mut finished = Finished::default();
    if record.drop_prev && kid_of(&paths.device_keys_prev).as_deref() != Some(kid) {
        finished.prev_deleted = remove_synced(&paths.device_keys_prev)?;
    }
    finished.plain_deleted = remove_synced(&paths.device_keys)?;
    crash_point("complete_after_files")?;
    let prev_kid = kid_of(&paths.device_keys_prev);
    update_state(paths, |state| {
        let ours = state
            .rotation
            .as_ref()
            .is_some_and(|r| r.storage_kid == record.storage_kid && r.phase == Phase::Completing);
        if ours {
            let file = state.file_of(record);
            // The current file it replaced is `.prev` now, unless it went:
            // who holds its key, as recorded.
            let kept = state.file_under(prev_kid.as_deref());
            state.last_complete = Some(file);
            state.kept_prev = kept;
            state.rotation = None;
            // A complete rotation rebuilt what a loss took: the report ends.
            state.lost_at = None;
            state
                .log
                .retain(|w| w.order() == record.order() && w.storage_kid == record.storage_kid);
        }
        Ok(())
    })?;
    Ok(Some(finished))
}

/// At the agent's start, before anything else reads the key files: a
/// completion decided and not finished (a crash) is rolled forward, or
/// abandoned when no file carries its key. `true` when there was one.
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

/// Whether a completion is recorded and unfinished (the agent's start then
/// leaves the plain-file migration alone: it would re-seal over the
/// custodians' file).
pub fn completion_pending(paths: &CredPaths) -> bool {
    load_state(paths)
        .is_ok_and(|state| state.rotation.is_some_and(|r| r.phase == Phase::Completing))
}

/// Every storage kid custody's records name, read once (the state's
/// rotation, current and kept files and log, the floor's rotation and
/// current file), for a fresh kid to avoid (the custody plan's row 12, the
/// review's I2: a sealing whose kid an older generation's record names
/// would be read as that record's file). A state or floor that doesn't
/// read names nothing: there is nothing to avoid in it, and custody stops
/// on it anyway.
pub fn recorded_kids(paths: &CredPaths) -> BTreeSet<String> {
    let mut kids = load_state(paths).map(|s| s.kids()).unwrap_or_default();
    if let Ok(Some(floor)) = load_floor(paths) {
        kids.extend(
            [floor.rotation, floor.current]
                .into_iter()
                .flatten()
                .map(|r| r.storage_kid),
        );
    }
    kids
}

/// Whether custody's records name `storage_kid` (the state's rotation,
/// current and kept files or log, or the floor's rotation), reading a
/// state or floor that doesn't read as naming nothing, for a decision where
/// "recorded" is the bolder answer (an unlock swapping a `.prev` in over
/// the current file).
pub fn records_kid(paths: &CredPaths, storage_kid: &str) -> bool {
    let floor = load_floor(paths).ok().flatten();
    let in_floor = floor
        .and_then(|f| f.rotation)
        .is_some_and(|r| r.storage_kid == storage_kid);
    in_floor
        || load_state(paths)
            .ok()
            .is_some_and(|state| state.kids().contains(storage_kid))
}

/// The list's state as `custody_status` shows it.
fn list_status(paths: &CredPaths, device_id: Option<&str>) -> ListStatus {
    let empty = |state: &str, text: String| ListStatus {
        state: state.into(),
        head_seq: None,
        host_trust_gen: None,
        host_removed: false,
        custodians: vec![],
        text: Some(text),
    };
    let Some(device_id) = device_id else {
        return empty("not_verified", "this device isn't verified".into());
    };
    if let Err(refused) = committed_head(&pairing_of(paths)) {
        return empty(refused.state, refused.text);
    }
    match read_list(paths, device_id) {
        Ok(read) => {
            let pending = write_pending(paths);
            let (state, text) = match (&read.unreconciled, pending) {
                (Some((state, text)), _) => (*state, Some(text.clone())),
                (None, true) => (
                    "replay",
                    Some("an unfinished device-list write waits for the runtime's replay".into()),
                ),
                (None, false) => ("open", None),
            };
            ListStatus {
                state: state.into(),
                head_seq: Some(read.list.head().seq),
                host_trust_gen: read.list.host(device_id).map(|h| h.host_trust_gen),
                // This device, as the ceremony that pinned the list verified
                // it (the pin's host).
                host_removed: crate::session_protocol::membership::host_removed_at(
                    &read.list, device_id,
                )
                .is_some(),
                custodians: custodians(&read.list)
                    .into_iter()
                    .map(|c| c.device_id)
                    .collect(),
                text,
            }
        }
        Err(error) => {
            let state = match error.downcast_ref::<Coded>() {
                Some(c) if c.code == NOT_VERIFIED => "not_verified",
                _ => "failed",
            };
            empty(state, format!("{error:#}"))
        }
    }
}

/// `custody_status`: what the runtime and `atem status` need, read only.
pub fn status(paths: &CredPaths, keys: Option<Keys<'_>>, live: Option<&Live>) -> Result<Status> {
    let trust = TrustStore::load_from(&paths.trust)?;
    // This device: the unlocked one's, else the one it was verified as.
    let device_id = keys
        .as_ref()
        .map(|k| k.device_id.to_string())
        .or_else(|| trust.verified_entries().map(|e| e.device_id.clone()).next());
    let list = list_status(paths, device_id.as_deref());
    let (floor, floor_error) = match load_floor(paths) {
        Ok(floor) => (floor, None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    let (state, state_error) = match CustodyState::of(&trust) {
        Ok(state) => (state, floor_error),
        Err(error) => (CustodyState::new(), Some(format!("{error:#}"))),
    };
    // The floor counts only in this host's current generation (a reset may
    // leave an older one behind).
    let floor_highest = floor
        .as_ref()
        .and_then(|f| f.highest_in(list.host_trust_gen));
    let log_lost =
        (trust.custody().is_none() && floor_highest.is_some()) || state.lost_at.is_some();
    let highest = match (state.highest, floor_highest) {
        (Some(s), Some(f)) => Some(if f.order() > s.order() { f } else { s }),
        (s, f) => s.or(f),
    };
    let rotation = state.rotation.clone().map(|record| {
        let live =
            live.filter(|l| l.storage_kid() == record.storage_kid && l.order() == record.order());
        RotationStatus {
            live: live.is_some(),
            sealed: live.map_or_else(
                || state.file_of(&record).custodians,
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
    // The current file: the key the agent holds, else the file's header.
    let current = keys
        .as_ref()
        .map(|k| k.storage_kid.to_string())
        .or_else(|| kid_of(&paths.device_keys_sealed));
    let custody_kids: BTreeSet<String> = state
        .last_complete
        .iter()
        .chain(state.kept_prev.iter())
        .map(|f| f.storage_kid.clone())
        .chain(state.rotation.iter().map(|r| r.storage_kid.clone()))
        .chain(floor.iter().flat_map(|f| {
            [&f.rotation, &f.current]
                .into_iter()
                .flatten()
                .map(|r| r.storage_kid.clone())
        }))
        .collect();
    let plain_keys = paths.device_keys.exists();
    let pending = plain_keys || !current.is_some_and(|kid| custody_kids.contains(&kid));
    let before_custody = before_custody(paths, &trust);
    Ok(Status {
        unlocked: keys.is_some(),
        via_prev: keys.as_ref().is_some_and(|k| k.via_prev),
        list,
        state_error,
        rotation,
        last_complete: state.last_complete,
        kept_prev: state.kept_prev,
        highest,
        alarm: state.alarm,
        log_lost,
        lost_at: state.lost_at,
        plain_keys,
        pending,
        unlock_owed: false,
        before_custody,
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

/// The floor on disk (tests).
#[cfg(test)]
pub(crate) fn floor_of(paths: &CredPaths) -> Option<Floor> {
    load_floor(paths).unwrap()
}
