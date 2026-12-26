//! The membership log (§R9.2–§R9.5) as one object. The app stores its
//! durable snapshot (`stored_json()`: the entries, the recovery records with
//! their wait clocks and decisions, evidence and a freeze; the same form
//! the host keeps in `membership.json`) after every change, and rebuilds the
//! object with `from_stored` at start, against the anchors it holds. `verify`
//! from the entries alone starts every pending wait again and loses where
//! wait-ended decisions took effect.
//!
//! Mutating calls (`extend`, `advance`, a publisher's reply) change the
//! object in place, so every holder sees the new state; `snapshot` copies.
//!
//! **The hold at an unknown action** (designs/projects.md §8). An entry
//! whose action this verifier doesn't know, signed by a native manager in
//! effect and chained to the head, holds the list: `verify` and `extend`
//! keep the entries before it and nothing from it on, `evaluate` and
//! `extend` report it as `CarriageStop::UnknownAction`, and
//! `unknown_action()` names it for as long as the head stays where it is.
//! While a log is held its app commits nothing more, signs no entry, opens
//! no channel to a host and tells its user to update the app. A Station
//! stores no entry it holds at. Only a build that knows the action reads
//! on; the snapshot (`stored_json`) is the list before the entry, so
//! nothing is lost by keeping it.
use std::sync::{Arc, Mutex, MutexGuard};

use atem_client::SignedObject;
use atem_client::canonical::{Numbers, StrictValue, parse_strict};
use atem_client::channel::HeadRelation;
use atem_client::encoding::Hash32;
use atem_client::membership::{
    Action, CapacityLevel, ChangeAdvisory, ChangeRefusal, Conflict, Effect, Entry, Evaluation,
    Head, HostNow, Invalid, Machine, Member, MemberKind, MemberStatus, Membership, Stop,
    UnknownAction, UnknownEntry,
};
use atem_client::signed::MAX_OBJECT_BYTES;

use crate::encoding::{MAX_SAFE, canonical, canonical_lossy, hash_of, safe_int, signed, strict};
use crate::error::{AtemError, Result};
use crate::types::{
    CapacityInfo, CapacityLevelKind, CarriageResult, CarriageStop, ChangeAdvisoryInfo,
    ChangeRefusalInfo, ChangeReviewInfo, FreezeInfo, HeadRelationKind, HostClock, HostInfo,
    KBackupInfo, LogHead, MachineInfo, MemberInfo, MemberStatusKind, MembershipEffect,
    PendingRecoveryInfo, UnknownActionInfo, VerifierInventory,
};

/// Largest durable snapshot `MembershipLog::from_stored` reads: the host's
/// own bound on `membership.json` (`src/session_protocol/membership/store.rs`
/// `MAX_FILE`, 16 MiB: a full log of 1024 entries with bodies ≤ 4 KiB, plus
/// recovery records and evidence). Checked before parsing.
pub const MAX_STORED_JSON: usize = 16 << 20;

/// The snapshot format `stored_json` writes (`"v"`). A later binding reads
/// every earlier version (migrating it) and refuses only versions newer
/// than its own (`Stored{unsupported_version}`).
pub const STORED_VERSION: u64 = 1;

/// The device check's requirement of one unsigned membership-entry body
/// (designs/projects.md §9; `atem_client::membership::required_version`).
/// `body_json` is the body's JSON text (not the `{body, sig}` object).
/// `None` for an entry that doesn't wait for the check, else the action
/// and the first verifier version that accepts the entry: 3 for
/// `project_set`, `project_remove` and a service `add` or `set_roles`
/// whose scope carries `launch`, `message` or `notify`.
///
/// A body that doesn't parse as an entry throws `AtemError::Membership{code:
/// "membership_invalid", detail, index: None}`, `detail` the verifier's code
/// for that shape (`malformed`, `too_large`, `unknown_field`,
/// `array_not_canonical`, `wrong_alg`, `bad_scope`, `bad_project`, …). An
/// action this build doesn't know is `malformed`, like any malformed field:
/// to tell it from a damaged body, compare the body's `action` with
/// `verifier_inventory()`'s `actions`. This checks no signature or chain
/// and authenticates no verifier: it never authorizes a signature alone.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn membership_required_version(
    body_json: String,
) -> Result<Option<crate::types::VerifierRequirement>> {
    Ok(
        atem_client::membership::required_version(body_json.as_bytes())?.map(|requirement| {
            crate::types::VerifierRequirement {
                action: requirement.action.into(),
                minimum_version: requirement.minimum_version,
            }
        }),
    )
}

impl HostClock {
    /// The reading as the core takes it. Both times are milliseconds and at
    /// most 2^53 − 1 (the JSON integer domain the durable snapshot is
    /// written in): anything above, e.g. nanoseconds passed by mistake, is
    /// refused here rather than making the log unexportable later.
    pub(crate) fn host_now(&self) -> Result<HostNow> {
        if self.wall_ms > MAX_SAFE || self.mono_ms > MAX_SAFE {
            return Err(AtemError::malformed(
                "a HostClock time is milliseconds, at most 2^53 - 1",
            ));
        }
        Ok(HostNow {
            wall_ms: self.wall_ms,
            mono_ms: self.mono_ms,
            boot_id: self.boot_id.clone(),
        })
    }
}

impl From<Head> for LogHead {
    fn from(h: Head) -> Self {
        LogHead {
            seq: h.seq,
            hash: h.hash.to_hex(),
        }
    }
}

impl LogHead {
    pub(crate) fn to_head(&self) -> Result<Head> {
        if self.seq == 0 {
            return Err(AtemError::malformed("a head's seq is at least 1"));
        }
        Ok(Head {
            seq: self.seq,
            hash: hash_of(&self.hash)?,
        })
    }
}

pub(crate) fn entries_of(json: &[String]) -> Result<Vec<Entry>> {
    json.iter()
        .enumerate()
        .map(|(i, text)| {
            let object = signed(text).map_err(|e| match e {
                AtemError::Invalid { code, detail } => AtemError::Membership {
                    code,
                    detail,
                    index: Some(i as u64),
                },
                other => other,
            })?;
            Entry::parse(object).map_err(|reason| AtemError::membership(&reason, Some(i)))
        })
        .collect()
}

pub(crate) fn objects_of(json: &[String]) -> Result<Vec<SignedObject>> {
    json.iter().map(|t| signed(t)).collect()
}

/// Entries as received, for the verifier's own reader. Each is strict JSON
/// and a signed object, as `objects_of` requires, except one that names an
/// action this verifier doesn't know: of that entry the verifier reads the
/// common fields only (designs/projects.md §8), so its other fields are
/// left to it, and it holds the list or is refused where it stands.
pub(crate) fn carried_of(json: &[String]) -> Result<Vec<StrictValue>> {
    json.iter().map(|text| carried(text)).collect()
}

fn carried(text: &str) -> Result<StrictValue> {
    let value =
        StrictValue::parse(text.as_bytes(), MAX_OBJECT_BYTES).map_err(atem_client::Error::from)?;
    if UnknownEntry::from_strict(&value).is_none() {
        SignedObject::from_strict(&value)?;
    }
    Ok(value)
}

fn unknown_info(unknown: &UnknownAction) -> UnknownActionInfo {
    UnknownActionInfo {
        seq: unknown.seq,
        action: unknown.action.clone(),
    }
}

fn machine_info(machine: &Machine) -> MachineInfo {
    let (key, value) = match machine {
        Machine::SecureEnclave { key } | Machine::Tpm2 { key } => (Some(key.into()), None),
        Machine::Fingerprint { value } => (None, Some(value.to_hex())),
    };
    MachineInfo {
        kind: machine.kind().into(),
        key,
        value,
    }
}

pub(crate) fn object_json(object: &SignedObject) -> String {
    canonical_lossy(&object.to_json())
}

fn member_info(member: &Member, status: MemberStatus) -> MemberInfo {
    let (kind, roles, enc_key, scope_json, expires_at) = match &member.kind {
        MemberKind::Native { enc_key, roles } => (
            "native",
            roles.iter().map(|r| r.as_str().to_owned()).collect(),
            Some(enc_key.into()),
            None,
            None,
        ),
        MemberKind::Service { scope, expires_at } => (
            "service",
            vec!["service".to_owned()],
            None,
            Some(canonical_lossy(&scope.to_json())),
            Some(*expires_at),
        ),
    };
    let (status, pending_entry_hash) = match status {
        MemberStatus::Active => (MemberStatusKind::Active, None),
        MemberStatus::Pending { entry_hash } => {
            (MemberStatusKind::Pending, Some(entry_hash.to_hex()))
        }
        MemberStatus::Cancelled => (MemberStatusKind::Cancelled, None),
        MemberStatus::Removed => (MemberStatusKind::Removed, None),
    };
    MemberInfo {
        device_id: member.device_id.clone(),
        kind: kind.into(),
        roles,
        status,
        pending_entry_hash,
        auth_key: (&member.auth_key).into(),
        enc_key,
        scope_json,
        expires_at,
        member_json: canonical_lossy(&member.to_json()),
    }
}

/// `check_change`'s refusal as the bindings name it.
fn refusal_info(refusal: ChangeRefusal) -> ChangeRefusalInfo {
    match refusal {
        ChangeRefusal::LogFull => ChangeRefusalInfo::LogFull,
        ChangeRefusal::MembersFull => ChangeRefusalInfo::MembersFull,
        ChangeRefusal::HostsFull => ChangeRefusalInfo::HostsFull,
        ChangeRefusal::ServiceChangeTooSoon {
            last_signed_at,
            retry_at,
        } => ChangeRefusalInfo::ServiceChangeTooSoon {
            last_signed_at,
            retry_at,
        },
        ChangeRefusal::ProjectsFull => ChangeRefusalInfo::ProjectsFull,
        ChangeRefusal::EncKeyReused => ChangeRefusalInfo::EncKeyReused,
        ChangeRefusal::KBackupDropsKid { kid } => ChangeRefusalInfo::KBackupDropsKid { kid },
        ChangeRefusal::KBackupOlderKidFirst { kid } => {
            ChangeRefusalInfo::KBackupOlderKidFirst { kid }
        }
        ChangeRefusal::KBackupPruneNotTrailing { kid } => {
            ChangeRefusalInfo::KBackupPruneNotTrailing { kid }
        }
        ChangeRefusal::KBackupOutOfOrder { kid } => ChangeRefusalInfo::KBackupOutOfOrder { kid },
    }
}

fn level_kind(level: CapacityLevel) -> CapacityLevelKind {
    match level {
        CapacityLevel::Ok => CapacityLevelKind::Ok,
        CapacityLevel::NearlyFull => CapacityLevelKind::NearlyFull,
        CapacityLevel::Full => CapacityLevelKind::Full,
    }
}

pub(crate) fn effect_info(effect: &Effect) -> MembershipEffect {
    match effect {
        Effect::Appended(h) => MembershipEffect::Appended { head: (*h).into() },
        Effect::MemberAdded { device_id } => MembershipEffect::MemberAdded {
            device_id: device_id.clone(),
        },
        Effect::MemberRemoved { device_id } => MembershipEffect::MemberRemoved {
            device_id: device_id.clone(),
        },
        Effect::RolesChanged { device_id } => MembershipEffect::RolesChanged {
            device_id: device_id.clone(),
        },
        Effect::HostKeyChanged { host_id } => MembershipEffect::HostKeyChanged {
            host_id: host_id.clone(),
        },
        Effect::HostRemoved { host_id } => MembershipEffect::HostRemoved {
            host_id: host_id.clone(),
        },
        Effect::RecoveryPending { entry_hash } => MembershipEffect::RecoveryPending {
            entry_hash: entry_hash.to_hex(),
        },
        Effect::RecoveryActive { entry_hash, reason } => MembershipEffect::RecoveryActive {
            entry_hash: entry_hash.to_hex(),
            reason: reason.as_str().into(),
        },
        Effect::RecoveryCancelled { entry_hash, reason } => MembershipEffect::RecoveryCancelled {
            entry_hash: entry_hash.to_hex(),
            reason: reason.as_str().into(),
        },
        Effect::RecoveryKeyReplaced => MembershipEffect::RecoveryKeyReplaced,
        Effect::KBackupRecorded { blob_version } => MembershipEffect::KBackupRecorded {
            blob_version: *blob_version,
        },
        Effect::ProjectSet { project_id } => MembershipEffect::ProjectSet {
            project_id: project_id.clone(),
        },
        Effect::ProjectRemoved { project_id } => MembershipEffect::ProjectRemoved {
            project_id: project_id.clone(),
        },
        Effect::HostEncKeySet {
            host_id,
            retire_previous,
        } => MembershipEffect::HostEncKeySet {
            host_id: host_id.clone(),
            retire_previous: *retire_previous,
        },
        Effect::VetoReplaced(h) => MembershipEffect::VetoReplaced { head: (*h).into() },
        Effect::Evidence(reason) => MembershipEffect::Evidence {
            reason: reason.as_str().into(),
        },
        Effect::Frozen => MembershipEffect::Frozen,
    }
}

pub(crate) fn stop_info(stop: &Stop) -> CarriageStop {
    match stop {
        Stop::Frozen => CarriageStop::Frozen,
        Stop::Invalid { index, reason } => CarriageStop::Invalid {
            index: *index as u64,
            code: reason.code().into(),
        },
        Stop::NeedBefore { index, seq } => CarriageStop::NeedBefore {
            index: *index as u64,
            seq: *seq,
        },
        Stop::Deferred { index, on } => CarriageStop::Deferred {
            index: *index as u64,
            on: on.to_hex(),
        },
        Stop::Conflict { index, outcome } => CarriageStop::Conflict {
            index: *index as u64,
            outcome: match outcome {
                Conflict::Freeze => "freeze".into(),
                Conflict::Ignored(reason) => format!("ignored:{}", reason.as_str()),
                Conflict::ReplacedVeto => "replaced_veto".into(),
            },
        },
        Stop::UnknownAction { index, unknown } => CarriageStop::UnknownAction {
            index: *index as u64,
            seq: unknown.seq,
            action: unknown.action.clone(),
        },
    }
}

/// The entry `stop` holds the list at, if it is a hold.
fn held_at(stop: Option<&Stop>) -> Option<UnknownAction> {
    match stop {
        Some(Stop::UnknownAction { unknown, .. }) => Some(unknown.clone()),
        _ => None,
    }
}

fn carriage_result(eval: &Evaluation, committed: bool) -> CarriageResult {
    CarriageResult {
        appended: eval.appended as u64,
        head: eval.next.head().into(),
        stop: eval.stop.as_ref().map(stop_info),
        effects: eval.effects.iter().map(effect_info).collect(),
        committed,
    }
}

/// A structural check of an unsigned body with the verifier's own parser
/// (`atem_client::membership::check_body`; the signature is checked
/// against the chain later): so the owner is only asked to confirm a body
/// the verifier would accept.
pub(crate) fn structural_entry(body: &serde_json::Value) -> std::result::Result<Entry, Invalid> {
    atem_client::membership::check_body(body)
}

/// A verified membership log.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct MembershipLog {
    inner: Mutex<Membership>,
    /// The entry the last `verify` or `extend` found the list held at.
    held: Mutex<Option<UnknownAction>>,
}

impl MembershipLog {
    pub(crate) fn wrap(log: Membership) -> Arc<Self> {
        Self::wrap_held(log, None)
    }

    fn wrap_held(log: Membership, held: Option<UnknownAction>) -> Arc<Self> {
        Arc::new(MembershipLog {
            inner: Mutex::new(log),
            held: Mutex::new(held),
        })
    }

    fn held(&self) -> MutexGuard<'_, Option<UnknownAction>> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Membership> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The member object of `member_json`, checked by the verifier's own
    /// schema (wrapped in an `add` after this log's head).
    pub(crate) fn parse_member(&self, member_json: &str) -> Result<Member> {
        let member = strict(member_json)?;
        let mut body = self.draft_value("member-check", 0, &member_action(member))?;
        body["signer"] = serde_json::json!("member-check");
        match structural_entry(&body)?.action {
            Action::Add { member } => Ok(member),
            _ => Err(AtemError::malformed("member")),
        }
    }

    fn draft_value(
        &self,
        signer: &str,
        signed_at: u64,
        action: &serde_json::Value,
    ) -> Result<serde_json::Value> {
        let fields = action
            .as_object()
            .ok_or(AtemError::malformed("the action is a JSON object"))?;
        if !fields.get("action").is_some_and(|a| a.is_string()) {
            return Err(AtemError::malformed("the action names its `action`"));
        }
        // The common fields come from the crate's own drafter.
        let mut body = self.lock().draft(
            signer,
            signed_at,
            &Action::Remove {
                device_id: String::new(),
            },
        );
        let object = body.as_object_mut().expect("a draft is an object");
        object.remove("device_id");
        for (k, v) in fields {
            if matches!(
                k.as_str(),
                "type"
                    | "v"
                    | "account_id"
                    | "genesis_hash"
                    | "seq"
                    | "prev_hash"
                    | "signer"
                    | "signed_at"
            ) {
                return Err(AtemError::malformed("the action can't set common fields"));
            }
            object.insert(k.clone(), v.clone());
        }
        Ok(body)
    }
}

fn member_action(member: serde_json::Value) -> serde_json::Value {
    serde_json::json!({"action": "add", "member": member})
}

/// This binding's device-list verifier (session-v1 R9.2 "How a verifier
/// reports itself"; Atem's proposal, for Astation's agreement): its
/// version and the actions `MembershipLog` accepts. A strict
/// verifier refuses a chain at an entry of any other action, so a signer
/// counts this app's verifier among the account's before it signs a newer
/// action.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verifier_inventory() -> VerifierInventory {
    (&atem_client::membership::VerifierInventory::ours()).into()
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl MembershipLog {
    /// Verifies a whole chain from its genesis (`genesis_hash` the anchor
    /// the app holds: the kit's or the pairing's). Entries after one that
    /// depends on a still-pending entry are left out (compare `head()`
    /// with what was passed), and so is everything from an entry that
    /// holds the list on (`unknown_action()` names it; see the module
    /// docs).
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn verify(
        account_id: String,
        genesis_hash: String,
        entries: Vec<String>,
        now: HostClock,
    ) -> Result<Arc<Self>> {
        let carried = entries
            .iter()
            .enumerate()
            .map(|(i, text)| {
                carried(text).map_err(|e| match e {
                    AtemError::Invalid { code, detail } => AtemError::Membership {
                        code,
                        detail,
                        index: Some(i as u64),
                    },
                    other => other,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        let verified = Membership::verify_chain_values(
            &account_id,
            &hash_of(&genesis_hash)?,
            &carried,
            &now.host_now()?,
        )
        .map_err(|e| AtemError::membership(&e.reason, Some(e.index)))?;
        let held = verified.unknown_action.map(|(_, unknown)| unknown);
        Ok(Self::wrap_held(verified.membership, held))
    }

    /// Rebuilds a log from its durable snapshot (`stored_json()`), checked
    /// against the anchors the app holds (`account_id`, and `genesis_hash`
    /// from the pairing or the kit), never against the snapshot's own: the
    /// shared verifier replays the chain with the recorded decisions at
    /// their positions, checks one recovery record per pending-type entry,
    /// the head, recovery keys and a freeze (`Membership::from_stored_client`:
    /// the host's checks on `membership.json`, plus the restore-only
    /// `host_confirmed` decision a kit restore records). The snapshot must
    /// be exactly what `stored_json()` writes for its version `v`: any other
    /// field, a missing record or a changed value is refused. Errors:
    /// `Stored{code}` (`too_large`, `malformed`, `unsupported_version`,
    /// `account_mismatch`, `genesis_mismatch`, `stored_invalid`); a
    /// malformed anchor or clock is `Invalid`.
    ///
    /// `now` is this run's first reading of the verifier clock, taken as the
    /// host takes one at start: on the same boot every wait goes on from
    /// first sight, on another boot from the time last persisted (time
    /// while the machine was off, or not persisted, never counts). Nothing
    /// in the snapshot, `signed_at` or any relay time counts as time
    /// waited. Export once right after loading. Restoring grants nothing:
    /// it is a verified log, like `verify`'s.
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn from_stored(
        account_id: String,
        genesis_hash: String,
        stored_json: String,
        now: HostClock,
    ) -> Result<Arc<Self>> {
        let genesis = hash_of(&genesis_hash)?;
        let now = now.host_now()?;
        if stored_json.len() > MAX_STORED_JSON {
            return Err(AtemError::stored(
                "too_large",
                format!("a snapshot is at most {MAX_STORED_JSON} bytes"),
            ));
        }
        let mut value = parse_strict(
            stored_json.as_bytes(),
            MAX_STORED_JSON,
            Numbers::IntegersOnly,
        )
        .map_err(|e| AtemError::stored("malformed", format!("not strict JSON: {e:?}")))?;
        let object = value
            .as_object_mut()
            .ok_or_else(|| AtemError::stored("malformed", "not an object"))?;
        // The version first: a later format is never read as this one.
        match object.remove("v").map(|v| v.as_u64()) {
            None => return Err(AtemError::stored("malformed", "no snapshot version `v`")),
            Some(Some(STORED_VERSION)) => {}
            Some(_) => {
                return Err(AtemError::stored(
                    "unsupported_version",
                    format!("this binding reads snapshot version {STORED_VERSION}"),
                ));
            }
        }
        match object.get("account_id").and_then(|v| v.as_str()) {
            None => return Err(AtemError::stored("malformed", "account_id")),
            Some(a) if a != account_id => {
                return Err(AtemError::stored(
                    "account_mismatch",
                    "the snapshot is of another account",
                ));
            }
            Some(_) => {}
        }
        match object
            .get("genesis_hash")
            .and_then(|v| v.as_str())
            .and_then(|h| Hash32::from_hex(h).ok())
        {
            None => return Err(AtemError::stored("malformed", "genesis_hash")),
            Some(h) if h != genesis => {
                return Err(AtemError::stored(
                    "genesis_mismatch",
                    "the snapshot is of another genesis",
                ));
            }
            Some(_) => {}
        }
        let mut log = Membership::from_stored_client(&account_id, &genesis, &value)
            .map_err(|e| AtemError::stored("stored_invalid", e.0))?;
        // Exactly the export: a field `to_stored` doesn't write (which
        // `from_stored` would ignore, as it ignores the host's own) or any
        // other spelling of the state is refused.
        let exact = match (canonical(&log.to_stored()), canonical(&value)) {
            (Ok(ours), Ok(theirs)) => ours == theirs,
            _ => false,
        };
        if !exact {
            return Err(AtemError::stored(
                "stored_invalid",
                "the snapshot holds more than the log's durable state",
            ));
        }
        log.checkpoint(&now);
        Ok(Self::wrap(log))
    }

    /// The durable snapshot (canonical JSON, `"v": 1`): the entries, the
    /// recovery records with their wait clocks and decisions, evidence and
    /// a freeze. Commit it durably after every change (`advance(now)`, then
    /// export, then commit, then act on the effects), and once right after
    /// `from_stored`; reload it with `from_stored`. Taking it records no
    /// clock reading: only `advance`/`extend` do.
    pub fn stored_json(&self) -> Result<String> {
        let mut value = self.lock().to_stored();
        value
            .as_object_mut()
            .expect("the stored form is an object")
            .insert("v".into(), serde_json::json!(STORED_VERSION));
        canonical(&value)
    }

    /// A copy (later changes to either don't affect the other).
    pub fn snapshot(&self) -> Arc<Self> {
        Self::wrap_held(self.lock().clone(), self.held().clone())
    }

    /// The entry this list is held at (designs/projects.md §8): the one
    /// right after the head, whose action this verifier doesn't know, as
    /// the last `verify` or `extend` found it. `None` when neither found
    /// one, and once the head moved. While it is set: commit nothing more,
    /// sign no entry, open no channel to a host, and tell the user to
    /// update the app. A log rebuilt with `from_stored` knows of no hold
    /// until it reads the entry again.
    pub fn unknown_action(&self) -> Option<UnknownActionInfo> {
        let next = self.lock().head().seq + 1;
        self.held()
            .as_ref()
            .filter(|unknown| unknown.seq == next)
            .map(unknown_info)
    }

    pub fn account_id(&self) -> String {
        self.lock().account_id().into()
    }

    pub fn genesis_hash(&self) -> String {
        self.lock().genesis_hash().to_hex()
    }

    pub fn head(&self) -> LogHead {
        self.lock().head().into()
    }

    /// The entries in order (canonical JSON): what the app stores.
    pub fn entries(&self) -> Vec<String> {
        self.lock()
            .entries()
            .iter()
            .map(|e| object_json(e.object()))
            .collect()
    }

    /// Entries after `seq` (a carriage, a fetch answer).
    pub fn entries_after(&self, seq: u64) -> Vec<String> {
        self.lock()
            .entries()
            .iter()
            .filter(|e| e.seq > seq)
            .map(|e| object_json(e.object()))
            .collect()
    }

    /// Members in effect (removed and cancelled ones are left out; `member`
    /// still answers for them).
    pub fn members(&self) -> Vec<MemberInfo> {
        let log = self.lock();
        log.members()
            .into_iter()
            .filter_map(|id| log.member(id))
            .map(|m| member_info(&m.member, m.status))
            .collect()
    }

    pub fn member(&self, device_id: String) -> Option<MemberInfo> {
        self.lock()
            .member(&device_id)
            .map(|m| member_info(&m.member, m.status))
    }

    /// A host current in the log (its newest `add_host`).
    pub fn host(&self, host_id: String) -> Option<HostInfo> {
        self.lock().host(&host_id).map(|h| HostInfo {
            host_id: h.host_id.clone(),
            host_trust_gen: h.host_trust_gen,
            host_key: (&h.host_key).into(),
            machine: h.machine.as_ref().map(machine_info),
        })
    }

    pub fn recovery_key(&self) -> crate::types::PublicKeyData {
        self.lock().recovery_key().into()
    }

    pub fn k_backup(&self) -> Option<KBackupInfo> {
        self.lock().k_backup().map(|k| KBackupInfo {
            blob_version: k.blob_version,
            kids: k.kids.clone(),
            recovery_key: (&k.recovery_key).into(),
            backup_hash: k.backup_hash.to_hex(),
        })
    }

    pub fn frozen(&self) -> Option<FreezeInfo> {
        self.lock().frozen().map(|f| FreezeInfo {
            seq: f.seq,
            ours_json: object_json(&f.ours),
            theirs_json: object_json(&f.theirs),
            at: f.at,
        })
    }

    /// Pending recovery entries, with when they take effect on this clock.
    pub fn pending_recovery(&self, now: HostClock) -> Result<Vec<PendingRecoveryInfo>> {
        let now = now.host_now()?;
        Ok(self
            .lock()
            .pending_recovery(&now)
            .into_iter()
            .map(|p| PendingRecoveryInfo {
                entry_hash: p.entry_hash.to_hex(),
                seq: p.seq,
                action: p.action.into(),
                subject: p.subject,
                effective_at: p.effective_at,
            })
            .collect())
    }

    /// How a head another party signed relates to this log.
    pub fn relation(&self, head: LogHead) -> Result<HeadRelationKind> {
        let head = head.to_head()?;
        Ok(match HeadRelation::of(&self.lock(), head) {
            HeadRelation::Same => HeadRelationKind::Same,
            HeadRelation::HostBehind => HeadRelationKind::HostBehind,
            HeadRelation::HostAhead => HeadRelationKind::HostAhead,
            HeadRelation::Diverged => HeadRelationKind::Diverged,
        })
    }

    /// Evaluates entries (fetched from the relay, or carried) without
    /// changing this log: the §R9.3 carriage algorithm and §R9.4 conflict
    /// rows. An entry that holds the list stops it as
    /// `CarriageStop::UnknownAction` (a Station stores no such entry).
    pub fn evaluate(&self, entries: Vec<String>, now: HostClock) -> Result<CarriageResult> {
        let carried = carried_of(&entries)?;
        let eval = self.lock().evaluate(&carried, &now.host_now()?);
        Ok(carriage_result(&eval, false))
    }

    /// Evaluates entries and keeps the result: the valid prefix, ended
    /// waits, evidence or a freeze (a client extending its log with a fetch
    /// from the relay). Check `stop`: entries after it were not applied.
    /// A stop at an unknown action is remembered (`unknown_action()`).
    pub fn extend(&self, entries: Vec<String>, now: HostClock) -> Result<CarriageResult> {
        let carried = carried_of(&entries)?;
        let mut log = self.lock();
        let eval = log.evaluate(&carried, &now.host_now()?);
        let result = carriage_result(&eval, true);
        if let Some(unknown) = held_at(eval.stop.as_ref()) {
            *self.held() = Some(unknown);
        }
        *log = eval.next;
        Ok(result)
    }

    /// Ends waits that are over on this clock (pending recoveries).
    pub fn advance(&self, now: HostClock) -> Result<Vec<MembershipEffect>> {
        let now = now.host_now()?;
        Ok(self.lock().advance(&now).iter().map(effect_info).collect())
    }

    /// The body of the next entry after this head, signed by `signer`:
    /// `action_json` is the action and its own fields, e.g.
    /// `{"action":"remove","device_id":"dev-ipad"}` or `{"action":"add",
    /// "member":{…}}`. Checked by the verifier's schema before it is
    /// returned, so the owner only confirms a body the verifier accepts.
    /// Returns canonical JSON: show it, then prepare it with an
    /// `EntryPublisher`.
    pub fn draft_entry(
        &self,
        signer: String,
        signed_at: u64,
        action_json: String,
    ) -> Result<String> {
        let action = strict(&action_json)?;
        let body = self.draft_value(&signer, safe_int(signed_at, "signed_at")?, &action)?;
        structural_entry(&body)?;
        canonical(&body)
    }

    /// How full the log is (D23): entries, members and hosts against the
    /// verifier's limits (1024, 256, 64), nearly full from 90 %. Show a warning
    /// from `nearly_full`: renewals use one entry each, and a full log
    /// needs re-pairing.
    pub fn capacity(&self) -> CapacityInfo {
        let c = self.lock().capacity();
        CapacityInfo {
            entries: c.entries,
            max_entries: c.max_entries,
            members: c.members,
            max_members: c.max_members,
            hosts: c.hosts,
            max_hosts: c.max_hosts,
            level: level_kind(c.level),
            entries_level: level_kind(c.entries_level()),
            members_level: level_kind(c.members_level()),
            hosts_level: level_kind(c.hosts_level()),
        }
    }

    /// Whether to draft `action_json` (as `draft_entry` takes it) as the
    /// next entry at `now_ms` (the time it would be signed): `None` to go
    /// ahead, else why not (`LogFull`, `MembersFull`, `HostsFull`, or `ServiceChangeTooSoon` for a
    /// service change that grants anything new, e.g. a renewal, within
    /// 24 h of that service's last grant; narrowing and `remove` are never
    /// paced and never restart the 24 h; `ProjectsFull` for a
    /// `project_set` of a new project beside 64 live ones;
    /// `EncKeyReused` for a `host_enc_key` of a key already set for that
    /// host since its newest `add_host`; `KBackupDropsKid` for a
    /// `k_backup` whose `kids` leave out a kid the newest committed
    /// `k_backup` lists, `KBackupOlderKidFirst` for one whose current kid
    /// is an older listed kid instead of the newest backup's or a new
    /// one, `KBackupOutOfOrder` for kept kids moved, a new kid not first or
    /// a re-listed kid before a kept one: to prune kids,
    /// `check_k_backup_prune`). Advisory, for signers only: hosts accept any valid entry.
    /// A malformed action is `Invalid`/`Membership` as in `draft_entry`.
    pub fn check_change(
        &self,
        action_json: String,
        now_ms: u64,
    ) -> Result<Option<ChangeRefusalInfo>> {
        self.check_k_backup_prune(action_json, now_ms, Vec::new())
    }

    /// `check_change` for a `k_backup` that drops kids on purpose: the
    /// kids in `pruned` may be left out of its `kids`. Each must be a
    /// trailing kid of the newest committed `k_backup` after its current
    /// one, every kid listed after it pruned too (else
    /// `KBackupPruneNotTrailing`): a manager prunes a kid only once `on`
    /// for a newer kid retired it, which the list can't show, so it says
    /// which here. `pruned` empty is `check_change`; with any other action
    /// it must be empty. A malformed action is `Invalid`/`Membership` as in
    /// `draft_entry`.
    pub fn check_k_backup_prune(
        &self,
        action_json: String,
        now_ms: u64,
        pruned: Vec<String>,
    ) -> Result<Option<ChangeRefusalInfo>> {
        let action = strict(&action_json)?;
        // A placeholder signer: who signs isn't judged here.
        let signer = match action["action"].as_str() {
            Some("recovery_add") => atem_client::membership::RECOVERY_SIGNER,
            _ => "change-check",
        };
        let body = self.draft_value(signer, safe_int(now_ms, "now_ms")?, &action)?;
        let entry = structural_entry(&body)?;
        let log = self.lock();
        Ok(
            atem_client::membership::check_k_backup_prune(&log, &entry.action, now_ms, &pruned)
                .err()
                .map(refusal_info),
        )
    }

    /// What to tell the owner before drafting `action_json` (as
    /// `check_change` takes it) as the next entry at `now_ms` (the
    /// `signed_at` it would carry): `refusal` is `check_change`'s (then no
    /// advisory: the refusal stands), else `advisories`, today
    /// `PreviousKeyWindow` for a `host_enc_key` of a host whose previous
    /// key isn't retired and was replaced by an entry signed less than 24 h
    /// before `now_ms` (a second rotation cuts its window short; ask for an
    /// explicit confirmation). Advisory, for signers only; it bypasses no
    /// refusal and not the device check. A malformed action is
    /// `Invalid`/`Membership` as in `draft_entry`.
    pub fn change_advisories(&self, action_json: String, now_ms: u64) -> Result<ChangeReviewInfo> {
        let action = strict(&action_json)?;
        let signer = match action["action"].as_str() {
            Some("recovery_add") => atem_client::membership::RECOVERY_SIGNER,
            _ => "change-check",
        };
        let body = self.draft_value(signer, safe_int(now_ms, "now_ms")?, &action)?;
        let entry = structural_entry(&body)?;
        let log = self.lock();
        Ok(
            match atem_client::membership::check_change_advisories(&log, &entry.action, now_ms) {
                Err(refusal) => ChangeReviewInfo {
                    refusal: Some(refusal_info(refusal)),
                    advisories: Vec::new(),
                },
                Ok(advisories) => ChangeReviewInfo {
                    refusal: None,
                    advisories: advisories
                        .into_iter()
                        .map(|advisory| match advisory {
                            ChangeAdvisory::PreviousKeyWindow {
                                host_id,
                                previous_kid,
                                replaced_at_seq,
                                replaced_signed_at,
                            } => ChangeAdvisoryInfo::PreviousKeyWindow {
                                host_id,
                                previous_enc_kid: atem_client::encoding::hex(&previous_kid),
                                replaced_at_seq,
                                replaced_signed_at,
                            },
                        })
                        .collect(),
                },
            },
        )
    }

    /// Checks a member object (`add`/`recovery_add`'s `member`) with the
    /// verifier's schema; returns it in canonical JSON.
    pub fn check_member(&self, member_json: String) -> Result<String> {
        canonical(&self.parse_member(&member_json)?.to_json())
    }
}

#[cfg(feature = "host")]
use crate::types::AdmissionInfo;

#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl MembershipLog {
    /// Host role (feature `host`, never in an app build): the membership
    /// side of admitting `device_id` after its carriage (`more`: the hello
    /// said more entries follow); commits the evaluation like `extend`.
    pub fn admit_carrier(
        &self,
        device_id: String,
        entries: Vec<String>,
        more: bool,
        now: HostClock,
    ) -> Result<AdmissionInfo> {
        use atem_client::membership::Admission;
        let carried = carried_of(&entries)?;
        let now: HostNow = now.host_now()?;
        let mut log = self.lock();
        let eval = log.evaluate(&carried, &now);
        let admission = eval.admission(&device_id, more, &now);
        if let Some(unknown) = held_at(eval.stop.as_ref()) {
            *self.held() = Some(unknown);
        }
        *log = eval.next;
        Ok(match admission {
            Admission::Frozen => AdmissionInfo::Frozen,
            Admission::Invalid {
                head,
                index,
                reason,
                need_before,
            } => AdmissionInfo::Invalid {
                head: head.into(),
                index: index as u64,
                code: reason.code().into(),
                need_before,
            },
            Admission::Incomplete { head } => AdmissionInfo::Incomplete { head: head.into() },
            Admission::RecoveryPending {
                entry_hash,
                effective_at,
            } => AdmissionInfo::RecoveryPending {
                entry_hash: entry_hash.to_hex(),
                effective_at,
            },
            Admission::Unauthorized(detail) => AdmissionInfo::Unauthorized {
                detail: detail.into(),
            },
            Admission::UnknownAction(unknown) => AdmissionInfo::UnknownAction {
                seq: unknown.seq,
                action: unknown.action,
            },
            Admission::Member { head, state } => AdmissionInfo::Member {
                head: head.into(),
                device_id: state.member.device_id,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ChangeRefusalInfo;
    use atem_client::membership::{Role, RolesChange};

    /// The shared log L (six entries).
    fn log_l() -> (Arc<MembershipLog>, HostClock) {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../designs/protocol/fixtures/r9-vectors-membership-log.json"
        );
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let entries = v["log"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["entry"].to_string())
            .collect();
        let now = HostClock {
            wall_ms: 1_793_264_001_000,
            mono_ms: 1000,
            boot_id: "boot-1".into(),
        };
        let log = MembershipLog::verify(
            v["account_id"].as_str().unwrap().into(),
            v["genesis_hash"].as_str().unwrap().into(),
            entries,
            now.clone(),
        )
        .unwrap();
        (log, now)
    }

    /// The vectors' KB7 and KB8 (kids `7a3c9e10`, `b982533d`, `1f2e3d4c`):
    /// a `k_backup` that drops a listed kid, #234's rollback among them, is
    /// refused unless declared pruned at the tail.
    #[test]
    fn a_k_backup_keeps_the_listed_kids_unless_pruned_at_the_tail() {
        let (log, now) = log_l();
        let v: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../designs/protocol/fixtures/r9-vectors-membership-log.json"
            ))
            .unwrap(),
        )
        .unwrap();
        let entry = |label: &str| {
            v["others"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["label"] == label)
                .unwrap()["entry"]
                .clone()
        };
        let carried = log
            .extend(
                vec![entry("KB7").to_string(), entry("KB8").to_string()],
                now,
            )
            .unwrap();
        assert_eq!(carried.appended, 2);
        let kb8 = entry("KB8")["body"]["k_backup"].clone();
        let backup = |kids: &[&str]| {
            let mut record = kb8.clone();
            record["blob_version"] = 5.into();
            record["kids"] = serde_json::json!(kids);
            serde_json::json!({"action": "k_backup", "k_backup": record}).to_string()
        };
        let at = 1_793_264_100_009;
        let kid = |kid: &str| kid.to_string();
        assert_eq!(
            log.check_change(backup(&["7a3c9e10", "b982533d", "1f2e3d4c"]), at)
                .unwrap(),
            None
        );
        assert_eq!(
            log.check_change(backup(&["b982533d", "1f2e3d4c"]), at)
                .unwrap(),
            Some(ChangeRefusalInfo::KBackupDropsKid {
                kid: kid("7a3c9e10")
            })
        );
        assert_eq!(
            log.check_change(backup(&["b982533d", "7a3c9e10", "1f2e3d4c"]), at)
                .unwrap(),
            Some(ChangeRefusalInfo::KBackupOlderKidFirst {
                kid: kid("b982533d")
            })
        );
        assert_eq!(
            log.check_change(backup(&["7a3c9e10", "1f2e3d4c", "b982533d"]), at)
                .unwrap(),
            Some(ChangeRefusalInfo::KBackupOutOfOrder {
                kid: kid("1f2e3d4c")
            })
        );
        assert_eq!(
            log.check_k_backup_prune(
                backup(&["7a3c9e10"]),
                at,
                vec![kid("b982533d"), kid("1f2e3d4c")]
            )
            .unwrap(),
            None
        );
        assert_eq!(
            log.check_k_backup_prune(backup(&["7a3c9e10", "1f2e3d4c"]), at, vec![kid("b982533d")])
                .unwrap(),
            Some(ChangeRefusalInfo::KBackupPruneNotTrailing {
                kid: kid("b982533d")
            })
        );
    }

    /// A full log is `LogFull` from `check_change`, never a
    /// `membership_invalid` of the draft at seq 1025.
    #[test]
    fn a_full_log_is_log_full_not_an_invalid_draft() {
        let (log, now) = log_l();
        {
            let mut m = log.lock();
            let host_now = now.host_now().unwrap();
            let mut i = 0u64;
            while m.head().seq < atem_client::membership::MAX_ENTRIES {
                let roles = if i % 2 == 0 {
                    [Role::Control, Role::View].into()
                } else {
                    [Role::Control, Role::Manage, Role::View].into()
                };
                let body = m.draft(
                    "dev-mac",
                    1,
                    &Action::SetRoles {
                        device_id: "dev-phone".into(),
                        change: RolesChange::Native(roles),
                    },
                );
                let wire = serde_json::json!({"body": body, "sig": atem_client::encoding::b64u(&[0u8; 64])});
                let entry = Entry::parse_bytes(wire.to_string().as_bytes()).unwrap();
                m.append_unchecked_for_tests(entry, &host_now);
                i += 1;
            }
        }
        assert_eq!(log.capacity().entries, 1024);
        for action in [
            r#"{"action":"remove","device_id":"svc-discord"}"#,
            r#"{"action":"remove_host","host_id":"host-a"}"#,
        ] {
            assert_eq!(
                log.check_change(action.into(), 1_793_264_001_000).unwrap(),
                Some(ChangeRefusalInfo::LogFull),
                "{action}"
            );
        }
        // A malformed action is still refused as `draft_entry` refuses it.
        assert!(matches!(
            log.check_change(r#"{"action":"remove"}"#.into(), 1),
            Err(AtemError::Membership { .. })
        ));
    }
}
