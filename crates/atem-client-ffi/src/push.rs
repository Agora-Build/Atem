//! Push hints, seen, acks and the escalation schedule (§R9.9), and browser
//! grants (§R9.6).
//!
//! A phone receiving a hint: `verify_push_hint(…, Client)` → offer it to its
//! `PushHintBook` (dedup; a resolved dominates) → `open` it with its
//! `enc_key` (only then is the content shown). The relay: `verify_push_hint
//! (…, Relay)`, its book, and the schedule (`push_stages`, `push_send_now`,
//! `push_next_due`), all from the signed `created_at`.
//!
//! One entry point for three kinds of hint: an approval's (`state()` `Open`
//! or `Resolved`, `approval()`), an `outcome_unknown` hint's (delegated host
//! work, I.4.6: `state()` `OutcomeUnknown`, `alert()`) and a `task_status`
//! hint's (designs/offline-tasks.md §4.4: `state()` `TaskStatus`, `task()`,
//! to the task's sender only), told apart by the body's `kind`; `open`
//! returns each kind's own sealed content. A task's later hint dominates its
//! earlier one in a `PushHintBook` (`IgnoredAfterResolved`).
//!
//! The fourth kind, `unlock_requested` (unlock custody, e2e-encryption.md
//! "Unlock custody (#234)": an unlock custodian is asked to answer one
//! unlock request), has its own verifier and object, `verify_unlock_hint`
//! and `UnlockHint` (`verify_push_hint` refuses it `malformed`, as the
//! unlock verifier refuses the other kinds): an open's `open` gives the
//! request's hash (`UnlockPlain`) to pass to
//! `ClientConnection::send_unlock_get`; `PushHintBook::offer_unlock` keeps
//! it (a resolved hint dominates its unlock's opens); its `ack_json` goes
//! through the same `push_ack_message` and `parse_push_ack`.
//!
//! The fifth kind, `key_needed` (K rotation v2, e2e-encryption.md "K
//! rotation v2 (#234)": a host lacks its current key, a counting state, or
//! `on` after its migration), has its own verifier and object too,
//! `verify_key_hint` and `KeyHint`: an open's `open` gives the kid and the
//! need (`KeyPlainInfo`); answer with `ClientConnection::send_key_get`, then
//! `send_key_put`. `PushHintBook::offer_key` keeps it (a resolved hint
//! dominates its need's opens).
//!
//! The sixth kind, `astation_message` (designs/messages-and-tasks.md §4.3:
//! a message to the people in Astation, told to every member device
//! holding `manage`; no host sends one yet), has its own verifier and
//! object as well, `verify_astation_message_hint` and
//! `AstationMessageHint`: `open` gives the message's id, the session that
//! sent it and the start of its text (`AstationMessageInfo`).
//! `PushHintBook::offer_astation_message` keeps it.
//!
//! The seventh kind, `cred_requested` (designs/credentials.md "Requests"),
//! is `cred_requests.rs`'s, `verify_cred_request_hint` and
//! `CredRequestHint`; `PushHintBook::offer_cred_request` keeps it.
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, MutexGuard};

use atem_client::principal::{BrowserGrant, Op};
use atem_client::provider::{KeyId, KeyProvider};
use atem_client::push::{
    self, Accepted, AlertHint, AlertKey, ApprovalKey,
    AstationMessageHint as CoreAstationMessageHint, DeviceClass, EpisodeKey, Hint, HintBook,
    HintState, Identity, KeyHint as CoreKeyHint, KeyHintState, KeyReason as CoreKeyReason,
    RecipientInfo, Seen, Stage, TASK_KIND, TaskHint, TaskHintKey, UnlockHint as CoreUnlockHint,
    UnlockHintState, UnlockReason as CoreUnlockReason, Verifier,
};

use crate::custody::{UnlockPlain, plain_info};
use crate::encoding::{canonical, canonical_lossy, hash_of, safe_int, signed, strict};
use crate::error::{AtemError, Result};
use crate::log::{MembershipLog, object_json};
use crate::types::{
    AlertRef, ApprovalRef, BrowserGrantInfo, DeviceKind, HintContent, HintOffer, HintStateInfo,
    PublicKeyData, PushRecipient, PushStage, PushStageDue, PushVerifier, SeenInfo, TaskHintRef,
};

impl From<&AlertKey> for AlertRef {
    fn from(k: &AlertKey) -> Self {
        AlertRef {
            account_id: k.account_id.clone(),
            genesis_hash: k.genesis_hash.clone(),
            host_id: k.host_id.clone(),
            host_trust_gen: k.host_trust_gen,
            alert_id: k.alert_id.clone(),
        }
    }
}

impl From<&TaskHintKey> for TaskHintRef {
    fn from(k: &TaskHintKey) -> Self {
        TaskHintRef {
            account_id: k.account_id.clone(),
            genesis_hash: k.genesis_hash.clone(),
            host_id: k.host_id.clone(),
            host_trust_gen: k.host_trust_gen,
            hint_id: k.hint_id.clone(),
        }
    }
}

impl From<&ApprovalKey> for ApprovalRef {
    fn from(k: &ApprovalKey) -> Self {
        ApprovalRef {
            account_id: k.account_id.clone(),
            genesis_hash: k.genesis_hash.clone(),
            host_id: k.host_id.clone(),
            host_trust_gen: k.host_trust_gen,
            session_id: k.session_id.clone(),
            process_gen: k.process_gen.clone(),
            approval_id: k.approval_id.clone(),
        }
    }
}

impl ApprovalRef {
    fn to_key(&self) -> Result<ApprovalKey> {
        Ok(ApprovalKey {
            account_id: self.account_id.clone(),
            genesis_hash: hash_of(&self.genesis_hash)?.to_hex(),
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
            session_id: self.session_id.clone(),
            process_gen: self.process_gen.clone(),
            approval_id: self.approval_id.clone(),
        })
    }
}

fn recipient(r: &PushRecipient) -> RecipientInfo {
    RecipientInfo {
        class: match r.device_class {
            DeviceKind::Desktop => DeviceClass::Desktop,
            DeviceKind::Mobile => DeviceClass::Mobile,
        },
        connected: r.connected,
        immediate_mobile: r.immediate_mobile,
    }
}

fn stage_of(s: PushStage) -> Stage {
    match s {
        PushStage::InApp => Stage::InApp,
        PushStage::DesktopOs => Stage::DesktopOs,
        PushStage::MobileImmediate => Stage::MobileImmediate,
        PushStage::Mobile => Stage::Mobile,
    }
}

fn stage_info(s: Stage) -> PushStage {
    match s {
        Stage::InApp => PushStage::InApp,
        Stage::DesktopOs => PushStage::DesktopOs,
        Stage::MobileImmediate => PushStage::MobileImmediate,
        Stage::Mobile => PushStage::Mobile,
    }
}

pub(crate) fn ack_json(identity: &Identity) -> String {
    canonical_lossy(&identity.to_ack())
}

/// A verified push hint (only `verify_push_hint` makes one): an approval's,
/// an `outcome_unknown` or a `task_status` hint.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PushHint {
    hint: Verified,
}

enum Verified {
    Approval(Hint),
    Alert(AlertHint),
    Task(TaskHint),
}

impl PushHint {
    pub(crate) fn open_with(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &str,
        device_id: &str,
    ) -> Result<HintContent> {
        let key = KeyId::new(enc_key_id);
        Ok(match &self.hint {
            Verified::Approval(hint) => {
                let plain = hint.open(provider, &key, device_id)?;
                HintContent::Approval {
                    tool: plain.tool,
                    summary: plain.summary,
                }
            }
            Verified::Alert(hint) => {
                let plain = hint.open(provider, &key, device_id)?;
                HintContent::OutcomeUnknown {
                    task_id: plain.task_id,
                    session_id: plain.session_id,
                    sender: plain.sender,
                    reason: plain.reason,
                }
            }
            Verified::Task(hint) => {
                let plain = hint.open(provider, &key, device_id)?;
                HintContent::TaskStatus {
                    task_id: plain.task_id,
                    state: serde_json::to_value(plain.state)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default(),
                    detail: plain.detail,
                }
            }
        })
    }
}

/// §R9.9 verification with the verifier's log and wall clock, in order:
/// exact fields, the host's newest key, binding, times, skew (the
/// verifier's rule), staleness. The sealed part is checked when it is
/// offered to a book or opened.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_push_hint(
    hint_json: String,
    log: Arc<MembershipLog>,
    now_ms: u64,
    verifier: PushVerifier,
) -> Result<Arc<PushHint>> {
    let object = signed(&hint_json)?;
    let verifier = match verifier {
        PushVerifier::Client => Verifier::Client,
        PushVerifier::Relay => Verifier::Relay,
    };
    // An `outcome_unknown` or `task_status` hint carries a `kind`, which no
    // approval hint has (any other kind is the alert verifier's `malformed`).
    let hint = match object
        .body()
        .get("kind")
        .and_then(serde_json::Value::as_str)
    {
        Some(TASK_KIND) => {
            Verified::Task(TaskHint::verify(&object, &log.lock(), now_ms, verifier)?)
        }
        _ if object.body().get("kind").is_some() => {
            Verified::Alert(AlertHint::verify(&object, &log.lock(), now_ms, verifier)?)
        }
        _ => Verified::Approval(Hint::verify(&object, &log.lock(), now_ms, verifier)?),
    };
    Ok(Arc::new(PushHint { hint }))
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl PushHint {
    /// The approval an approval hint is about (an `outcome_unknown` hint is
    /// about none: `alert()`; a `task_status` hint neither: `task()`).
    pub fn approval(&self) -> Result<ApprovalRef> {
        match &self.hint {
            Verified::Approval(hint) => Ok(hint.key().into()),
            Verified::Alert(_) => Err(AtemError::malformed(
                "an outcome_unknown hint names no approval",
            )),
            Verified::Task(_) => Err(AtemError::malformed("a task_status hint names no approval")),
        }
    }

    /// The alert an `outcome_unknown` hint is about (an approval hint is
    /// about none: `approval()`; a `task_status` hint neither: `task()`).
    pub fn alert(&self) -> Result<AlertRef> {
        match &self.hint {
            Verified::Alert(hint) => Ok(hint.key().into()),
            Verified::Approval(_) => Err(AtemError::malformed("an approval hint names no alert")),
            Verified::Task(_) => Err(AtemError::malformed("a task_status hint names no alert")),
        }
    }

    /// The task a `task_status` hint is about, by its `hint_id` (the task's
    /// own id is in the sealed part only: `open`). Another kind of hint
    /// names none.
    pub fn task(&self) -> Result<TaskHintRef> {
        match &self.hint {
            Verified::Task(hint) => Ok(hint.key().into()),
            _ => Err(AtemError::malformed("only a task_status hint names a task")),
        }
    }

    pub fn state(&self) -> HintStateInfo {
        match &self.hint {
            Verified::Approval(hint) => match hint.state() {
                HintState::Open {
                    device_id,
                    enc_kid,
                    sealed_hash,
                } => HintStateInfo::Open {
                    device_id: device_id.clone(),
                    enc_kid: enc_kid.clone(),
                    sealed_hash: sealed_hash.to_hex(),
                },
                HintState::Resolved {
                    reason,
                    resolved_at,
                } => HintStateInfo::Resolved {
                    reason: reason.clone(),
                    resolved_at: *resolved_at,
                },
            },
            Verified::Alert(hint) => HintStateInfo::OutcomeUnknown {
                device_id: hint.device_id().to_owned(),
                enc_kid: hint.enc_kid().to_owned(),
                sealed_hash: hint.sealed_hash().to_hex(),
            },
            Verified::Task(hint) => HintStateInfo::TaskStatus {
                device_id: hint.device_id().to_owned(),
                enc_kid: hint.enc_kid().to_owned(),
                sealed_hash: hint.sealed_hash().to_hex(),
            },
        }
    }

    pub fn created_at(&self) -> u64 {
        match &self.hint {
            Verified::Approval(hint) => hint.created_at(),
            Verified::Alert(hint) => hint.created_at(),
            Verified::Task(hint) => hint.created_at(),
        }
    }

    pub fn expires_at(&self) -> u64 {
        match &self.hint {
            Verified::Approval(hint) => hint.expires_at(),
            Verified::Alert(hint) => hint.expires_at(),
            Verified::Task(hint) => hint.expires_at(),
        }
    }

    /// The hint's `push_ack` entry (canonical JSON).
    pub fn ack_json(&self) -> String {
        ack_json(&match &self.hint {
            Verified::Approval(hint) => hint.identity(),
            Verified::Alert(hint) => hint.identity(),
            Verified::Task(hint) => hint.identity(),
        })
    }

    /// The hint in canonical JSON (what to forward or store).
    pub fn json(&self) -> String {
        object_json(match &self.hint {
            Verified::Approval(hint) => hint.object(),
            Verified::Alert(hint) => hint.object(),
            Verified::Task(hint) => hint.object(),
        })
    }

    /// The sealed part is the one `sealed_hash` names (none on a resolved).
    pub fn check_sealed(&self) -> Result<()> {
        match &self.hint {
            Verified::Approval(hint) => hint.check_sealed()?,
            Verified::Alert(hint) => hint.check_sealed()?,
            Verified::Task(hint) => hint.check_sealed()?,
        }
        Ok(())
    }
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl PushHint {
    /// Opens the sealed content with this device's `enc_key` (`enc_key_id`
    /// in the provider): an approval hint's tool and summary, an
    /// `outcome_unknown` hint's task, session, sender and reason, a
    /// `task_status` hint's task, state and detail. Refused for another
    /// device or another key before anything is opened.
    pub fn open(
        &self,
        provider: Arc<dyn crate::provider::AppKeyProvider>,
        enc_key_id: String,
        device_id: String,
    ) -> Result<HintContent> {
        self.open_with(
            &crate::provider::Platform(provider),
            &enc_key_id,
            &device_id,
        )
    }
}

/// Accepted hints by identity: a client's dedup, the relay's store.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct PushHintBook {
    inner: Mutex<HintBook>,
}

impl PushHintBook {
    fn lock(&self) -> MutexGuard<'_, HintBook> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl PushHintBook {
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new() -> Arc<Self> {
        Arc::new(PushHintBook {
            inner: Mutex::new(HintBook::new()),
        })
    }

    /// Offers a verified hint: the same identity with other bytes is
    /// refused `duplicate` (the first stays); a new open must carry its
    /// sealed part (`bad_sealed`); a task's hint earlier than one of it
    /// already accepted (to this device) is `IgnoredAfterResolved`: the later
    /// one dominates, whatever order they arrive in.
    pub fn offer(&self, hint: Arc<PushHint>) -> Result<HintOffer> {
        let offered = match &hint.hint {
            Verified::Approval(hint) => self.lock().offer(hint.clone())?,
            Verified::Alert(hint) => self.lock().offer_alert(hint.clone())?,
            Verified::Task(hint) => self.lock().offer_task(hint.clone())?,
        };
        Ok(offer_of(offered))
    }

    pub fn is_resolved(&self, approval: ApprovalRef) -> Result<bool> {
        Ok(self.lock().is_resolved(&approval.to_key()?))
    }

    /// Offers a verified `unlock_requested` hint: a resolved hint dominates
    /// its unlock's opens whatever order they arrive in
    /// (`IgnoredAfterResolved`); the same identity with other bytes is
    /// refused `duplicate` (the first stays); a new open must carry its
    /// sealed part and a resolved none (`bad_sealed`).
    pub fn offer_unlock(&self, hint: Arc<UnlockHint>) -> Result<HintOffer> {
        Ok(offer_of(self.lock().unlocks.offer(hint.hint.clone())?))
    }

    /// Whether the book holds the resolved hint of `unlock`: close its
    /// prompt.
    pub fn is_unlock_resolved(&self, unlock: UnlockRef) -> Result<bool> {
        Ok(self.lock().unlocks.is_resolved(&unlock.to_key()?))
    }

    /// Offers a verified `key_needed` hint: a resolved hint dominates its
    /// need's opens whatever order they arrive in (`IgnoredAfterResolved`);
    /// the same identity with other bytes is refused `duplicate` (the first
    /// stays); a new open must carry its sealed part and a resolved none
    /// (`bad_sealed`).
    pub fn offer_key(&self, hint: Arc<KeyHint>) -> Result<HintOffer> {
        Ok(offer_of(self.lock().key_needs.offer(hint.hint.clone())?))
    }

    /// Whether the book holds the resolved hint of `need`: close its prompt.
    pub fn is_key_resolved(&self, need: KeyNeedRef) -> Result<bool> {
        Ok(self.lock().key_needs.is_resolved(&need.to_key()?))
    }

    /// Offers a verified `cred_requested` hint: a resolved hint dominates
    /// its request's opens whatever order they arrive in
    /// (`IgnoredAfterResolved`); the same identity with other bytes is
    /// refused `duplicate` (the first stays); a new open must carry its
    /// sealed part and a resolved none (`bad_sealed`).
    pub fn offer_cred_request(
        &self,
        hint: Arc<crate::cred_requests::CredRequestHint>,
    ) -> Result<HintOffer> {
        Ok(offer_of(
            self.lock().cred_requests.offer(hint.hint.clone())?,
        ))
    }

    /// Whether the book holds the resolved hint of `request`: close its
    /// card.
    pub fn is_cred_request_resolved(
        &self,
        request: crate::cred_requests::CredRequestRef,
    ) -> Result<bool> {
        Ok(self.lock().cred_requests.is_resolved(&request.to_key()?))
    }

    /// Offers a verified `astation_message` hint: the same bytes again are
    /// idempotent; any other hint for the same message and device (its
    /// `hint_id` and `device_id`, another `created_at` included) is refused
    /// `duplicate` (the first stays); a new one must carry its sealed part
    /// (`bad_sealed`).
    pub fn offer_astation_message(&self, hint: Arc<AstationMessageHint>) -> Result<HintOffer> {
        Ok(offer_of(
            self.lock().offer_astation_message(hint.hint.clone())?,
        ))
    }

    /// Forgets hints whose `expires_at + 300 s` passed.
    pub fn prune(&self, now_ms: u64) {
        self.lock().prune(now_ms)
    }
}

fn offer_of(offered: Accepted) -> HintOffer {
    match offered {
        Accepted::Accepted => HintOffer::Accepted,
        Accepted::Idempotent => HintOffer::Idempotent,
        Accepted::IgnoredAfterResolved => HintOffer::IgnoredAfterResolved,
    }
}

// ------------------------------------------- the unlock_requested hint

io_record! {
    /// The unlock an `unlock_requested` hint is about: the host's
    /// `unlock_id` (a lowercase UUID v4, `unlock_get`'s and
    /// `unlock_answer`'s) within its account, genesis and trust generation.
    /// A retry is a new unlock with its own `unlock_id`.
    pub struct UnlockRef {
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub unlock_id: String,
    }
}

io_unit_enum! {
    /// Why an unlock ended: a resolved hint's `reason`.
    pub enum UnlockReason {
        /// A custodian's grant opened the host's key.
        Granted,
        /// The owner denied it ("Deny" or "Deny and revoke").
        Denied,
        /// Its 300 s passed.
        Expired,
    }
}

data_enum! {
    /// An `unlock_requested` hint's own part: an open's custodian and seal,
    /// or a resolved hint's reason and time (it closes every custodian's
    /// prompt).
    pub enum UnlockHintStateInfo {
        Open { device_id: String, enc_kid: String, sealed_hash: String },
        Resolved { reason: UnlockReason, resolved_at: u64 },
    }
}

impl From<&EpisodeKey> for UnlockRef {
    fn from(k: &EpisodeKey) -> Self {
        UnlockRef {
            account_id: k.account_id.clone(),
            genesis_hash: k.genesis_hash.clone(),
            host_id: k.host_id.clone(),
            host_trust_gen: k.host_trust_gen,
            unlock_id: k.id.clone(),
        }
    }
}

impl UnlockRef {
    pub(crate) fn to_key(&self) -> Result<EpisodeKey> {
        Ok(EpisodeKey {
            account_id: self.account_id.clone(),
            genesis_hash: hash_of(&self.genesis_hash)?.to_hex(),
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
            id: self.unlock_id.clone(),
        })
    }
}

fn reason_info(r: CoreUnlockReason) -> UnlockReason {
    match r {
        CoreUnlockReason::Granted => UnlockReason::Granted,
        CoreUnlockReason::Denied => UnlockReason::Denied,
        CoreUnlockReason::Expired => UnlockReason::Expired,
    }
}

#[cfg(all(feature = "host", feature = "uniffi"))]
fn reason_of(r: UnlockReason) -> CoreUnlockReason {
    match r {
        UnlockReason::Granted => CoreUnlockReason::Granted,
        UnlockReason::Denied => CoreUnlockReason::Denied,
        UnlockReason::Expired => CoreUnlockReason::Expired,
    }
}

/// A verified `unlock_requested` hint (only `verify_unlock_hint` makes
/// one).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct UnlockHint {
    hint: CoreUnlockHint,
}

impl UnlockHint {
    pub(crate) fn open_with(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &str,
        device_id: &str,
    ) -> Result<UnlockPlain> {
        let plain = self
            .hint
            .open(provider, &KeyId::new(enc_key_id), device_id)?;
        Ok(plain_info(&plain))
    }
}

/// §R9.9's verification of an `unlock_requested` hint with the verifier's
/// log and wall clock, in an open approval hint's order: exact fields (an
/// unknown field, another `kind` or `state`, an approval's or an alert's
/// ids, a `reason` no unlock ends with, an `unlock_id` that isn't a
/// lowercase UUID v4: `malformed`), the host's newest key, binding, the
/// window (`expires_at` after `created_at` by at most 300 s:
/// `invalid_times`), skew (the verifier's rule; the relay's only for an
/// open), staleness (`expires_at + 300 s`). `Push{code}` otherwise. The
/// sealed part is checked when it is offered to a book or opened. An
/// approval's or an `outcome_unknown` hint is `malformed` here.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_unlock_hint(
    hint_json: String,
    log: Arc<MembershipLog>,
    now_ms: u64,
    verifier: PushVerifier,
) -> Result<Arc<UnlockHint>> {
    let object = signed(&hint_json)?;
    let verifier = match verifier {
        PushVerifier::Client => Verifier::Client,
        PushVerifier::Relay => Verifier::Relay,
    };
    let hint = CoreUnlockHint::verify(&object, &log.lock(), now_ms, verifier)?;
    Ok(Arc::new(UnlockHint { hint }))
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl UnlockHint {
    /// The unlock it is about.
    pub fn unlock(&self) -> UnlockRef {
        self.hint.key().into()
    }

    pub fn state(&self) -> UnlockHintStateInfo {
        match self.hint.state() {
            UnlockHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            } => UnlockHintStateInfo::Open {
                device_id: device_id.clone(),
                enc_kid: enc_kid.clone(),
                sealed_hash: sealed_hash.to_hex(),
            },
            UnlockHintState::Resolved {
                reason,
                resolved_at,
            } => UnlockHintStateInfo::Resolved {
                reason: reason_info(*reason),
                resolved_at: *resolved_at,
            },
        }
    }

    pub fn created_at(&self) -> u64 {
        self.hint.created_at()
    }

    /// The unlock's `expires_at` (the host's request's 300 s).
    pub fn expires_at(&self) -> u64 {
        self.hint.expires_at()
    }

    /// The hint's `push_ack` entry (canonical JSON; `device_id` on an open
    /// only): the Station acknowledges exactly this.
    pub fn ack_json(&self) -> String {
        ack_json(&self.hint.identity())
    }

    /// The hint in canonical JSON (what to forward or store).
    pub fn json(&self) -> String {
        object_json(self.hint.object())
    }

    /// The sealed part is the one `sealed_hash` names (none on a resolved).
    pub fn check_sealed(&self) -> Result<()> {
        Ok(self.hint.check_sealed()?)
    }
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl UnlockHint {
    /// The custodian opens an open hint with this device's `enc_key`
    /// (`enc_key_id` in the provider) as `device_id`: the hash of the
    /// request the host asks about, to pass to `send_unlock_get` (the
    /// connection then refuses a pending request that isn't this one).
    /// Refused before anything is opened for another device or another key,
    /// or a resolved hint (`Invalid{malformed}`).
    pub fn open(
        &self,
        provider: Arc<dyn crate::provider::AppKeyProvider>,
        enc_key_id: String,
        device_id: String,
    ) -> Result<UnlockPlain> {
        self.open_with(
            &crate::provider::Platform(provider),
            &enc_key_id,
            &device_id,
        )
    }
}

#[cfg(all(feature = "host", feature = "uniffi"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_unlock_hint_with(
    provider: &dyn KeyProvider,
    host_key_id: &str,
    unlock: &UnlockRef,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKeyData,
    plain: &UnlockPlain,
    ikm_e: Option<Vec<u8>>,
) -> Result<String> {
    let key = unlock.to_key()?;
    let host = KeyId::new(host_key_id);
    let enc_key = enc_key.to_key()?;
    let plain = crate::custody::plain_of(plain)?;
    let object = match ikm_e {
        None => CoreUnlockHint::sign_open(
            provider, &host, &key, created_at, expires_at, device_id, &enc_key, &plain,
        )?,
        #[cfg(feature = "test-vectors")]
        Some(ikm) => {
            let ikm: [u8; 32] = ikm
                .as_slice()
                .try_into()
                .map_err(|_| AtemError::malformed("ikm_e is 32 bytes"))?;
            CoreUnlockHint::sign_open_with_ikm(
                provider, &host, &key, created_at, expires_at, device_id, &enc_key, &plain, &ikm,
            )?
        }
        #[cfg(not(feature = "test-vectors"))]
        Some(_) => return Err(AtemError::malformed("ikm_e is for the vectors only")),
    };
    Ok(object_json(&object))
}

/// Host role (feature `host`, never in an app build): one open
/// `unlock_requested` hint for the custodian `device_id`, the request's hash
/// sealed to its `enc_key`, signed with `host_channel_key`.
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_unlock_hint(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    unlock: UnlockRef,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    plain: UnlockPlain,
) -> Result<String> {
    sign_unlock_hint_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &unlock,
        created_at,
        expires_at,
        &device_id,
        &enc_key,
        &plain,
        None,
    )
}

/// `sign_unlock_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`: the
/// known-answer vectors only (features `host` and `test-vectors`).
#[cfg(all(feature = "uniffi", feature = "host", feature = "test-vectors"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_unlock_hint_with_ikm(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    unlock: UnlockRef,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    plain: UnlockPlain,
    ikm_e: Vec<u8>,
) -> Result<String> {
    sign_unlock_hint_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &unlock,
        created_at,
        expires_at,
        &device_id,
        &enc_key,
        &plain,
        Some(ikm_e),
    )
}

#[cfg(all(feature = "host", feature = "uniffi"))]
pub(crate) fn sign_unlock_resolved_hint_with(
    provider: &dyn KeyProvider,
    host_key_id: &str,
    unlock: &UnlockRef,
    created_at: u64,
    expires_at: u64,
    reason: UnlockReason,
    resolved_at: u64,
) -> Result<String> {
    let object = CoreUnlockHint::sign_resolved(
        provider,
        &KeyId::new(host_key_id),
        &unlock.to_key()?,
        created_at,
        expires_at,
        reason_of(reason),
        resolved_at,
    )?;
    Ok(object_json(&object))
}

/// Host role (feature `host`, never in an app build): an unlock's resolved
/// hint (its first hints' window, why it ended and when).
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
pub fn sign_unlock_resolved_hint(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    unlock: UnlockRef,
    created_at: u64,
    expires_at: u64,
    reason: UnlockReason,
    resolved_at: u64,
) -> Result<String> {
    sign_unlock_resolved_hint_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &unlock,
        created_at,
        expires_at,
        reason,
        resolved_at,
    )
}

// ------------------------------------------------ the key_needed hint

io_record! {
    /// The need a `key_needed` hint is about: one episode of a host's need,
    /// its `need_id` (a lowercase UUID v4 the host draws per 15-minute
    /// episode) within its account, genesis and trust generation.
    pub struct KeyNeedRef {
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub need_id: String,
    }
}

io_unit_enum! {
    /// Why a need ended: a resolved hint's `reason`.
    pub enum KeyReason {
        /// What it asked for arrived (the key, a state, `on`).
        Applied,
        /// The kid or the need changed, the host was removed, its list froze.
        Ended,
    }
}

data_enum! {
    /// A `key_needed` hint's own part: an open's custodian and seal, or a
    /// resolved hint's reason and time (it closes every custodian's prompt).
    pub enum KeyHintStateInfo {
        Open { device_id: String, enc_kid: String, sealed_hash: String },
        Resolved { reason: KeyReason, resolved_at: u64 },
    }
}

io_record! {
    /// What an open `key_needed` hint seals: the current kid and what the
    /// host needs for it. Then ask `key_get` over the host's channel.
    pub struct KeyPlainInfo {
        pub kid: String,
        pub need: crate::account_key::KeyNeedKind,
    }
}

impl From<&EpisodeKey> for KeyNeedRef {
    fn from(k: &EpisodeKey) -> Self {
        KeyNeedRef {
            account_id: k.account_id.clone(),
            genesis_hash: k.genesis_hash.clone(),
            host_id: k.host_id.clone(),
            host_trust_gen: k.host_trust_gen,
            need_id: k.id.clone(),
        }
    }
}

impl KeyNeedRef {
    pub(crate) fn to_key(&self) -> Result<EpisodeKey> {
        Ok(EpisodeKey {
            account_id: self.account_id.clone(),
            genesis_hash: hash_of(&self.genesis_hash)?.to_hex(),
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
            id: self.need_id.clone(),
        })
    }
}

fn key_reason_info(r: CoreKeyReason) -> KeyReason {
    match r {
        CoreKeyReason::Applied => KeyReason::Applied,
        CoreKeyReason::Ended => KeyReason::Ended,
    }
}

#[cfg(all(feature = "host", feature = "uniffi"))]
fn key_reason_of(r: KeyReason) -> CoreKeyReason {
    match r {
        KeyReason::Applied => CoreKeyReason::Applied,
        KeyReason::Ended => CoreKeyReason::Ended,
    }
}

/// A verified `key_needed` hint (only `verify_key_hint` makes one).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct KeyHint {
    hint: CoreKeyHint,
}

impl KeyHint {
    pub(crate) fn open_with(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &str,
        device_id: &str,
    ) -> Result<KeyPlainInfo> {
        let plain = self
            .hint
            .open(provider, &KeyId::new(enc_key_id), device_id)?;
        Ok(KeyPlainInfo {
            kid: plain.kid,
            need: crate::account_key::need_info(plain.need),
        })
    }
}

/// §R9.9's verification of a `key_needed` hint with the verifier's log and
/// wall clock, in an open approval hint's order: exact fields (an unknown
/// field, another `kind` or `state`, another kind's ids, a `reason` no need
/// ends with, a `need_id` that isn't a lowercase UUID v4: `malformed`), the
/// host's newest key, binding, the window (`expires_at` after `created_at`
/// by at most 15 minutes: `invalid_times`), skew (the verifier's rule; the
/// relay's only for an open), staleness (`expires_at + 300 s`).
/// `Push{code}` otherwise. Every other kind is `malformed` here, and this
/// kind for theirs.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_key_hint(
    hint_json: String,
    log: Arc<MembershipLog>,
    now_ms: u64,
    verifier: PushVerifier,
) -> Result<Arc<KeyHint>> {
    let object = signed(&hint_json)?;
    let verifier = match verifier {
        PushVerifier::Client => Verifier::Client,
        PushVerifier::Relay => Verifier::Relay,
    };
    let hint = CoreKeyHint::verify(&object, &log.lock(), now_ms, verifier)?;
    Ok(Arc::new(KeyHint { hint }))
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl KeyHint {
    /// The need's episode it is about.
    pub fn need(&self) -> KeyNeedRef {
        self.hint.key().into()
    }

    pub fn state(&self) -> KeyHintStateInfo {
        match self.hint.state() {
            KeyHintState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            } => KeyHintStateInfo::Open {
                device_id: device_id.clone(),
                enc_kid: enc_kid.clone(),
                sealed_hash: sealed_hash.to_hex(),
            },
            KeyHintState::Resolved {
                reason,
                resolved_at,
            } => KeyHintStateInfo::Resolved {
                reason: key_reason_info(*reason),
                resolved_at: *resolved_at,
            },
        }
    }

    pub fn created_at(&self) -> u64 {
        self.hint.created_at()
    }

    pub fn expires_at(&self) -> u64 {
        self.hint.expires_at()
    }

    /// The hint's `push_ack` entry (canonical JSON; `device_id` on an open
    /// only).
    pub fn ack_json(&self) -> String {
        ack_json(&self.hint.identity())
    }

    /// The hint in canonical JSON.
    pub fn json(&self) -> String {
        object_json(self.hint.object())
    }

    /// The sealed part is the one `sealed_hash` names (none on a resolved).
    pub fn check_sealed(&self) -> Result<()> {
        Ok(self.hint.check_sealed()?)
    }
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl KeyHint {
    /// The custodian opens an open hint with this device's `enc_key`
    /// (`enc_key_id` in the provider) as `device_id`: the kid and what the
    /// host needs. Refused before anything is opened for another device or
    /// key, or a resolved hint (`Invalid{malformed}`).
    pub fn open(
        &self,
        provider: Arc<dyn crate::provider::AppKeyProvider>,
        enc_key_id: String,
        device_id: String,
    ) -> Result<KeyPlainInfo> {
        self.open_with(
            &crate::provider::Platform(provider),
            &enc_key_id,
            &device_id,
        )
    }
}

#[cfg(all(feature = "host", feature = "uniffi"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_key_hint_with(
    provider: &dyn KeyProvider,
    host_key_id: &str,
    need: &KeyNeedRef,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKeyData,
    plain: &KeyPlainInfo,
    ikm_e: Option<Vec<u8>>,
) -> Result<String> {
    let key = need.to_key()?;
    let host = KeyId::new(host_key_id);
    let enc_key = enc_key.to_key()?;
    let plain = push::KeyPlain {
        kid: plain.kid.clone(),
        need: crate::account_key::need_of(plain.need),
    };
    let object = match ikm_e {
        None => CoreKeyHint::sign_open(
            provider, &host, &key, created_at, expires_at, device_id, &enc_key, &plain,
        )?,
        #[cfg(feature = "test-vectors")]
        Some(ikm) => {
            let ikm: [u8; 32] = ikm
                .as_slice()
                .try_into()
                .map_err(|_| AtemError::malformed("ikm_e is 32 bytes"))?;
            CoreKeyHint::sign_open_with_ikm(
                provider, &host, &key, created_at, expires_at, device_id, &enc_key, &plain, &ikm,
            )?
        }
        #[cfg(not(feature = "test-vectors"))]
        Some(_) => return Err(AtemError::malformed("ikm_e is for the vectors only")),
    };
    Ok(object_json(&object))
}

/// Host role (feature `host`, never in an app build): one open
/// `key_needed` hint for the custodian `device_id`, the kid and the need
/// sealed to its `enc_key`, signed with `host_channel_key`.
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_key_hint(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    need: KeyNeedRef,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    plain: KeyPlainInfo,
) -> Result<String> {
    sign_key_hint_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &need,
        created_at,
        expires_at,
        &device_id,
        &enc_key,
        &plain,
        None,
    )
}

/// `sign_key_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`: the
/// known-answer vectors only (features `host` and `test-vectors`).
#[cfg(all(feature = "uniffi", feature = "host", feature = "test-vectors"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_key_hint_with_ikm(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    need: KeyNeedRef,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    plain: KeyPlainInfo,
    ikm_e: Vec<u8>,
) -> Result<String> {
    sign_key_hint_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &need,
        created_at,
        expires_at,
        &device_id,
        &enc_key,
        &plain,
        Some(ikm_e),
    )
}

/// Host role (feature `host`, never in an app build): a need's resolved
/// hint (its episode's window, why it ended and when).
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
pub fn sign_key_resolved_hint(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    need: KeyNeedRef,
    created_at: u64,
    expires_at: u64,
    reason: KeyReason,
    resolved_at: u64,
) -> Result<String> {
    let object = CoreKeyHint::sign_resolved(
        &crate::provider::Platform(provider),
        &KeyId::new(&host_key_id),
        &need.to_key()?,
        created_at,
        expires_at,
        key_reason_of(reason),
        resolved_at,
    )?;
    Ok(object_json(&object))
}

// ------------------------------------------- the astation_message hint

io_record! {
    /// What an `astation_message` hint seals (designs/messages-and-tasks.md
    /// §4.3): the message's id, the session that sent it (none from the
    /// owner's terminal) and the start of its text, cut by the host as a
    /// `task_status` hint's detail is (at most 256 bytes, no control or
    /// format character, perhaps empty). The whole message is read over the
    /// host's channel.
    pub struct AstationMessageInfo {
        pub message_id: String,
        pub from_session: Option<String>,
        pub text: String,
    }
}

/// A verified `astation_message` hint (only `verify_astation_message_hint`
/// makes one).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct AstationMessageHint {
    hint: CoreAstationMessageHint,
}

impl AstationMessageHint {
    pub(crate) fn open_with(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &str,
        device_id: &str,
    ) -> Result<AstationMessageInfo> {
        let plain = self
            .hint
            .open(provider, &KeyId::new(enc_key_id), device_id)?;
        Ok(AstationMessageInfo {
            message_id: plain.message_id,
            from_session: plain.from_session,
            text: plain.text,
        })
    }
}

/// §R9.9's verification of an `astation_message` hint with the verifier's
/// log and wall clock, in a `task_status` hint's order: exact fields (an
/// unknown field, another `kind`, a `hint_id` that isn't a lowercase UUID
/// v4: `malformed`), the host's newest key, binding, the window
/// (`expires_at` after `created_at` by at most 15 minutes:
/// `invalid_times`), skew (the verifier's rule), staleness (`expires_at +
/// 300 s`). `Push{code}` otherwise. Every other kind is `malformed` here,
/// and this kind for theirs.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_astation_message_hint(
    hint_json: String,
    log: Arc<MembershipLog>,
    now_ms: u64,
    verifier: PushVerifier,
) -> Result<Arc<AstationMessageHint>> {
    let object = signed(&hint_json)?;
    let verifier = match verifier {
        PushVerifier::Client => Verifier::Client,
        PushVerifier::Relay => Verifier::Relay,
    };
    let hint = CoreAstationMessageHint::verify(&object, &log.lock(), now_ms, verifier)?;
    Ok(Arc::new(AstationMessageHint { hint }))
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl AstationMessageHint {
    /// What the hint is about, by its `hint_id` (the message's own id is in
    /// the sealed part only: `open`): the notification collapses on it.
    pub fn hint(&self) -> TaskHintRef {
        self.hint.key().into()
    }

    /// The member device the hint is for.
    pub fn device_id(&self) -> String {
        self.hint.device_id().to_owned()
    }

    /// The id of that device's `enc_key` the hint is sealed to.
    pub fn enc_kid(&self) -> String {
        self.hint.enc_kid().to_owned()
    }

    pub fn sealed_hash(&self) -> String {
        self.hint.sealed_hash().to_hex()
    }

    pub fn created_at(&self) -> u64 {
        self.hint.created_at()
    }

    pub fn expires_at(&self) -> u64 {
        self.hint.expires_at()
    }

    /// The hint's `push_ack` entry (canonical JSON).
    pub fn ack_json(&self) -> String {
        ack_json(&self.hint.identity())
    }

    /// The hint in canonical JSON (what to forward or store).
    pub fn json(&self) -> String {
        object_json(self.hint.object())
    }

    /// The sealed part is the one `sealed_hash` names.
    pub fn check_sealed(&self) -> Result<()> {
        Ok(self.hint.check_sealed()?)
    }
}

#[cfg(feature = "uniffi")]
#[uniffi::export]
impl AstationMessageHint {
    /// Opens the sealed part with this device's `enc_key` (`enc_key_id` in
    /// the provider) as `device_id`: the message's id, its sending session
    /// and the start of its text. Refused before anything is opened for
    /// another device or key.
    pub fn open(
        &self,
        provider: Arc<dyn crate::provider::AppKeyProvider>,
        enc_key_id: String,
        device_id: String,
    ) -> Result<AstationMessageInfo> {
        self.open_with(
            &crate::provider::Platform(provider),
            &enc_key_id,
            &device_id,
        )
    }
}

#[cfg(all(feature = "host", feature = "uniffi"))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn sign_astation_message_hint_with(
    provider: &dyn KeyProvider,
    host_key_id: &str,
    hint: &TaskHintRef,
    created_at: u64,
    expires_at: u64,
    device_id: &str,
    enc_key: &PublicKeyData,
    plain: &AstationMessageInfo,
    ikm_e: Option<Vec<u8>>,
) -> Result<String> {
    let key = TaskHintKey {
        account_id: hint.account_id.clone(),
        genesis_hash: hash_of(&hint.genesis_hash)?.to_hex(),
        host_id: hint.host_id.clone(),
        host_trust_gen: hint.host_trust_gen,
        hint_id: hint.hint_id.clone(),
    };
    let host = KeyId::new(host_key_id);
    let enc_key = enc_key.to_key()?;
    let plain = push::AstationMessagePlain {
        message_id: plain.message_id.clone(),
        from_session: plain.from_session.clone(),
        text: plain.text.clone(),
    };
    let object = match ikm_e {
        None => push::astation_message_hint(
            provider, &host, &key, created_at, expires_at, device_id, &enc_key, &plain,
        )?,
        #[cfg(feature = "test-vectors")]
        Some(ikm) => {
            let ikm: [u8; 32] = ikm
                .as_slice()
                .try_into()
                .map_err(|_| AtemError::malformed("ikm_e is 32 bytes"))?;
            push::astation_message_hint_with_ikm(
                provider, &host, &key, created_at, expires_at, device_id, &enc_key, &plain, &ikm,
            )?
        }
        #[cfg(not(feature = "test-vectors"))]
        Some(_) => return Err(AtemError::malformed("ikm_e is for the vectors only")),
    };
    Ok(object_json(&object))
}

/// Host role (feature `host`, never in an app build): one
/// `astation_message` hint for the member device `device_id` (a native
/// member holding `manage` at the head), the message's id, sending session
/// and text sealed to its `enc_key`, signed with `host_channel_key`.
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_astation_message_hint(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    hint: TaskHintRef,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    plain: AstationMessageInfo,
) -> Result<String> {
    sign_astation_message_hint_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &hint,
        created_at,
        expires_at,
        &device_id,
        &enc_key,
        &plain,
        None,
    )
}

/// `sign_astation_message_hint` with the HPKE ephemeral
/// `DeriveKeyPair(ikm_e)`: the known-answer vectors only (features `host`
/// and `test-vectors`).
#[cfg(all(feature = "uniffi", feature = "host", feature = "test-vectors"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_astation_message_hint_with_ikm(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    hint: TaskHintRef,
    created_at: u64,
    expires_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    plain: AstationMessageInfo,
    ikm_e: Vec<u8>,
) -> Result<String> {
    sign_astation_message_hint_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &hint,
        created_at,
        expires_at,
        &device_id,
        &enc_key,
        &plain,
        Some(ikm_e),
    )
}

/// The stages for one recipient and when each is due (signed `created_at`
/// only).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn push_stages(created_at: u64, recipient_: PushRecipient) -> Vec<PushStageDue> {
    push::stages(created_at, recipient(&recipient_))
        .into_iter()
        .map(|(stage, due)| PushStageDue {
            stage: stage_info(stage),
            due,
            provider_push: stage.is_provider_push(),
        })
        .collect()
}

/// Whether a stage is sent at `now` (due, before the 15 s guard, not
/// resolved, and for the mobile stage not seen).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn push_send_now(
    stage: PushStage,
    due: u64,
    now: u64,
    expires_at: u64,
    resolved: bool,
    seen: bool,
) -> bool {
    push::send_now(stage_of(stage), due, now, expires_at, resolved, seen)
}

/// The provider guard: `expires_at − 15 s`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn push_guard(expires_at: u64) -> u64 {
    push::guard(expires_at)
}

/// The next time something may become due for this recipient.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn push_next_due(
    created_at: u64,
    expires_at: u64,
    recipient_: PushRecipient,
    sent: Vec<PushStage>,
    now: u64,
) -> Option<u64> {
    let sent: BTreeSet<Stage> = sent.into_iter().map(stage_of).collect();
    push::next_due(created_at, expires_at, recipient(&recipient_), &sent, now)
}

/// Verifies a host-signed seen (exact fields, signature, binding).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_seen(seen_json: String, log: Arc<MembershipLog>) -> Result<SeenInfo> {
    let seen = Seen::verify(&signed(&seen_json)?, &log.lock())?;
    Ok(SeenInfo {
        approval: seen.key().into(),
        created_at: seen.created_at(),
        device_id: seen.device_id().into(),
        seen_at: seen.seen_at(),
    })
}

/// Whether a seen falls in its open's window (same `created_at`, `seen_at`
/// within −300 s … +1200 s).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn seen_in_window(
    seen_json: String,
    log: Arc<MembershipLog>,
    open_created_at: u64,
) -> Result<bool> {
    let seen = Seen::verify(&signed(&seen_json)?, &log.lock())?;
    Ok(seen.in_window(open_created_at))
}

/// A seen's `push_ack` entry.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn seen_ack_json(seen_json: String, log: Arc<MembershipLog>) -> Result<String> {
    let seen = Seen::verify(&signed(&seen_json)?, &log.lock())?;
    Ok(ack_json(&seen.identity()))
}

/// `{"type":"relay","op":"push_ack","acks":[…]}` from ack entries.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn push_ack_message(acks: Vec<String>) -> Result<String> {
    let identities = acks
        .iter()
        .map(|a| Ok(Identity::from_ack(&strict(a)?)?))
        .collect::<Result<Vec<_>>>()?;
    canonical(&push::push_ack(&identities))
}

/// The ack entries a `push_ack` names (entries that don't parse ack
/// nothing).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn parse_push_ack(message_json: String) -> Result<Vec<String>> {
    Ok(push::parse_push_ack(&strict(&message_json)?)
        .iter()
        .map(ack_json)
        .collect())
}

#[cfg(feature = "host")]
pub(crate) fn sign_seen_with(
    provider: &dyn KeyProvider,
    host_key_id: &str,
    approval: &ApprovalRef,
    created_at: u64,
    device_id: &str,
    seen_at: u64,
) -> Result<String> {
    let object = push::seen(
        provider,
        &KeyId::new(host_key_id),
        &approval.to_key()?,
        safe_int(created_at, "created_at")?,
        device_id,
        safe_int(seen_at, "seen_at")?,
    )?;
    Ok(object_json(&object))
}

/// Host role (feature `host`, never in an app build): signs a seen for
/// `device_id` with `host_channel_key`.
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
pub fn sign_seen(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    approval: ApprovalRef,
    created_at: u64,
    device_id: String,
    seen_at: u64,
) -> Result<String> {
    sign_seen_with(
        &crate::provider::Platform(provider),
        &host_key_id,
        &approval,
        created_at,
        &device_id,
        seen_at,
    )
}

fn grant_info(grant: &BrowserGrant) -> BrowserGrantInfo {
    BrowserGrantInfo {
        grant_id: grant.grant_id.clone(),
        account_id: grant.account_id.clone(),
        genesis_hash: grant.genesis_hash.to_hex(),
        issuer: grant.issuer.clone(),
        browser_key: (&grant.browser_key).into(),
        host_id: grant.host_id.clone(),
        host_trust_gen: grant.host_trust_gen,
        session_id: grant.session_id.clone(),
        // The wire's order: a set, sorted by bytes.
        ops: {
            let mut ops: Vec<String> = grant.ops.iter().map(|o| o.as_str().to_owned()).collect();
            ops.sort();
            ops
        },
        issued_at: grant.issued_at,
        expires_at: grant.expires_at,
        grant_hash: grant.grant_hash().to_hex(),
    }
}

/// Parses a browser grant strictly (exact fields, P-256 browser key, known
/// ops). Its authority is the host's to judge.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn parse_browser_grant(grant_json: String) -> Result<BrowserGrantInfo> {
    Ok(grant_info(&BrowserGrant::parse(signed(&grant_json)?)?))
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn issue_browser_grant_with(
    log: &MembershipLog,
    provider: &dyn KeyProvider,
    issuer_key_id: &str,
    issuer: &str,
    browser_key: &PublicKeyData,
    host_id: &str,
    host_trust_gen: u64,
    session_id: Option<&str>,
    ops: &[String],
    issued_at: u64,
    expires_at: u64,
) -> Result<String> {
    let ops: BTreeSet<Op> = ops
        .iter()
        .map(|o| Op::parse(o).ok_or_else(|| AtemError::malformed("unknown op")))
        .collect::<Result<_>>()?;
    // A copy of the log: no binding lock is held while the provider asks
    // the owner to confirm the grant.
    let log = log.lock().clone();
    let body = BrowserGrant::body(
        &log,
        &atem_client::session::new_id(),
        issuer,
        &browser_key.to_key()?,
        host_id,
        safe_int(host_trust_gen, "host_trust_gen")?,
        session_id,
        &ops,
        safe_int(issued_at, "issued_at")?,
        safe_int(expires_at, "expires_at")?,
    );
    let grant = BrowserGrant::issue(&log, provider, &KeyId::new(issuer_key_id), body)?;
    Ok(object_json(&grant.object))
}

/// A phone issues a browser grant (the QR): a native member with `control`
/// signs it with its `auth_key` (purpose `BrowserGrant`, a fresh
/// confirmation). `ops` must contain `view`; at most 1 h.
#[cfg(feature = "uniffi")]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn issue_browser_grant(
    log: Arc<MembershipLog>,
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    issuer_key_id: String,
    issuer: String,
    browser_key: PublicKeyData,
    host_id: String,
    host_trust_gen: u64,
    session_id: Option<String>,
    ops: Vec<String>,
    issued_at: u64,
    expires_at: u64,
) -> Result<String> {
    issue_browser_grant_with(
        &log,
        &crate::provider::Platform(provider),
        &issuer_key_id,
        &issuer,
        &browser_key,
        &host_id,
        host_trust_gen,
        session_id.as_deref(),
        &ops,
        issued_at,
        expires_at,
    )
}
