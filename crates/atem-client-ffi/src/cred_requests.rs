//! Credential requests and a host's lock state (`atem_client::credentials`'
//! `CredRequest`, `atem_client::push`'s `cred_requested` hint,
//! `atem_client::session::creds`; designs/credentials.md "Requests", "Lock
//! states").
//!
//! - **An access request** (`CredRequest`: what `atem cred request` asks the
//!   managers), read strictly by `cred_request_read`. It reaches a custodian
//!   in the `cred_requested` push hint: `verify_cred_request_hint` and
//!   `CredRequestHint`, whose `open` gives the request;
//!   `PushHintBook::offer_cred_request` keeps it (a resolved hint dominates
//!   its request's opens) and `is_cred_request_resolved` says whether to
//!   close its card; its `ack_json` goes through the same
//!   `push_ack_message`. It is another kind than the rest: their verifiers
//!   refuse it `malformed`, as this one refuses theirs.
//! - **Over a custodian's channel** (feature `host.creds`; the connection
//!   sends each and takes only the answer to what it asked):
//!   `ClientConnection::send_cred_requests` (`cred_requests_result_read`),
//!   `send_cred_answer` (`cred_answer_result_read`), `send_host_lock` with
//!   a statement of `HostLockRequest` (`host_lock_result_read`) and
//!   `send_unlock_begin` (`unlock_pending_read`). Refusals arrive as
//!   `ClientEvent::Error` with `re` the request's `id`:
//!   `unsupported_version` (no `host.creds`), `invalid_request`, `forbidden`
//!   (not a custodian at the host's head), `stale_target` (`unlock_begin` on
//!   a host that is `unlocked`).
//! - **The lock state**, `CredState`: whether the host's keys are open, and
//!   for whom. The welcome gives it (`WelcomeInfo.cred`), and each change
//!   arrives as `ClientEvent::CredChanged`.
//! - **The host's side** (feature `host`, never in an app build): the
//!   request's builder and its hints', the readers of the four requests and
//!   the builders of their answers, the lock state's builder.
//!
//! What a reader refuses is `Invalid{malformed}` (`not_strict_json` for JSON
//! that isn't strict), a hint `Push{code}`.
use std::sync::Arc;

use atem_client::account_key::SignedStatement;
use atem_client::credentials as core;
use atem_client::provider::{KeyId, KeyProvider};
use atem_client::push::{self, CredRequestHintState as CoreState, EpisodeKey, Verifier};
use atem_client::session::creds as ops;

use crate::credentials::CredSigned;
use crate::custody::session_data;
#[cfg(feature = "host")]
use crate::encoding::canonical;
use crate::encoding::{hash_of, signed, strict};
use crate::error::{AtemError, Result};
use crate::log::{MembershipLog, object_json};
use crate::push::ack_json;
#[cfg(all(feature = "host", feature = "uniffi"))]
use crate::types::PublicKeyData;
use crate::types::PushVerifier;

// ------------------------------------------------------ an access request

io_record! {
    /// One request for access to a credential.
    pub struct CredRequest {
        /// A UUID v4 the host made.
        pub request_id: String,
        /// The credential: a reference, a service or an App ID.
        pub reference: String,
        /// Why the agent or the person asks, in one line.
        pub why: String,
        /// The asking session; none from a terminal.
        pub session_id: Option<String>,
        /// The session's group, when it has one.
        pub group_id: Option<String>,
        /// The session's repo key, when it has one.
        pub repo: Option<String>,
        pub created_at: u64,
        /// `created_at` + 24 hours.
        pub expires_at: u64,
    }
}

fn request_info(r: &core::CredRequest) -> CredRequest {
    CredRequest {
        request_id: r.request_id.clone(),
        reference: r.reference.clone(),
        why: r.why.clone(),
        session_id: r.session_id.clone(),
        group_id: r.group_id.clone(),
        repo: r.repo.clone(),
        created_at: r.created_at,
        expires_at: r.expires_at,
    }
}

#[cfg(feature = "host")]
fn request_of(r: &CredRequest) -> core::CredRequest {
    core::CredRequest {
        request_id: r.request_id.clone(),
        reference: r.reference.clone(),
        why: r.why.clone(),
        session_id: r.session_id.clone(),
        group_id: r.group_id.clone(),
        repo: r.repo.clone(),
        created_at: r.created_at,
        expires_at: r.expires_at,
    }
}

fn malformed(refusal: core::Refusal) -> AtemError {
    AtemError::malformed(&refusal.reason)
}

/// An access request read strictly from its JSON (designs/credentials.md
/// "Requests": exactly the table's members, each by its rule).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_request_read(json: String) -> Result<CredRequest> {
    let request = core::CredRequest::from_json(&strict(&json)?).map_err(malformed)?;
    Ok(request_info(&request))
}

/// Host role (feature `host`): a request's canonical JSON, checked by the
/// reader's own rules.
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_request_json(request: CredRequest) -> Result<String> {
    let request = core::CredRequest::new(request_of(&request)).map_err(malformed)?;
    canonical(&request.to_json())
}

// ------------------------------------------------- the cred_requested hint

io_record! {
    /// The access request a `cred_requested` hint is about: its
    /// `request_id` within the host's account, genesis and trust generation.
    pub struct CredRequestRef {
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub request_id: String,
    }
}

io_unit_enum! {
    /// Why a request ended: a resolved hint's `reason`.
    pub enum CredRequestReason {
        /// A manager gave the access.
        Approved,
        /// The owner denied it.
        Denied,
        /// Its 24 hours passed, or its session ended.
        Ended,
    }
}

data_enum! {
    /// A `cred_requested` hint's own part: an open's custodian and seal, or
    /// a resolved hint's reason and time (it closes every custodian's card).
    pub enum CredRequestHintStateInfo {
        Open { device_id: String, enc_kid: String, sealed_hash: String },
        Resolved { reason: CredRequestReason, resolved_at: u64 },
    }
}

impl From<&EpisodeKey> for CredRequestRef {
    fn from(k: &EpisodeKey) -> Self {
        CredRequestRef {
            account_id: k.account_id.clone(),
            genesis_hash: k.genesis_hash.clone(),
            host_id: k.host_id.clone(),
            host_trust_gen: k.host_trust_gen,
            request_id: k.id.clone(),
        }
    }
}

impl CredRequestRef {
    pub(crate) fn to_key(&self) -> Result<EpisodeKey> {
        Ok(EpisodeKey {
            account_id: self.account_id.clone(),
            genesis_hash: hash_of(&self.genesis_hash)?.to_hex(),
            host_id: self.host_id.clone(),
            host_trust_gen: self.host_trust_gen,
            id: self.request_id.clone(),
        })
    }
}

/// A verified `cred_requested` hint (only `verify_cred_request_hint` makes
/// one).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct CredRequestHint {
    pub(crate) hint: push::CredRequestHint,
}

impl CredRequestHint {
    pub(crate) fn open_with(
        &self,
        provider: &dyn KeyProvider,
        enc_key_id: &str,
        device_id: &str,
    ) -> Result<CredRequest> {
        let request = self
            .hint
            .open(provider, &KeyId::new(enc_key_id), device_id)?;
        Ok(request_info(&request))
    }
}

/// §R9.9's verification of a `cred_requested` hint with the verifier's log
/// and wall clock, in an open approval hint's order: exact fields (an
/// unknown field, another `kind` or `state`, another kind's ids, a `reason`
/// no request ends with, a `request_id` that isn't a lowercase UUID v4:
/// `malformed`), the host's newest key, binding, the window (`expires_at`
/// after `created_at` by at most 15 minutes: `invalid_times`), skew (the
/// verifier's rule; the relay's only for an open), staleness (`expires_at +
/// 300 s`). `Push{code}` otherwise.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_cred_request_hint(
    hint_json: String,
    log: Arc<MembershipLog>,
    now_ms: u64,
    verifier: PushVerifier,
) -> Result<Arc<CredRequestHint>> {
    let object = signed(&hint_json)?;
    let verifier = match verifier {
        PushVerifier::Client => Verifier::Client,
        PushVerifier::Relay => Verifier::Relay,
    };
    let hint = push::CredRequestHint::verify(&object, &log.lock(), now_ms, verifier)?;
    Ok(Arc::new(CredRequestHint { hint }))
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl CredRequestHint {
    /// The request it is about.
    pub fn request(&self) -> CredRequestRef {
        self.hint.key().into()
    }

    pub fn state(&self) -> CredRequestHintStateInfo {
        match self.hint.state() {
            CoreState::Open {
                device_id,
                enc_kid,
                sealed_hash,
            } => CredRequestHintStateInfo::Open {
                device_id: device_id.clone(),
                enc_kid: enc_kid.clone(),
                sealed_hash: sealed_hash.to_hex(),
            },
            CoreState::Resolved {
                reason,
                resolved_at,
            } => CredRequestHintStateInfo::Resolved {
                reason: match reason {
                    push::CredRequestReason::Approved => CredRequestReason::Approved,
                    push::CredRequestReason::Denied => CredRequestReason::Denied,
                    push::CredRequestReason::Ended => CredRequestReason::Ended,
                },
                resolved_at: *resolved_at,
            },
        }
    }

    pub fn created_at(&self) -> u64 {
        self.hint.created_at()
    }

    /// When the hint ends (15 minutes after `created_at`); the request
    /// itself stays open on the host (`send_cred_requests`).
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
impl CredRequestHint {
    /// The custodian opens an open hint with this device's `enc_key`
    /// (`enc_key_id` in the provider) as `device_id`: the request itself.
    /// Refused before anything is opened for another device or key, or a
    /// resolved hint, and after it for a sealed request that isn't the
    /// hint's (`Invalid{malformed}`).
    pub fn open(
        &self,
        provider: Arc<dyn crate::provider::AppKeyProvider>,
        enc_key_id: String,
        device_id: String,
    ) -> Result<CredRequest> {
        self.open_with(
            &crate::provider::Platform(provider),
            &enc_key_id,
            &device_id,
        )
    }
}

/// Host role (feature `host`, never in an app build): one open
/// `cred_requested` hint for the custodian `device_id`, `request` sealed to
/// its `enc_key`, signed with `host_channel_key`; its window is 15 minutes
/// from `created_at`.
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_cred_request_hint(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    about: CredRequestRef,
    created_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    request: CredRequest,
) -> Result<String> {
    let object = push::CredRequestHint::sign_open(
        &crate::provider::Platform(provider),
        &KeyId::new(&host_key_id),
        &about.to_key()?,
        created_at,
        created_at.saturating_add(push::MAX_HINT_LIFETIME_MS),
        &device_id,
        &enc_key.to_key()?,
        &request_of(&request),
    )?;
    Ok(object_json(&object))
}

/// `sign_cred_request_hint` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`:
/// the known-answer vectors only (features `host` and `test-vectors`).
#[cfg(all(feature = "uniffi", feature = "host", feature = "test-vectors"))]
#[uniffi::export]
#[allow(clippy::too_many_arguments)]
pub fn sign_cred_request_hint_with_ikm(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    about: CredRequestRef,
    created_at: u64,
    device_id: String,
    enc_key: PublicKeyData,
    request: CredRequest,
    ikm_e: Vec<u8>,
) -> Result<String> {
    let ikm: [u8; 32] = ikm_e
        .as_slice()
        .try_into()
        .map_err(|_| AtemError::malformed("ikm_e is 32 bytes"))?;
    let object = push::CredRequestHint::sign_open_with_ikm(
        &crate::provider::Platform(provider),
        &KeyId::new(&host_key_id),
        &about.to_key()?,
        created_at,
        created_at.saturating_add(push::MAX_HINT_LIFETIME_MS),
        &device_id,
        &enc_key.to_key()?,
        &request_of(&request),
        &ikm,
    )?;
    Ok(object_json(&object))
}

/// Host role (feature `host`, never in an app build): a request's resolved
/// hint (why it ended and when; its window starts there).
#[cfg(all(feature = "uniffi", feature = "host"))]
#[uniffi::export]
pub fn sign_cred_request_resolved_hint(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    host_key_id: String,
    about: CredRequestRef,
    reason: CredRequestReason,
    resolved_at: u64,
) -> Result<String> {
    let object = push::CredRequestHint::sign_resolved(
        &crate::provider::Platform(provider),
        &KeyId::new(&host_key_id),
        &about.to_key()?,
        resolved_at,
        resolved_at.saturating_add(push::MAX_HINT_LIFETIME_MS),
        match reason {
            CredRequestReason::Approved => push::CredRequestReason::Approved,
            CredRequestReason::Denied => push::CredRequestReason::Denied,
            CredRequestReason::Ended => push::CredRequestReason::Ended,
        },
        resolved_at,
    )?;
    Ok(object_json(&object))
}

// ---------------------------------------------------- the host.creds ops

io_unit_enum! {
    /// The owner's answer to an access request: where the manager wrote the
    /// credential, or its denial.
    pub enum CredAnswer {
        /// This session.
        Session,
        /// This repo.
        Repo,
        /// This group.
        Group,
        /// This host.
        Host,
        /// Every host.
        Global,
        Denied,
    }
}

record! {
    /// A `cred_requests_result`: the open requests, oldest first, at most
    /// 64.
    pub struct CredRequestsResult {
        pub id: String,
        /// The `cred_requests`' `id`.
        pub re: String,
        pub requests: Vec<CredRequest>,
    }
}

io_unit_enum! {
    /// What the host did with an answer.
    pub enum CredAnswerOutcome {
        /// The request's first answer: it stays.
        Recorded,
        /// The request already had an answer, or had ended.
        Ended,
    }
}

record! {
    /// A `cred_answer_result`.
    pub struct CredAnswerResult {
        pub id: String,
        /// The `cred_answer`'s `id`.
        pub re: String,
        pub request_id: String,
        pub outcome: CredAnswerOutcome,
    }
}

record! {
    /// A `host_lock_result`: the counter of the newest lock statement the
    /// host applied.
    pub struct HostLockResult {
        pub id: String,
        /// The `host_lock`'s `id`.
        pub re: String,
        pub counter: u64,
    }
}

pub(crate) fn answer_of(a: CredAnswer) -> ops::CredAnswer {
    match a {
        CredAnswer::Session => ops::CredAnswer::Session,
        CredAnswer::Repo => ops::CredAnswer::Repo,
        CredAnswer::Group => ops::CredAnswer::Group,
        CredAnswer::Host => ops::CredAnswer::Host,
        CredAnswer::Global => ops::CredAnswer::Global,
        CredAnswer::Denied => ops::CredAnswer::Denied,
    }
}

/// A `cred_requests_result` read strictly from the message a
/// `ClientEvent::Family` carries.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_requests_result_read(message_json: String) -> Result<CredRequestsResult> {
    let data = session_data(&message_json)?;
    let result = ops::CredRequestsResult::from_data(&data).map_err(AtemError::malformed)?;
    Ok(CredRequestsResult {
        id: result.id,
        re: result.re,
        requests: result.requests.iter().map(request_info).collect(),
    })
}

/// A `cred_answer_result` read strictly from the message a
/// `ClientEvent::Family` carries.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_answer_result_read(message_json: String) -> Result<CredAnswerResult> {
    let data = session_data(&message_json)?;
    let result = ops::CredAnswerResult::from_data(&data).map_err(AtemError::malformed)?;
    Ok(CredAnswerResult {
        id: result.id,
        re: result.re,
        request_id: result.request_id,
        outcome: match result.outcome {
            ops::CredAnswerOutcome::Recorded => CredAnswerOutcome::Recorded,
            ops::CredAnswerOutcome::Ended => CredAnswerOutcome::Ended,
        },
    })
}

/// A `host_lock_result` read strictly from the message a
/// `ClientEvent::Family` carries.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_lock_result_read(message_json: String) -> Result<HostLockResult> {
    let data = session_data(&message_json)?;
    let result = ops::HostLockResult::from_data(&data).map_err(AtemError::malformed)?;
    Ok(HostLockResult {
        id: result.id,
        re: result.re,
        counter: result.counter,
    })
}

#[cfg(feature = "host")]
data_enum! {
    /// One of the four requests as the host reads it (feature `host`).
    pub enum CredsRequest {
        CredRequests { id: String },
        CredAnswer { id: String, request_id: String, answer: CredAnswer },
        HostLock { id: String, lock: CredSigned },
        UnlockBegin { id: String },
    }
}

/// Host role (feature `host`): one of the four requests as the host reads
/// it.
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn creds_request_read(message_json: String) -> Result<CredsRequest> {
    let request =
        ops::CredsRequest::decode(message_json.as_bytes()).map_err(AtemError::malformed)?;
    Ok(match request {
        ops::CredsRequest::Requests { id } => CredsRequest::CredRequests { id },
        ops::CredsRequest::Answer {
            id,
            request_id,
            answer,
        } => CredsRequest::CredAnswer {
            id,
            request_id,
            answer: match answer {
                ops::CredAnswer::Session => CredAnswer::Session,
                ops::CredAnswer::Repo => CredAnswer::Repo,
                ops::CredAnswer::Group => CredAnswer::Group,
                ops::CredAnswer::Host => CredAnswer::Host,
                ops::CredAnswer::Global => CredAnswer::Global,
                ops::CredAnswer::Denied => CredAnswer::Denied,
            },
        },
        ops::CredsRequest::HostLock { id, lock } => CredsRequest::HostLock {
            id,
            lock: CredSigned {
                statement: lock.statement,
                signature: lock.signature,
            },
        },
        ops::CredsRequest::UnlockBegin { id } => CredsRequest::UnlockBegin { id },
    })
}

/// Host role (feature `host`): the answer to the `cred_requests` `re`
/// (canonical JSON, a fresh `id`).
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_requests_result_message(re: String, requests: Vec<CredRequest>) -> Result<String> {
    let requests = requests.iter().map(request_of).collect();
    let result = ops::CredRequestsResult::new(&re, requests).map_err(AtemError::malformed)?;
    canonical(&result.to_json())
}

/// Host role (feature `host`): the answer to the `cred_answer` `re`
/// (canonical JSON, a fresh `id`).
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_answer_result_message(
    re: String,
    request_id: String,
    outcome: CredAnswerOutcome,
) -> Result<String> {
    let outcome = match outcome {
        CredAnswerOutcome::Recorded => ops::CredAnswerOutcome::Recorded,
        CredAnswerOutcome::Ended => ops::CredAnswerOutcome::Ended,
    };
    let result =
        ops::CredAnswerResult::new(&re, &request_id, outcome).map_err(AtemError::malformed)?;
    canonical(&result.to_json())
}

/// Host role (feature `host`): the answer to the `host_lock` `re` (canonical
/// JSON, a fresh `id`).
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_lock_result_message(re: String, counter: u64) -> Result<String> {
    let result = ops::HostLockResult::new(&re, counter).map_err(AtemError::malformed)?;
    canonical(&result.to_json())
}

pub(crate) fn statement_of(signed: CredSigned) -> SignedStatement {
    SignedStatement {
        statement: signed.statement,
        signature: signed.signature,
    }
}

// ------------------------------------------------------- the lock state

io_data_enum! {
    /// Whether a host's keys are open, and for whom.
    pub enum LockState {
        /// The keys are sealed: agents see the names and can use no
        /// credential.
        Locked,
        /// The keys are open.
        Unlocked,
        /// Locked, except for these sessions.
        Session { sessions: Vec<String> },
    }
}

io_unit_enum! {
    /// What began the state.
    pub enum CredCause {
        /// The host started.
        Start,
        /// `atem cred lock` on the host.
        Command,
        /// A manager's lock statement.
        Manager,
        /// The last session it was open for ended.
        SessionEnd,
        /// The host was removed.
        Removed,
        /// A custodian's grant.
        Grant,
    }
}

io_data_enum! {
    /// Where a default set on the host counts.
    pub enum DefaultScope {
        /// The host's own.
        Host,
        Group { group_id: String },
        Session { session_id: String },
    }
}

io_record! {
    /// One default set on the host: what `service` alone means there.
    pub struct HostDefault {
        pub service: String,
        pub reference: String,
        pub scope: DefaultScope,
    }
}

io_record! {
    /// What a host has of the agent tools (`credentials`).
    pub struct HostTools {
        /// The version of the `atem.tools` row the host uses, or 0. While
        /// it is lower than the committed row's, the host hasn't looked
        /// yet.
        pub version: u64,
        /// The ids of the tools whose command isn't on the host, in the
        /// order agents see them, ticked or not.
        pub missing: Vec<String>,
    }
}

io_record! {
    /// A host's lock state.
    pub struct CredState {
        pub state: LockState,
        /// When it began, in ms on the host's clock.
        pub since: u64,
        pub cause: CredCause,
        /// The device id of the manager whose lock statement or grant caused
        /// it.
        pub by: Option<String>,
        /// The counter of the newest lock statement the host applied, or 0.
        pub lock: u64,
        /// The defaults set on the host, sorted by service ignoring ASCII
        /// case: one for each service and scope.
        pub defaults: Vec<HostDefault>,
        /// None only from a host that doesn't send its tools yet.
        pub tools: Option<HostTools>,
    }
}

pub(crate) fn state_info(s: &ops::CredState) -> CredState {
    CredState {
        state: match &s.state {
            ops::LockState::Locked => LockState::Locked,
            ops::LockState::Unlocked => LockState::Unlocked,
            ops::LockState::Session { sessions } => LockState::Session {
                sessions: sessions.clone(),
            },
        },
        since: s.since,
        cause: match s.cause {
            ops::CredCause::Start => CredCause::Start,
            ops::CredCause::Command => CredCause::Command,
            ops::CredCause::Manager => CredCause::Manager,
            ops::CredCause::SessionEnd => CredCause::SessionEnd,
            ops::CredCause::Removed => CredCause::Removed,
            ops::CredCause::Grant => CredCause::Grant,
        },
        by: s.by.clone(),
        lock: s.lock,
        defaults: s
            .defaults
            .iter()
            .map(|d| HostDefault {
                service: d.service.clone(),
                reference: d.reference.clone(),
                scope: match &d.scope {
                    ops::DefaultScope::Host => DefaultScope::Host,
                    ops::DefaultScope::Group { group_id } => DefaultScope::Group {
                        group_id: group_id.clone(),
                    },
                    ops::DefaultScope::Session { session_id } => DefaultScope::Session {
                        session_id: session_id.clone(),
                    },
                },
            })
            .collect(),
        tools: s.tools.as_ref().map(|tools| HostTools {
            version: tools.version,
            missing: tools.missing.clone(),
        }),
    }
}

/// Host role (feature `host`): a lock state's canonical JSON, checked by the
/// reader's own rules.
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_state_json(state: CredState) -> Result<String> {
    let state = ops::CredState::new(ops::CredState {
        state: match state.state {
            LockState::Locked => ops::LockState::Locked,
            LockState::Unlocked => ops::LockState::Unlocked,
            LockState::Session { sessions } => ops::LockState::Session { sessions },
        },
        since: state.since,
        cause: match state.cause {
            CredCause::Start => ops::CredCause::Start,
            CredCause::Command => ops::CredCause::Command,
            CredCause::Manager => ops::CredCause::Manager,
            CredCause::SessionEnd => ops::CredCause::SessionEnd,
            CredCause::Removed => ops::CredCause::Removed,
            CredCause::Grant => ops::CredCause::Grant,
        },
        by: state.by,
        lock: state.lock,
        defaults: state
            .defaults
            .into_iter()
            .map(|d| ops::HostDefault {
                service: d.service,
                reference: d.reference,
                scope: match d.scope {
                    DefaultScope::Host => ops::DefaultScope::Host,
                    DefaultScope::Group { group_id } => ops::DefaultScope::Group { group_id },
                    DefaultScope::Session { session_id } => {
                        ops::DefaultScope::Session { session_id }
                    }
                },
            })
            .collect(),
        tools: state.tools.map(|tools| ops::HostTools {
            version: tools.version,
            missing: tools.missing,
        }),
    })
    .map_err(AtemError::malformed)?;
    canonical(&state.to_json())
}

/// The vectors only (feature `test-vectors`): a `cred` state read strictly,
/// as the connection reads a welcome's and a `cred_changed`'s.
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn cred_state_read(json: String) -> Result<CredState> {
    let state = ops::CredState::from_json(&strict(&json)?).map_err(AtemError::malformed)?;
    Ok(state_info(&state))
}
