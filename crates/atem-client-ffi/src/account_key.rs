//! K rotation v2 (`atem_client::account_key`, `atem_client::session::keys`;
//! e2e-encryption.md "K rotation v2 (#234)"): what a manager (Mac, iPhone,
//! Android) signs to hand an account key `K` to a host, and the `host.keys`
//! ops it puts it with.
//!
//! - **The order**: `key_current_kid` (`kids[0]` of the newest `k_backup`;
//!   none: no key yet) and `key_listed_kids`.
//! - **Signing**: `key_state_request` (`enabling` or `on` for the current
//!   kid) and `key_grant_request` (a listed kid's `K` sealed to a host's
//!   device key, `K` never returned), each an immutable
//!   `KeyStatementRequest`: `signing_request(key_id)` with purpose
//!   `KeyState` or `KeyGrant`, both routine (no confirmation: owner
//!   decision 2026-12-20), then `finish(signature)`; or the
//!   synchronous `sign_key_statement`. The builder refuses before any
//!   signature what a host would refuse at the signer's head.
//! - **Reading**: `key_state_parse`, `key_grant_parse`, `key_check_state`
//!   (a state against the log, the host's steps 1 to 5), the wires'
//!   `key_grant_to_json`/`key_grant_from_json`, `key_grant_info`.
//! - **The migration report**: `key_verify_migration_report` (a custodian
//!   holding `K` checks a host's `key_info.migration` before it signs `on`).
//! - **The ops**: `keys_allowed`, `key_get_message`, `key_put_message`,
//!   `key_info_read`, `key_put_result_read` (send them with
//!   `ClientConnection::send_key_get` and `send_key_put`).
//!
//! Every refusal is `AtemError::Keys{code, detail}`: `code` the judgement's
//! (`malformed`, `signer_unknown`, `signer_not_p256`, `signer_not_manager`,
//! `bad_signature`, `mismatch`, `kid_not_listed`, `not_current_kid`,
//! `locked`, `open_failed`, `key_conflict`) or the signer's
//! `signing_failed`; but a reader given JSON that isn't strict answers
//! `Invalid{not_strict_json}`, as every other reader of the bindings does.
use std::sync::Arc;

use atem_client::account_key::{
    self as core, AccountStateV2, HostKeyIdentity, KGrantV2, KGrantWire, KeyMode, KeyNeed,
    KeyRefusal, KeySigned as CoreSigned, KeyStatement, KeyStatementRequest as CoreRequest,
    MigrationReport, SignedStatement,
};
use atem_client::encoding::Hash32;
use atem_client::provider::{KeyId, KeyProvider};
use atem_client::session::keys as ops;
use zeroize::Zeroizing;

use crate::encoding::{canonical, strict};
use crate::error::{AtemError, Result};
use crate::log::MembershipLog;
use crate::types::{LogHead, SignRequest};

io_unit_enum! {
    /// What a state says of its kid.
    pub enum KeyModeKind {
        /// The kid's migration started.
        Enabling,
        /// The migration finished: a field under an older kid is refused.
        On,
    }
}

io_unit_enum! {
    /// What a host needs (the `key_needed` hint's and `key_info`'s `need`).
    pub enum KeyNeedKind {
        /// The current kid's `K` isn't held: send a grant.
        Grant,
        /// The `K` is held and no state counts: send `enabling` (or `on`).
        State,
        /// `enabling` counts and the host's migration report is ready
        /// (`key_info.migration`): check it, then send `on`.
        On,
    }
}

io_record! {
    /// The host a grant is for: its `atem_device_id` and the X25519 device
    /// key its `key_info` gave over its channel (the device list doesn't
    /// carry it).
    pub struct KeyHost {
        pub device_id: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub device_pub: Vec<u8>,
    }
}

io_record! {
    /// A state as it travels: the statement's exact bytes and its 64-byte
    /// `r‖s` signature.
    pub struct KeySignedState {
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub statement: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub signature: Vec<u8>,
    }
}

io_record! {
    /// A grant as it travels (the `unlockGrant` shape): the statement's
    /// exact bytes, its signature, the HPKE encapsulated key and the
    /// ciphertext.
    pub struct KeyGrantWire {
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub statement: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub signature: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub encapped_key: Vec<u8>,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub ciphertext: Vec<u8>,
    }
}

data_enum! {
    /// A signed item, as `key_put` carries it.
    pub enum KeySigned {
        State { state: KeySignedState },
        Grant { grant: KeyGrantWire },
    }
}

record! {
    /// `atem-account-state-v2`'s fields.
    pub struct KeyStateFields {
        pub account: String,
        pub signer: String,
        pub mode: KeyModeKind,
        pub kid: String,
    }
}

record! {
    /// `atem-grant-v2`'s fields (`sealed_hash` 64 lowercase hex).
    pub struct KeyGrantFields {
        pub account: String,
        pub signer: String,
        pub device_id: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub device_pub: Vec<u8>,
        pub kid: String,
        pub sealed_hash: String,
    }
}

data_enum! {
    /// The statement a request holds, for the confirmation.
    pub enum KeyStatementInfo {
        State { fields: KeyStateFields },
        Grant { fields: KeyGrantFields },
    }
}

io_record! {
    /// A host's migration report (`key_info.migration`): the kid, the
    /// `enabling` statement's hash and the proof of `K` (64 lowercase hex
    /// each), and the rows the pass left (`remaining`, 0 to 2^53−1: memory
    /// rows, skill versions and vaults of a repo the host can't name; a host
    /// that used the repo or has it in a group finishes them). The proof
    /// binds `remaining`; a custodian takes it as given.
    pub struct KeyMigrationReport {
        pub kid: String,
        pub state_hash: String,
        pub remaining: u64,
        pub key_proof: String,
    }
}

pub(crate) fn mode_of(m: KeyModeKind) -> KeyMode {
    match m {
        KeyModeKind::Enabling => KeyMode::Enabling,
        KeyModeKind::On => KeyMode::On,
    }
}

pub(crate) fn mode_info(m: KeyMode) -> KeyModeKind {
    match m {
        KeyMode::Enabling => KeyModeKind::Enabling,
        KeyMode::On => KeyModeKind::On,
    }
}

pub(crate) fn need_info(n: KeyNeed) -> KeyNeedKind {
    match n {
        KeyNeed::Grant => KeyNeedKind::Grant,
        KeyNeed::State => KeyNeedKind::State,
        KeyNeed::On => KeyNeedKind::On,
    }
}

#[cfg(all(feature = "host", feature = "uniffi"))]
pub(crate) fn need_of(n: KeyNeedKind) -> KeyNeed {
    match n {
        KeyNeedKind::Grant => KeyNeed::Grant,
        KeyNeedKind::State => KeyNeed::State,
        KeyNeedKind::On => KeyNeed::On,
    }
}

fn state_fields(s: &AccountStateV2) -> KeyStateFields {
    KeyStateFields {
        account: s.account.clone(),
        signer: s.signer.clone(),
        mode: mode_info(s.mode),
        kid: s.kid.clone(),
    }
}

fn grant_fields(g: &KGrantV2) -> KeyGrantFields {
    KeyGrantFields {
        account: g.account.clone(),
        signer: g.signer.clone(),
        device_id: g.device_id.clone(),
        device_pub: g.device_pub.to_vec(),
        kid: g.kid.clone(),
        sealed_hash: g.sealed_hash.to_hex(),
    }
}

pub(crate) fn signed_state_of(s: &KeySignedState) -> SignedStatement {
    SignedStatement {
        statement: s.statement.clone(),
        signature: s.signature.clone(),
    }
}

pub(crate) fn grant_wire_of(g: &KeyGrantWire) -> KGrantWire {
    KGrantWire {
        statement: g.statement.clone(),
        signature: g.signature.clone(),
        encapped_key: g.encapped_key.clone(),
        ciphertext: g.ciphertext.clone(),
    }
}

fn grant_wire_info(g: &KGrantWire) -> KeyGrantWire {
    KeyGrantWire {
        statement: g.statement.clone(),
        signature: g.signature.clone(),
        encapped_key: g.encapped_key.clone(),
        ciphertext: g.ciphertext.clone(),
    }
}

fn signed_info(s: CoreSigned) -> KeySigned {
    match s {
        CoreSigned::State(s) => KeySigned::State {
            state: KeySignedState {
                statement: s.statement,
                signature: s.signature,
            },
        },
        CoreSigned::Grant(g) => KeySigned::Grant {
            grant: grant_wire_info(&g),
        },
    }
}

fn report_of(r: &KeyMigrationReport) -> Result<MigrationReport> {
    MigrationReport::from_json(&serde_json::json!({
        "kid": r.kid, "state_hash": r.state_hash, "remaining": r.remaining, "key_proof": r.key_proof,
    }))
    .ok_or_else(|| {
        keys_malformed("a migration report is {kid, state_hash, remaining (at most 2^53-1), key_proof}")
    })
}

fn report_info(r: &MigrationReport) -> KeyMigrationReport {
    KeyMigrationReport {
        kid: r.kid.clone(),
        state_hash: r.state_hash.to_hex(),
        remaining: r.remaining,
        key_proof: atem_client::encoding::hex(&r.key_proof),
    }
}

fn keys_malformed(detail: &str) -> AtemError {
    AtemError::Keys {
        code: "malformed".into(),
        detail: detail.into(),
    }
}

fn bytes32(v: &[u8], what: &str) -> Result<[u8; 32]> {
    v.try_into()
        .map_err(|_| keys_malformed(&format!("{what} is 32 bytes")))
}

fn host_of(log: &MembershipLog, host: &KeyHost) -> Result<HostKeyIdentity> {
    Ok(HostKeyIdentity {
        account_id: log.lock().account_id().to_owned(),
        device_id: host.device_id.clone(),
        device_pub: bytes32(&host.device_pub, "device_pub")?,
    })
}

// ------------------------------------------------------------ the order

/// The current kid at the log's head: `kids[0]` of the newest `k_backup`.
/// None: no key yet (nothing to rotate; a manager creates the key).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_current_kid(log: Arc<MembershipLog>) -> Option<String> {
    core::current_kid(&log.lock()).map(str::to_owned)
}

/// Every kid the newest `k_backup` lists, current first (a grant counts for
/// any of them).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_listed_kids(log: Arc<MembershipLog>) -> Vec<String> {
    core::listed_kids(&log.lock()).to_vec()
}

// ------------------------------------------------------------ signing

/// A statement waiting for its signature: checked against the signer's
/// log, held as its exact bytes (a grant with its seal). An immutable
/// handle.
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct KeyStatementRequest {
    request: CoreRequest,
}

impl KeyStatementRequest {
    pub(crate) fn state(
        log: &MembershipLog,
        signer: &str,
        mode: KeyModeKind,
        kid: &str,
    ) -> Result<Self> {
        let request = core::key_state_request(&log.lock(), signer, mode_of(mode), kid)?;
        Ok(KeyStatementRequest { request })
    }

    pub(crate) fn grant(
        log: &MembershipLog,
        signer: &str,
        host: &KeyHost,
        kid: &str,
        key: &[u8],
        ikm_e: Option<&[u8]>,
    ) -> Result<Self> {
        let host = host_of(log, host)?;
        let key = Zeroizing::new(bytes32(key, "a K")?);
        let list = log.lock();
        let request = match ikm_e {
            None => core::key_grant_request(&list, signer, &host, kid, &key)?,
            #[cfg(feature = "test-vectors")]
            Some(ikm) => core::key_grant_request_with_ikm(
                &list,
                signer,
                &host,
                kid,
                &key,
                &bytes32(ikm, "ikm_e")?,
            )?,
            #[cfg(not(feature = "test-vectors"))]
            Some(_) => return Err(keys_malformed("ikm_e is for the vectors only")),
        };
        Ok(KeyStatementRequest { request })
    }
}

/// A state of `kid` with `mode`, by `signer` (this app's device-list
/// `device_id`) at the log's head: `kid` must be the current kid. Refused
/// before any signature as a host would refuse it (`Keys{code}`): a frozen
/// log (`signer_not_manager`), the signer's class, a kid that isn't 8
/// lowercase hex (`malformed`), unlisted (`kid_not_listed`) or not current
/// (`not_current_kid`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_state_request(
    log: Arc<MembershipLog>,
    signer: String,
    mode: KeyModeKind,
    kid: String,
) -> Result<Arc<KeyStatementRequest>> {
    KeyStatementRequest::state(&log, &signer, mode, &kid).map(Arc::new)
}

/// A grant of `kid`'s `K` (`key`, 32 bytes, never returned) to `host` by
/// `signer` at the log's head, sealed with a fresh ephemeral. Take `host`
/// from the host's `key_info` over its channel. Refused before any
/// signature (`Keys{code}`): a frozen log, the signer's class, a host of
/// another account or not current in the log (`mismatch`), a kid the newest
/// `k_backup` doesn't list (`kid_not_listed`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_grant_request(
    log: Arc<MembershipLog>,
    signer: String,
    host: KeyHost,
    kid: String,
    key: Vec<u8>,
) -> Result<Arc<KeyStatementRequest>> {
    let key = Zeroizing::new(key);
    KeyStatementRequest::grant(&log, &signer, &host, &kid, &key, None).map(Arc::new)
}

/// `key_grant_request` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`: the
/// known-answer vectors only (feature `test-vectors`).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_grant_request_with_ikm(
    log: Arc<MembershipLog>,
    signer: String,
    host: KeyHost,
    kid: String,
    key: Vec<u8>,
    ikm_e: Vec<u8>,
) -> Result<Arc<KeyStatementRequest>> {
    let key = Zeroizing::new(key);
    KeyStatementRequest::grant(&log, &signer, &host, &kid, &key, Some(&ikm_e)).map(Arc::new)
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl KeyStatementRequest {
    /// The held statement's fields, for the confirmation.
    pub fn statement(&self) -> KeyStatementInfo {
        match self.request.statement() {
            KeyStatement::State(s) => KeyStatementInfo::State {
                fields: state_fields(s),
            },
            KeyStatement::Grant(g) => KeyStatementInfo::Grant {
                fields: grant_fields(g),
            },
        }
    }

    /// The held statement's exact bytes.
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.request.bytes().to_vec()
    }

    /// The manager signing it.
    pub fn signer(&self) -> String {
        self.request.signer().to_owned()
    }

    /// What `key_id` signs: purpose `KeyState` or `KeyGrant`, both routine,
    /// the statement as `input`, no `body_json`.
    pub fn signing_request(&self, key_id: String) -> SignRequest {
        crate::provider::sign_request(&KeyId::new(key_id), &self.request.signing_input())
    }

    /// The item a host takes: `signature` (64-byte `r‖s`, either S)
    /// normalized to low S once it verifies under the signer's key over the
    /// held statement (`Keys{bad_signature}` otherwise); a grant with its
    /// seal.
    pub fn finish(&self, signature: Vec<u8>) -> Result<KeySigned> {
        Ok(signed_info(self.request.finish(&signature)?))
    }
}

pub(crate) fn sign_key_statement_with(
    provider: &dyn KeyProvider,
    key_id: &str,
    request: &KeyStatementRequest,
) -> Result<KeySigned> {
    Ok(signed_info(core::sign_key_statement(
        provider,
        &KeyId::new(key_id),
        &request.request,
    )?))
}

/// The request signed at once by `key_id` through the app's provider: the
/// item, or `Keys{signing_failed}` when the provider declines (the owner
/// cancelled) or fails, `Keys{bad_signature}` when `key_id` isn't the
/// signer's key in the log.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn sign_key_statement(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    key_id: String,
    request: Arc<KeyStatementRequest>,
) -> Result<KeySigned> {
    sign_key_statement_with(&crate::provider::Platform(provider), &key_id, &request)
}

// ------------------------------------------------------------ reading

/// `atem-account-state-v2` read strictly (`Keys{malformed}` otherwise).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_state_parse(statement: Vec<u8>) -> Result<KeyStateFields> {
    Ok(state_fields(&AccountStateV2::parse(&statement)?))
}

/// `atem-grant-v2` read strictly (`Keys{malformed}` otherwise).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_grant_parse(statement: Vec<u8>) -> Result<KeyGrantFields> {
    Ok(grant_fields(&KGrantV2::parse(&statement)?))
}

/// A state judged against the log at its head, as a host would (steps 1 to
/// 5): its fields, or `Keys{code}` (`signer_unknown` and `kid_not_listed`
/// are what a host keeps pending).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_check_state(
    log: Arc<MembershipLog>,
    statement: Vec<u8>,
    signature: Vec<u8>,
) -> Result<KeyStateFields> {
    let signed = SignedStatement {
        statement,
        signature,
    };
    Ok(state_fields(&core::check_state(&log.lock(), &signed)?))
}

/// The seal's HPKE `info`: `enc(["atem-grant-info-v2", account, device_id,
/// device_pub, kid])`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_grant_info(
    account: String,
    device_id: String,
    device_pub: Vec<u8>,
    kid: String,
) -> Result<Vec<u8>> {
    Ok(core::k_grant_info(
        &account,
        &device_id,
        &bytes32(&device_pub, "device_pub")?,
        &kid,
    ))
}

/// A state's wire JSON (`{statement, signature}`, standard base64).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_state_to_json(state: KeySignedState) -> Result<String> {
    canonical(&signed_state_of(&state).to_json())
}

/// A grant's wire JSON (`{grant: {statement, signature}, encapped_key,
/// ciphertext}`, standard base64).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_grant_to_json(grant: KeyGrantWire) -> Result<String> {
    canonical(&grant_wire_of(&grant).to_json())
}

/// A grant's wire JSON read strictly: `Invalid{not_strict_json}` for JSON
/// that isn't strict, `Keys{malformed}` for a shape it refuses.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_grant_from_json(json: String) -> Result<KeyGrantWire> {
    Ok(grant_wire_info(&KGrantWire::from_json(&strict(&json)?)?))
}

/// A custodian's check of a host's migration report with `K` of `kid`
/// (constant time): the report answers exactly the `enabling` the custodian
/// expects (`kid`, and `state_hash`, 64 lowercase hex, the SHA-256 of that
/// statement's bytes: from `key_info.state` and the statement it signed or
/// read), and its proof is the one `K` gives for this account and host and
/// the report's own `remaining`, which the custodian takes as given (the
/// Station refuses `on` while a field under an older kid remains). Sign
/// `on` only after it holds, and once `remaining` is 0 (a host asks `on`
/// only then) or the app has sealed or deleted the rows it left.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_verify_migration_report(
    key: Vec<u8>,
    account: String,
    device_id: String,
    kid: String,
    state_hash: String,
    report: KeyMigrationReport,
) -> Result<bool> {
    let key = Zeroizing::new(bytes32(&key, "a K")?);
    let state_hash = Hash32::from_hex(&state_hash)
        .map_err(|_| keys_malformed("state_hash is 64 lowercase hex"))?;
    Ok(core::verify_migration_report(
        &key,
        &account,
        &device_id,
        &kid,
        &state_hash,
        &report_of(&report)?,
    ))
}

/// Host role and vectors (features `host`, `test-vectors`; never in an app
/// package): the migration report for `kid` under the `enabling` statement
/// hashing to `state_hash` (64 lowercase hex), with that kid's `K`, saying
/// it left `remaining` rows (at most 2^53−1).
#[cfg(any(feature = "host", feature = "test-vectors"))]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_migration_report(
    key: Vec<u8>,
    account: String,
    device_id: String,
    kid: String,
    state_hash: String,
    remaining: u64,
) -> Result<KeyMigrationReport> {
    let key = Zeroizing::new(bytes32(&key, "a K")?);
    let state_hash = Hash32::from_hex(&state_hash)
        .map_err(|_| keys_malformed("state_hash is 64 lowercase hex"))?;
    if remaining > core::MAX_REMAINING {
        return Err(keys_malformed("remaining is at most 2^53-1"));
    }
    Ok(report_info(&core::migration_report(
        &key,
        &account,
        &device_id,
        &kid,
        &state_hash,
        remaining,
    )))
}

// ------------------------------------------------------------ the ops

record! {
    /// `key_info.state`: the counting state.
    pub struct KeyCountingState {
        pub kid: String,
        pub mode: KeyModeKind,
    }
}

record! {
    /// A `key_info` (the host's answer to `key_get`): what a grant names,
    /// and what counts on the host at its committed head.
    pub struct KeyInfoMessage {
        pub id: String,
        /// The `key_get`'s `id`.
        pub re: String,
        /// The host's `atem_device_id`.
        pub device_id: String,
        /// Its X25519 device key: what a grant is sealed to.
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub device_pub: Vec<u8>,
        pub head: LogHead,
        pub current_kid: Option<String>,
        pub locked: bool,
        pub held: Vec<String>,
        pub lacking: Option<String>,
        pub state: Option<KeyCountingState>,
        pub need: Option<KeyNeedKind>,
        pub pending: u64,
        pub migration: Option<KeyMigrationReport>,
    }
}

unit_enum! {
    /// What the host did with one item.
    pub enum KeyItemOutcome {
        Applied,
        Duplicate,
        /// Kept: judged again when the host's list moves, or at its unlock.
        Pending,
        Refused,
    }
}

record! {
    /// One item's result: a code for `pending` and `refused`, an optional
    /// `detail` (service text).
    pub struct KeyItemResult {
        pub outcome: KeyItemOutcome,
        pub code: Option<String>,
        pub detail: Option<String>,
    }
}

record! {
    /// A `key_put_result` (the host's answer to `key_put`): `state` exactly
    /// when the put had one, one result per grant in its order.
    pub struct KeyPutResultInfo {
        pub id: String,
        /// The `key_put`'s `id`.
        pub re: String,
        pub state: Option<KeyItemResult>,
        pub grants: Vec<KeyItemResult>,
    }
}

/// Whether a host whose welcome lists `features` serves `key_get` and
/// `key_put` (`host.keys`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn keys_allowed(features: Vec<String>) -> bool {
    ops::keys_allowed(&features)
}

/// `key_get{id}`'s message (canonical JSON). Send it with
/// `ClientConnection::send_key_get`, which mints the `id` and tracks the
/// answer.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_get_message(id: String) -> Result<String> {
    let text = canonical(&ops::key_get(&id))?;
    ops::KeyGet::decode(text.as_bytes()).map_err(keys_malformed)?;
    Ok(text)
}

/// `key_put{id, state?, grants}`'s message (canonical JSON), read back by
/// the host's own reader (`Keys{malformed}` for one it would refuse: no
/// item, more than 8 grants, a field over 1 KiB). Send it with
/// `ClientConnection::send_key_put`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_put_message(
    id: String,
    state: Option<KeySignedState>,
    grants: Vec<KeyGrantWire>,
) -> Result<String> {
    let state = state.as_ref().map(signed_state_of);
    let grants: Vec<KGrantWire> = grants.iter().map(grant_wire_of).collect();
    let text = canonical(&ops::key_put(&id, state.as_ref(), &grants))?;
    ops::KeyPut::decode(text.as_bytes()).map_err(keys_malformed)?;
    Ok(text)
}

/// A session message's `data`, as custody's readers take it: JSON that
/// isn't strict is `Invalid{not_strict_json}` (the bindings' one rule for
/// every reader), a shape the reader refuses `Keys{malformed}`.
fn session_data(message_json: &str) -> Result<serde_json::Value> {
    let value = strict(message_json)?;
    match value.as_object() {
        Some(o) if o.len() == 2 && value["type"] == "session" && value["data"].is_object() => {
            Ok(value["data"].clone())
        }
        _ => Err(keys_malformed("not a session message")),
    }
}

/// A `key_info` read strictly from the message a `ClientEvent::Family`
/// carries (its fields consistent with each other): `Invalid{not_strict_json}`
/// for JSON that isn't strict, `Keys{malformed}` for a shape it refuses.
/// The connection already refused one naming another device
/// than the welcome's. Its refusals arrive as `ClientEvent::Error`:
/// `forbidden` (not a custodian at the host's head), `invalid_request`,
/// `unsupported_version` (no `host.keys`), `busy` (the cred agent
/// unavailable, too many key calls).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_info_read(message_json: String) -> Result<KeyInfoMessage> {
    let data = session_data(&message_json)?;
    let info = ops::KeyInfo::from_data(&data).map_err(keys_malformed)?;
    Ok(KeyInfoMessage {
        id: info.id,
        re: info.re,
        device_id: info.device_id,
        device_pub: info.device_pub.to_vec(),
        head: LogHead {
            seq: info.head.seq,
            hash: info.head.hash.to_hex(),
        },
        current_kid: info.current_kid,
        locked: info.locked,
        held: info.held,
        lacking: info.lacking,
        state: info.state.map(|s| KeyCountingState {
            kid: s.kid,
            mode: mode_info(s.mode),
        }),
        need: info.need.map(need_info),
        pending: info.pending,
        migration: info.migration.as_ref().map(report_info),
    })
}

/// The host a grant is for, from its `key_info`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_info_host(info: KeyInfoMessage) -> KeyHost {
    KeyHost {
        device_id: info.device_id,
        device_pub: info.device_pub,
    }
}

fn item_info(r: &ops::ItemResult) -> KeyItemResult {
    KeyItemResult {
        outcome: match r.outcome {
            ops::ItemOutcome::Applied => KeyItemOutcome::Applied,
            ops::ItemOutcome::Duplicate => KeyItemOutcome::Duplicate,
            ops::ItemOutcome::Pending => KeyItemOutcome::Pending,
            ops::ItemOutcome::Refused => KeyItemOutcome::Refused,
        },
        code: r.code.map(|c| c.as_str().to_owned()),
        detail: r.detail.clone(),
    }
}

/// A `key_put_result` read strictly: `Invalid{not_strict_json}` for JSON
/// that isn't strict, `Keys{malformed}` for a shape it refuses.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn key_put_result_read(message_json: String) -> Result<KeyPutResultInfo> {
    let data = session_data(&message_json)?;
    let result = ops::KeyPutResult::from_data(&data).map_err(keys_malformed)?;
    Ok(KeyPutResultInfo {
        id: result.id,
        re: result.re,
        state: result.state.as_ref().map(item_info),
        grants: result.grants.iter().map(item_info).collect(),
    })
}

impl From<KeyRefusal> for AtemError {
    fn from(r: KeyRefusal) -> Self {
        AtemError::Keys {
            code: r.code.as_str().into(),
            detail: r.reason,
        }
    }
}
