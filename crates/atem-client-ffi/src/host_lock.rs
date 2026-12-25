//! The host lock statement (`atem_client::credentials::host_lock`;
//! designs/credentials.md "Unlock", "Lock by hand, and the off switch"):
//! `atem-host-lock-v1`, a manager's statement that locks one host by hand
//! or switches its automatic unlock off, signed and put on the wire
//! (`{"statement", "signature"}`) as a credential statement is.
//!
//! - **A manager signs it** with `HostLockRequest` (an immutable handle):
//!   the core sets the counter (one above the host's previous statement,
//!   or 1) and says **which confirmation the statement asks**:
//!   `confirmation()` is `Routine` when no flag moves toward access
//!   against the previous statement (`locked` set, `auto` cleared, or both
//!   as they were), `Fresh` when one does (`locked` cleared, or `auto`
//!   set). No previous statement counts as `locked` clear and `auto` set.
//!   `sign_request()` carries that purpose, `HostLockRoutine` (no
//!   confirmation) or `HostLock` (the owner's fresh confirmation);
//!   `finish(signature)`; and the synchronous `sign_host_lock`.
//! - **Reading**: `host_lock_parse` reads a statement strictly.
//! - **Two verifiers**: `verify_host_lock` is a Station's and a
//!   custodian's (a current manager with a P-256 `auth_key` signed it, its
//!   counter exactly one above the one held); `verify_host_lock_for_host`
//!   the host's own (the statement names it, its counter is above the last
//!   one applied, and its signer is a current manager or, only for a
//!   statement with `locked` set or `auto` clear, a device that held
//!   `manage` at an earlier entry of the log).
//!
//! Every refusal is `AtemError::Credential{code, detail}`, as a credential
//! statement's: `malformed`, `list_frozen`, `signer_unknown`,
//! `signer_not_manager`, `signer_not_p256`, `bad_signature`, `mismatch`
//! (another account, another host), `counter_refused`, and the signer's
//! `signing_failed`. In JS `counter` and `time` are bigints (a counter
//! goes to 2^62).
use std::sync::Arc;

use atem_client::KeyId;
use atem_client::credentials::commit::Confirmation;
use atem_client::credentials::host_lock as core;

use crate::credentials::CredConfirmation;
use crate::error::Result;
use crate::log::MembershipLog;
use crate::types::{SignRequest, SigningPurpose};

record! {
    /// `atem-host-lock-v1`'s fields: the lock by hand and the automatic
    /// unlock's off switch of one host, at one counter.
    pub struct HostLock {
        pub account: String,
        /// The manager that signed it (its device-list `device_id`).
        pub signer: String,
        /// The host it is for.
        pub host_id: String,
        /// 1 to 2^62, one above the host's previous statement.
        pub counter: u64,
        /// The host is locked by hand.
        pub locked: bool,
        /// Automatic unlock is allowed.
        pub auto: bool,
        /// When it was signed, in ms.
        pub time: u64,
    }
}

fn lock_info(lock: &core::HostLock) -> HostLock {
    HostLock {
        account: lock.account.clone(),
        signer: lock.signer.clone(),
        host_id: lock.host_id.clone(),
        counter: lock.counter,
        locked: lock.locked,
        auto: lock.auto,
        time: lock.time,
    }
}

/// A host lock statement read strictly (`Credential{malformed}` otherwise:
/// over 256 KiB, not `enc`, another label, another number of fields than
/// 8, a `signer` or `host_id` outside the id rule, a `counter` that isn't
/// 1 to 2^62, a `locked` or `auto` that isn't one byte `0x00` or `0x01`, a
/// `time` that isn't 8 bytes). Nothing is verified.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_lock_parse(statement: Vec<u8>) -> Result<HostLock> {
    Ok(lock_info(&core::HostLock::parse(&statement)?))
}

/// A Station's and a custodian's check of a host lock statement against
/// `log` at its head, holding `held_counter` for the statement's host (0
/// when it holds none). Refused (`Credential{code}`), in this order, the
/// first check that fails deciding: the parse (`malformed`); the signer's
/// class, a credential statement's (`list_frozen`, `signer_unknown`,
/// `signer_not_manager`, `signer_not_p256`); the signature
/// (`bad_signature`); the account, the log's (`mismatch`); the counter,
/// exactly one above `held_counter` (`counter_refused`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_host_lock(
    log: Arc<MembershipLog>,
    statement: Vec<u8>,
    signature: Vec<u8>,
    held_counter: u64,
) -> Result<HostLock> {
    let lock = core::verify_host_lock(&log.lock(), &statement, &signature, held_counter)?;
    Ok(lock_info(&lock))
}

/// The host's own check of a host lock statement against its committed
/// `log`: `host_id` is the host's own id, `applied_counter` the counter of
/// the last statement it applied (0 when none). Refused
/// (`Credential{code}`), in this order: the parse (`malformed`); the
/// signer's class, as `verify_host_lock`'s, but a statement with `locked`
/// set or `auto` clear is also taken from a device that held `manage` at
/// an earlier entry of the log, under the `auth_key` the log recorded for
/// it; the signature (`bad_signature`); the account (`mismatch`); the
/// host, this one (`mismatch`); the counter, above `applied_counter`
/// (`counter_refused`).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_host_lock_for_host(
    log: Arc<MembershipLog>,
    statement: Vec<u8>,
    signature: Vec<u8>,
    host_id: String,
    applied_counter: u64,
) -> Result<HostLock> {
    let lock = core::verify_host_lock_for_host(
        &log.lock(),
        &statement,
        &signature,
        &host_id,
        applied_counter,
    )?;
    Ok(lock_info(&lock))
}

/// A host lock statement waiting for its signature (an immutable handle):
/// the next statement of `host_id` with `locked` and `auto`, signed at
/// `time` (ms) by `signer` (this app's device-list `device_id`), built
/// against the app's `log` at its head, to be signed by `key_id`.
/// `previous` is the host's newest statement (its exact bytes, one the app
/// verified), or none when the host has none: the counter is one above it,
/// or 1.
///
/// **The core says which confirmation the statement asks**, against
/// `previous`' flags (none: `locked` clear, `auto` set): `Routine` when no
/// flag moves toward access (`locked` set, `auto` cleared, or both as they
/// were), `Fresh` when one does (`locked` cleared, or `auto` set).
/// `sign_request()` carries that purpose: `HostLockRoutine` (no
/// confirmation) or `HostLock` (the owner's fresh confirmation).
///
/// Refused (`Credential{code}`), in this order: a `host_id` outside the id
/// rule, then a `previous` that doesn't parse (`malformed`); `list_frozen`,
/// `signer_unknown`, `signer_not_manager`, `signer_not_p256` (only a
/// current manager whose `auth_key` is P-256 signs); a `previous` of
/// another account, then of another host (`mismatch`); a `previous` at
/// counter 2^62 (`counter_refused`).
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct HostLockRequest {
    request: core::HostLockRequest,
    key_id: String,
}

impl HostLockRequest {
    /// Checked and built under the log's lock, which is released on return.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build(
        log: &MembershipLog,
        signer: &str,
        host_id: &str,
        locked: bool,
        auto: bool,
        time: u64,
        previous: Option<&[u8]>,
        key_id: String,
    ) -> Result<Self> {
        let request =
            core::host_lock_request(&log.lock(), signer, host_id, locked, auto, time, previous)?;
        Ok(HostLockRequest { request, key_id })
    }

    fn purpose(&self) -> SigningPurpose {
        match self.request.confirmation() {
            Confirmation::Routine => SigningPurpose::HostLockRoutine,
            Confirmation::Fresh => SigningPurpose::HostLock,
        }
    }

    /// The request signed through a key provider of the core's (a software
    /// store: tests and tools, never a manager's key).
    #[cfg(feature = "wasm")]
    pub(crate) fn sign_through(
        &self,
        provider: &dyn atem_client::provider::KeyProvider,
    ) -> Result<Vec<u8>> {
        Ok(core::sign_host_lock(
            provider,
            &KeyId::new(self.key_id.clone()),
            &self.request,
        )?)
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl HostLockRequest {
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        log: Arc<MembershipLog>,
        signer: String,
        host_id: String,
        locked: bool,
        auto: bool,
        time: u64,
        previous: Option<Vec<u8>>,
        key_id: String,
    ) -> Result<Arc<Self>> {
        Self::build(
            &log,
            &signer,
            &host_id,
            locked,
            auto,
            time,
            previous.as_deref(),
            key_id,
        )
        .map(Arc::new)
    }

    /// Which confirmation the statement asks.
    pub fn confirmation(&self) -> CredConfirmation {
        match self.request.confirmation() {
            Confirmation::Routine => CredConfirmation::Routine,
            Confirmation::Fresh => CredConfirmation::Fresh,
        }
    }

    /// What `key_id` signs: purpose `HostLockRoutine` (no confirmation)
    /// for a routine statement, else `HostLock` (a fresh confirmation); the
    /// label `atem-host-lock-v1`, `input` the statement itself, no
    /// `body_json` (show `statement()`).
    pub fn sign_request(&self) -> SignRequest {
        let purpose = self.purpose();
        SignRequest {
            purpose,
            fresh_confirmation: purpose.needs_fresh_confirmation(),
            ..crate::provider::sign_request(
                &KeyId::new(self.key_id.clone()),
                &self.request.signing_input(),
            )
        }
    }

    /// The held statement's fields, for the confirmation.
    pub fn statement(&self) -> HostLock {
        lock_info(self.request.statement())
    }

    /// The held statement's exact bytes.
    pub fn statement_bytes(&self) -> Vec<u8> {
        self.request.bytes().to_vec()
    }

    /// `signature` (P-256 64-byte `r‖s`, either S) normalized to low S once
    /// it verifies under the signer's key over the held statement
    /// (`Credential{bad_signature}` otherwise).
    pub fn finish(&self, signature: Vec<u8>) -> Result<Vec<u8>> {
        Ok(self.request.finish(&signature)?)
    }
}

/// `request` signed at once through the app's provider, then finished: the
/// provider is asked `sign_request()` (purpose `HostLockRoutine`, no
/// confirmation, for a routine statement; else `HostLock`, a fresh
/// confirmation). The signature (low S), or `Credential{signing_failed}`
/// when the provider declines (the owner cancelled) or fails,
/// `Credential{bad_signature}` when the key isn't the signer's key in the
/// log.
#[cfg(feature = "uniffi")]
#[uniffi::export]
pub fn sign_host_lock(
    provider: Arc<dyn crate::provider::AppKeyProvider>,
    request: Arc<HostLockRequest>,
) -> Result<Vec<u8>> {
    let signature =
        provider
            .sign(request.sign_request())
            .map_err(|e| crate::error::AtemError::Credential {
                code: atem_client::credentials::RefusalClass::SigningFailed
                    .code()
                    .into(),
                detail: e.to_string(),
            })?;
    request.finish(signature)
}
