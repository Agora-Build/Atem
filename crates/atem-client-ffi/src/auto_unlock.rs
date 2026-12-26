//! What an unlock says of itself, and automatic unlock
//! (`atem_client::custody::unlock`' `ask` and `auto`; designs/credentials.md
//! "Unlock").
//!
//! - **`ask`** (`UnlockPendingInfo.ask`): who asked for the unlock, for
//!   which session, why, and the machine proof. It isn't signed: show it,
//!   and give it to `unlock_check_request_auto` as it came.
//! - **Automatic unlock**: `unlock_check_request_auto` decides whether a
//!   custodian's app grants a request with no confirmation. It runs
//!   `unlock_check_request`'s checks but the 7-day window's (a refusal is
//!   that function's, with the denial to send), then the contract's five
//!   conditions in order, the window the last. All hold: `Release`, whose
//!   `CheckedUnlockRequest` (verdict `AutoRelease`) goes into
//!   `UnlockGrantRequest` as one a person approved does, and signs with
//!   purpose `UnlockGrantRoutine`. One fails: `AskPerson` with its number
//!   and why; the app asks the owner, checks the request again with
//!   `unlock_check_request`, and signs a clearing lock statement first when
//!   the host is locked by hand.
//! - **The machine proof** alone: `verify_machine_proof` (condition 4).
//! - **The host's side** (feature `host`, never in an app build):
//!   `machine_proof_input` (what a hardware key signs) and
//!   `machine_proof_signed`; `unlock_pending_message`.
use std::sync::Arc;

use atem_client::custody::unlock as core;

use crate::credentials::{CredSigned, signed_of};
use crate::custody::{CheckedUnlockRequest, custody_error, hash, held_of};
use crate::error::{AtemError, Result};
use crate::log::MembershipLog;

io_data_enum! {
    /// Who asked for an unlock.
    pub enum UnlockAskedBy {
        /// The host, by itself after it started.
        Auto,
        /// A person: `atem cred unlock` in a terminal outside a session, or a
        /// manager's `send_unlock_begin`.
        Person,
        /// A session that needs a credential: the unlock is for it.
        Session { session_id: String },
    }
}

io_data_enum! {
    /// The host's proof that it runs on the machine it registered when it
    /// was paired: a 64-byte `r‖s` of its hardware key, or its fingerprint
    /// (64 lowercase hex), the host's own word.
    pub enum MachineProof {
        SecureEnclave {
            #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
            sig: Vec<u8>,
        },
        Tpm2 {
            #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
            sig: Vec<u8>,
        },
        Fingerprint { value: String },
    }
}

io_record! {
    /// An unlock's `ask`.
    pub struct UnlockAsk {
        pub by: UnlockAskedBy,
        /// Why, in one line, when the asker said.
        pub why: Option<String>,
        pub machine: Option<MachineProof>,
    }
}

fn proof_info(p: &core::MachineProof) -> MachineProof {
    match p {
        core::MachineProof::SecureEnclave { sig } => {
            MachineProof::SecureEnclave { sig: sig.to_vec() }
        }
        core::MachineProof::Tpm2 { sig } => MachineProof::Tpm2 { sig: sig.to_vec() },
        core::MachineProof::Fingerprint { value } => MachineProof::Fingerprint {
            value: value.to_hex(),
        },
    }
}

fn proof_of(p: &MachineProof) -> Result<core::MachineProof> {
    let sig64 = |sig: &[u8]| {
        sig.try_into()
            .map_err(|_| AtemError::malformed("a machine proof's sig is 64 bytes"))
    };
    Ok(match p {
        MachineProof::SecureEnclave { sig } => {
            core::MachineProof::SecureEnclave { sig: sig64(sig)? }
        }
        MachineProof::Tpm2 { sig } => core::MachineProof::Tpm2 { sig: sig64(sig)? },
        MachineProof::Fingerprint { value } => core::MachineProof::Fingerprint {
            value: hash(value, "a fingerprint")?,
        },
    })
}

pub(crate) fn ask_info(ask: &core::Ask) -> UnlockAsk {
    UnlockAsk {
        by: match &ask.by {
            core::AskedBy::Auto => UnlockAskedBy::Auto,
            core::AskedBy::Person => UnlockAskedBy::Person,
            core::AskedBy::Session { session_id } => UnlockAskedBy::Session {
                session_id: session_id.clone(),
            },
        },
        why: ask.why.clone(),
        machine: ask.machine.as_ref().map(proof_info),
    }
}

fn ask_of(ask: &UnlockAsk) -> Result<core::Ask> {
    Ok(core::Ask {
        by: match &ask.by {
            UnlockAskedBy::Auto => core::AskedBy::Auto,
            UnlockAskedBy::Person => core::AskedBy::Person,
            UnlockAskedBy::Session { session_id } => core::AskedBy::Session {
                session_id: session_id.clone(),
            },
        },
        why: ask.why.clone(),
        machine: ask.machine.as_ref().map(proof_of).transpose()?,
    })
}

/// A custodian's check of the machine proof of `host_id` for the unlock
/// request `request_hash` (64 lowercase hex), against the machine the
/// host's newest `add_host` at `log`'s head registered.
/// `Custody{code}` otherwise, the first that applies: `host_not_current`,
/// `no_machine`, `other_kind`, `bad_signature` (a high S too),
/// `other_fingerprint`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_machine_proof(
    log: Arc<MembershipLog>,
    host_id: String,
    request_hash: String,
    proof: MachineProof,
) -> Result<()> {
    let request_hash = hash(&request_hash, "request_hash")?;
    core::verify_machine_proof(&log.lock(), &host_id, &request_hash, &proof_of(&proof)?)
        .map_err(|refusal| custody_error(refusal.code(), refusal.reason()))
}

io_data_enum! {
    /// What the Station answered about the host's lock statement. When it
    /// didn't answer (the read failed), there is no evidence: don't call
    /// `unlock_check_request_auto`, ask a person.
    pub enum StationLock {
        /// The statement it holds, as it came.
        Statement { signed: CredSigned },
        /// It holds none for this host.
        HasNone,
    }
}

io_record! {
    /// What the app knows of an unlock request besides the request, for the
    /// conditions of an automatic unlock.
    pub struct AutoUnlockEvidence {
        /// The request came over this custodian's own channel to the host:
        /// it is the answer of `send_unlock_get` or `send_unlock_begin` on a
        /// connection this app made to that host. A request the Mac got over
        /// its Astation link isn't.
        pub own_channel: bool,
        /// The host's lock statement, as the Station answered for this
        /// request.
        pub lock: StationLock,
        /// The highest counter this custodian has seen in the host's lock
        /// statements (0 when it has seen none). Keep it.
        pub highest_seen: u64,
        /// The Station says the host's link comes from the network of the
        /// host's last unlock.
        pub same_network: bool,
        /// The Station says no other link claims to be this host.
        pub only_link: bool,
    }
}

/// What `unlock_check_request_auto` decided.
#[derive(Clone)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
pub enum AutoUnlock {
    /// Every condition holds: build the grant, with no confirmation.
    Release { checked: Arc<CheckedUnlockRequest> },
    /// The condition `condition` (1 to 5, the contract's number) is the
    /// first that failed: ask a person, and say which one (`reason`).
    AskPerson { condition: u8, reason: String },
}

/// Whether a custodian's app grants a request by itself
/// (designs/credentials.md "Automatic unlock"): what `unlock_check_request`
/// takes but a mode, the `ask` beside the request, and the evidence. Its
/// refusals (`Custody{code}` with `denied`) come first; then the five
/// conditions, in order: (1) the host asked by itself, over this
/// custodian's own channel; (2) the lock statement allows it: a current
/// manager's, not below `highest_seen`, this host's, not locked, automatic
/// unlock on; that the Station has none only when none was ever seen; (3) the Station's two
/// answers; (4) the machine proof (`verify_machine_proof`); (5) the copy is
/// inside the 7-day window.
#[cfg_attr(feature = "uniffi", uniffi::export)]
#[allow(clippy::too_many_arguments)]
pub fn unlock_check_request_auto(
    log: Arc<MembershipLog>,
    custodian: String,
    held_json: Option<String>,
    statement: Vec<u8>,
    signature: Vec<u8>,
    now_ms: u64,
    ask: UnlockAsk,
    evidence: AutoUnlockEvidence,
) -> Result<AutoUnlock> {
    let held = held_of(held_json.as_deref())?;
    let signed = match &evidence.lock {
        StationLock::Statement { signed } => Some(signed_of(signed)),
        StationLock::HasNone => None,
    };
    let decided = core::check_request_auto(
        &log.lock(),
        &custodian,
        held.as_ref(),
        &statement,
        &signature,
        now_ms,
        &ask_of(&ask)?,
        &core::AutoEvidence {
            own_channel: evidence.own_channel,
            lock: signed
                .as_ref()
                .map_or(core::StationLock::HasNone, core::StationLock::Statement),
            highest_seen: evidence.highest_seen,
            same_network: evidence.same_network,
            only_link: evidence.only_link,
        },
    )?;
    Ok(match decided {
        core::AutoUnlock::Release(checked) => AutoUnlock::Release {
            checked: Arc::new(CheckedUnlockRequest { checked: *checked }),
        },
        core::AutoUnlock::AskPerson(person) => AutoUnlock::AskPerson {
            condition: person.condition,
            reason: person.reason,
        },
    })
}

/// Host role (feature `host`): what a hardware key signs (P-256 over
/// SHA-256) to prove the machine for the unlock request `request_hash`:
/// `enc(["atem-machine-proof-v1", account, host_id, request_hash])`.
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn machine_proof_input(
    account: String,
    host_id: String,
    request_hash: String,
) -> Result<Vec<u8>> {
    let request_hash = hash(&request_hash, "request_hash")?;
    Ok(core::machine_proof_input(&account, &host_id, &request_hash)
        .as_bytes()
        .to_vec())
}

/// Host role (feature `host`): the proof from a hardware key's `signature`
/// (64-byte `r‖s`, either S) of `machine_proof_input`; `kind` the key's,
/// `secure_enclave` or `tpm2`.
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn machine_proof_signed(kind: String, signature: Vec<u8>) -> Result<MachineProof> {
    core::MachineProof::signed(&kind, &signature)
        .map(|proof| proof_info(&proof))
        .map_err(AtemError::malformed)
}

/// Host role (feature `host`): the `unlock_pending` that answers the
/// `unlock_get` or `unlock_begin` `re` (canonical JSON, a fresh `id`).
#[cfg(feature = "host")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn unlock_pending_message(
    re: String,
    unlock_id: String,
    request: Vec<u8>,
    signature: Vec<u8>,
    ask: UnlockAsk,
) -> Result<String> {
    use atem_client::session::unlock::UnlockPending;
    let signature = signature
        .as_slice()
        .try_into()
        .map_err(|_| AtemError::malformed("signature"))?;
    let pending = UnlockPending::new(&re, &unlock_id, &request, signature, ask_of(&ask)?)
        .map_err(AtemError::malformed)?;
    crate::encoding::canonical(&pending.to_json())
}
