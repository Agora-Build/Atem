//! What an unlock says about itself (designs/credentials.md "Unlock"):
//! `ask`, beside the request in `unlock_pending`
//! ([`crate::session::unlock::UnlockPending`]) and in the Astation link's
//! `unlockRequest`. Every unlock carries it; it isn't signed.
//!
//! | Field | Rule |
//! |---|---|
//! | `by` | `auto`: the host asks by itself after it starts. `person`: `atem cred unlock` in a terminal outside a session, or a manager's `unlock_begin`. `session`: a session needs a credential |
//! | `session_id` | Exactly with `session`: the session the unlock is for |
//! | `why` | Optional, by the rule of a request's `why` ([`why_ok`]) |
//! | `machine` | The machine proof ([`MachineProof`]) |
//!
//! **The machine proof** ("The machine proof"): the host proves with it that
//! it runs on the machine its newest `add_host` names in `machine`
//! ([`Machine`]). A hardware key (`secure_enclave`, `tpm2`) signs
//! [`machine_proof_input`], P-256 over SHA-256; a `fingerprint` is the value
//! itself, the host's own word. The host makes one with
//! [`MachineProof::signed`], or from its fingerprint; a custodian checks it
//! with [`verify_machine_proof`].
//!
//! Vectors: `designs/protocol/fixtures/credentials/cred-requests-v1.json`.
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use crate::credentials::why_ok;
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::Hash32;
use crate::keys::{Alg, PublicKey, normalize_signature};
use crate::membership::{Machine, Membership};
use crate::session::wire::is_session_id;

/// `ask.by`: who asks for the unlock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskedBy {
    /// The host, by itself after it starts.
    Auto,
    /// A person: `atem cred unlock` in a terminal outside a session, or a
    /// manager's `unlock_begin`.
    Person,
    /// A session that needs a credential: the unlock is for it.
    Session { session_id: String },
}

impl AskedBy {
    pub const fn as_str(&self) -> &'static str {
        match self {
            AskedBy::Auto => "auto",
            AskedBy::Person => "person",
            AskedBy::Session { .. } => "session",
        }
    }
}

/// An unlock's `ask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ask {
    pub by: AskedBy,
    pub why: Option<String>,
    pub machine: Option<MachineProof>,
}

impl Ask {
    /// The rules a value of this type can break: the session id's and
    /// `why`'s.
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        if let AskedBy::Session { session_id } = &self.by
            && !is_session_id(session_id)
        {
            return Err("session_id");
        }
        if !self.why.as_deref().is_none_or(why_ok) {
            return Err("why");
        }
        Ok(())
    }

    /// The wire object, an absent member left out.
    pub fn to_json(&self) -> Value {
        let mut ask = Map::new();
        ask.insert("by".into(), json!(self.by.as_str()));
        if let AskedBy::Session { session_id } = &self.by {
            ask.insert("session_id".into(), json!(session_id));
        }
        if let Some(why) = &self.why {
            ask.insert("why".into(), json!(why));
        }
        if let Some(machine) = &self.machine {
            ask.insert("machine".into(), machine.to_json());
        }
        Value::Object(ask)
    }

    /// Reads one, strictly: `by` one of the three, `session_id` exactly
    /// with `session`, `why` and `machine` optional, nothing else. `Err`
    /// names the member.
    pub fn from_json(value: &Value) -> Result<Ask, &'static str> {
        let o = value.as_object().ok_or("ask")?;
        if o.keys()
            .any(|k| !["by", "session_id", "why", "machine"].contains(&k.as_str()))
        {
            return Err("ask");
        }
        let session_id = o.get("session_id");
        let by = match (o.get("by").and_then(Value::as_str), session_id) {
            (Some("auto"), None) => AskedBy::Auto,
            (Some("person"), None) => AskedBy::Person,
            (Some("session"), Some(id)) => AskedBy::Session {
                session_id: id.as_str().ok_or("session_id")?.to_owned(),
            },
            (Some("auto" | "person" | "session"), _) => return Err("session_id"),
            _ => return Err("by"),
        };
        let ask = Ask {
            by,
            why: match o.get("why") {
                None => None,
                Some(why) => Some(why.as_str().ok_or("why")?.to_owned()),
            },
            machine: match o.get("machine") {
                None => None,
                Some(machine) => Some(MachineProof::from_json(machine)?),
            },
        };
        ask.check()?;
        Ok(ask)
    }
}

/// `ask.machine`: the host's proof for one unlock request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MachineProof {
    /// By the machine's Secure Enclave key: 64-byte `r‖s`, low S.
    SecureEnclave { sig: [u8; 64] },
    /// By the machine's TPM 2.0 key.
    Tpm2 { sig: [u8; 64] },
    /// The fingerprint Atem computed from the machine.
    Fingerprint { value: Hash32 },
}

impl MachineProof {
    /// The `kind` member's value, as [`Machine::kind`].
    pub const fn kind(&self) -> &'static str {
        match self {
            MachineProof::SecureEnclave { .. } => "secure_enclave",
            MachineProof::Tpm2 { .. } => "tpm2",
            MachineProof::Fingerprint { .. } => "fingerprint",
        }
    }

    /// The host's proof from its hardware key's `signature` (64-byte
    /// `r‖s`, either S: normalized to low S) over [`machine_proof_input`],
    /// `kind` the key's (`secure_enclave` or `tpm2`).
    pub fn signed(kind: &str, signature: &[u8]) -> Result<MachineProof, &'static str> {
        let sig = normalize_signature(Alg::P256, signature.to_vec())
            .ok()
            .and_then(|low_s| low_s.try_into().ok())
            .ok_or("sig")?;
        match kind {
            "secure_enclave" => Ok(MachineProof::SecureEnclave { sig }),
            "tpm2" => Ok(MachineProof::Tpm2 { sig }),
            _ => Err("kind"),
        }
    }

    /// `{kind, sig}` (standard base64, as the `signature` beside the
    /// request) or `{kind, value}` (64 lowercase hex).
    pub fn to_json(&self) -> Value {
        match self {
            MachineProof::SecureEnclave { sig } | MachineProof::Tpm2 { sig } => {
                json!({"kind": self.kind(), "sig": STANDARD.encode(sig)})
            }
            MachineProof::Fingerprint { value } => {
                json!({"kind": self.kind(), "value": value.to_hex()})
            }
        }
    }

    /// Exactly the two members of its kind. The signature's S is the
    /// check's ([`verify_machine_proof`]), as every reader's.
    pub fn from_json(value: &Value) -> Result<MachineProof, &'static str> {
        const WHAT: &str = "machine";
        let o = value.as_object().filter(|o| o.len() == 2).ok_or(WHAT)?;
        let text = |key: &str| o.get(key).and_then(Value::as_str).ok_or(WHAT);
        let sig = || {
            STANDARD
                .decode(text("sig")?)
                .ok()
                .and_then(|sig| sig.try_into().ok())
                .ok_or(WHAT)
        };
        match text("kind")? {
            "secure_enclave" => Ok(MachineProof::SecureEnclave { sig: sig()? }),
            "tpm2" => Ok(MachineProof::Tpm2 { sig: sig()? }),
            "fingerprint" => Ok(MachineProof::Fingerprint {
                value: Hash32::from_hex(text("value")?).map_err(|_| WHAT)?,
            }),
            _ => Err(WHAT),
        }
    }
}

/// What a hardware key signs for one unlock request:
/// `enc(["atem-machine-proof-v1", account, host_id, request_hash])`,
/// `request_hash` the SHA-256 of the request's statement
/// ([`super::request_hash`]).
pub fn machine_proof_input(account: &str, host_id: &str, request_hash: &Hash32) -> SigningInput {
    SigningInput::fields(
        SignLabel::MachineProof,
        &[account.as_bytes(), host_id.as_bytes(), &request_hash.0],
    )
}

/// Why a machine proof doesn't count, in the order the checks run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MachineRefusal {
    /// The host isn't current at the list's head.
    HostNotCurrent,
    /// Its newest `add_host` carries no `machine`.
    NoMachine,
    /// The proof is of another kind than the registered machine.
    OtherKind,
    /// The signature doesn't verify with the registered key (low S).
    BadSignature,
    /// Not the registered fingerprint.
    OtherFingerprint,
}

impl MachineRefusal {
    /// The stable code (the vectors' `refused`).
    pub const fn code(self) -> &'static str {
        match self {
            MachineRefusal::HostNotCurrent => "host_not_current",
            MachineRefusal::NoMachine => "no_machine",
            MachineRefusal::OtherKind => "other_kind",
            MachineRefusal::BadSignature => "bad_signature",
            MachineRefusal::OtherFingerprint => "other_fingerprint",
        }
    }

    /// In words.
    pub const fn reason(self) -> &'static str {
        match self {
            MachineRefusal::HostNotCurrent => "the host isn't current in the device list",
            MachineRefusal::NoMachine => "the host registered no machine when it was paired",
            MachineRefusal::OtherKind => {
                "the machine proof is of another kind than the host registered"
            }
            MachineRefusal::BadSignature => {
                "the machine proof doesn't verify with the key the host registered"
            }
            MachineRefusal::OtherFingerprint => {
                "the machine's fingerprint isn't the one the host registered"
            }
        }
    }
}

impl std::fmt::Display for MachineRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.reason())
    }
}

impl std::error::Error for MachineRefusal {}

/// A custodian's check of `proof` for the request `request_hash` of
/// `host_id`, against the `machine` of the host's newest `add_host` at
/// `list`'s head. The first of [`MachineRefusal`]'s that applies decides.
pub fn verify_machine_proof(
    list: &Membership,
    host_id: &str,
    request_hash: &Hash32,
    proof: &MachineProof,
) -> Result<(), MachineRefusal> {
    let host = list.host(host_id).ok_or(MachineRefusal::HostNotCurrent)?;
    let machine = host.machine.as_ref().ok_or(MachineRefusal::NoMachine)?;
    let signed_by = |key: &PublicKey, sig: &[u8; 64]| {
        key.verify(
            &machine_proof_input(list.account_id(), host_id, request_hash),
            sig,
        )
        .map_err(|_| MachineRefusal::BadSignature)
    };
    match (machine, proof) {
        (Machine::SecureEnclave { key }, MachineProof::SecureEnclave { sig })
        | (Machine::Tpm2 { key }, MachineProof::Tpm2 { sig }) => signed_by(key, sig),
        (Machine::Fingerprint { value }, MachineProof::Fingerprint { value: given }) => {
            if value == given {
                Ok(())
            } else {
                Err(MachineRefusal::OtherFingerprint)
            }
        }
        _ => Err(MachineRefusal::OtherKind),
    }
}
