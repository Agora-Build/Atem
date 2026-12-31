//! The app's key store. Native members' keys live in the Secure Enclave or
//! Android Keystore and never enter Rust: the core asks the app to sign, to
//! agree an X25519 secret or to open an HPKE seal through
//! [`AppKeyProvider`], a foreign trait Swift and Kotlin implement.
//!
//! Every signature request carries its [`SigningPurpose`] (derived here
//! from the signing label and, for membership entries, the entry's
//! `action`) and the body being signed, so the app applies R9.6: up to
//! 5 minutes of reuse for the channel signature, a fresh owner
//! confirmation bound to the shown body for everything else.
//!
//! Calls into the provider are synchronous and happen on the thread that
//! called the binding: call the binding off the main thread (a provider may
//! block on a biometric prompt). Never call back into the same binding
//! object from inside a provider callback (it holds its lock).
//!
//! A signer that can only answer asynchronously (WebCrypto) uses the
//! deferred handshake instead: `ClientConnection::on_accept_deferred`
//! returns the [`SignRequest`], `finish_with_signature` takes the answer.
#[cfg_attr(
    not(any(feature = "uniffi", feature = "software-keys")),
    allow(unused_imports)
)]
use std::sync::Arc;

use atem_client::domain::{SignLabel, SigningInput};
use atem_client::encoding::dec;
use atem_client::keys::{Alg, PublicKey};
#[cfg_attr(
    not(any(feature = "uniffi", feature = "software-keys")),
    allow(unused_imports)
)]
use atem_client::provider::{KeyId, KeyProvider};
#[cfg_attr(
    not(any(feature = "uniffi", feature = "software-keys")),
    allow(unused_imports)
)]
use zeroize::Zeroizing;

use crate::error::AtemError;
use crate::types::{KeyAlg, PublicKeyData, SignLabelKind, SignRequest, SigningPurpose};

/// Why a provider call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum ProviderError {
    /// The owner declined or the confirmation timed out (nothing is sent).
    Cancelled { reason: String },
    /// No key by that id.
    UnknownKey,
    /// `hpke_open` only: the seal doesn't open under this key (the AEAD
    /// refuses the ciphertext, or `enc` isn't a valid X25519 public key).
    /// The sender's doing, not the provider's: the core judges the object
    /// (planned, for host mail; a new case for Astation's providers).
    OpenFailed,
    /// Any other platform failure.
    Failed { reason: String },
}

impl std::fmt::Display for ProviderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProviderError::Cancelled { reason } => write!(f, "cancelled: {reason}"),
            ProviderError::UnknownKey => f.write_str("unknown key"),
            ProviderError::OpenFailed => f.write_str("the seal doesn't open under this key"),
            ProviderError::Failed { reason } => write!(f, "failed: {reason}"),
        }
    }
}

impl std::error::Error for ProviderError {}

#[cfg(feature = "uniffi")]
impl From<uniffi::UnexpectedUniFFICallbackError> for ProviderError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        ProviderError::Failed { reason: e.reason }
    }
}

/// What the core needs from the platform key store (implemented in Swift or
/// Kotlin). Each key has one algorithm, fixed when it was created.
#[cfg_attr(feature = "uniffi", uniffi::export(with_foreign))]
pub trait AppKeyProvider: Send + Sync {
    /// The public half of a key, with its algorithm.
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError>;

    /// Signs `request.input` with a P-256 (ECDSA/SHA-256, 64-byte `r‖s`,
    /// either S) or Ed25519 key, after the owner confirmation its
    /// `purpose` asks for.
    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError>;

    /// X25519 of an X25519 key with `peer` (32 bytes).
    fn x25519(&self, key_id: String, peer: Vec<u8>) -> Result<Vec<u8>, ProviderError>;

    /// RFC 9180 base-mode open with an X25519 key: DHKEM(X25519,
    /// HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (CryptoKit `HPKE`,
    /// Tink). A seal that doesn't open under the key (the AEAD refuses it,
    /// or `enc` isn't a valid X25519 public key) fails with
    /// [`ProviderError::OpenFailed`]: the core then judges the object, as it
    /// does its own seal that doesn't open; any other failure is the
    /// provider's, and decides nothing.
    fn hpke_open(
        &self,
        key_id: String,
        enc: Vec<u8>,
        ct: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError>;
}

impl From<Alg> for KeyAlg {
    fn from(alg: Alg) -> Self {
        match alg {
            Alg::P256 => KeyAlg::P256,
            Alg::Ed25519 => KeyAlg::Ed25519,
            Alg::X25519 => KeyAlg::X25519,
        }
    }
}

impl From<KeyAlg> for Alg {
    fn from(alg: KeyAlg) -> Self {
        match alg {
            KeyAlg::P256 => Alg::P256,
            KeyAlg::Ed25519 => Alg::Ed25519,
            KeyAlg::X25519 => Alg::X25519,
        }
    }
}

impl From<&PublicKey> for PublicKeyData {
    fn from(key: &PublicKey) -> Self {
        PublicKeyData {
            alg: key.alg().into(),
            raw: key.as_bytes().to_vec(),
        }
    }
}

impl PublicKeyData {
    /// Validated (length, curve, weak keys).
    pub(crate) fn to_key(&self) -> Result<PublicKey, AtemError> {
        Ok(PublicKey::new(self.alg.into(), &self.raw)?)
    }
}

// No `From<SignLabel> for SignLabelKind`: the bindings name the labels an
// app signs or checks; the host route label (§R9.7b) is the host's only
// (the relay verifies it in Rust) and has no binding kind, nor has a host's
// `enc_sig` (delegated host-work II.4.1: the host signs it, the verifier
// checks it inside a `host_enc_key` entry).

impl From<SignLabelKind> for SignLabel {
    fn from(label: SignLabelKind) -> Self {
        match label {
            SignLabelKind::MembershipEntry => SignLabel::MembershipEntry,
            SignLabelKind::RecoveryCosign => SignLabel::RecoveryCosign,
            SignLabelKind::BrowserGrant => SignLabel::BrowserGrant,
            SignLabelKind::PushHint => SignLabel::PushHint,
            SignLabelKind::Seen => SignLabel::Seen,
            SignLabelKind::ChannelHost => SignLabel::ChannelHost,
            SignLabelKind::ChannelClient => SignLabel::ChannelClient,
            SignLabelKind::HostWorkControl => SignLabel::HostWorkControl,
            SignLabelKind::VerifierReport => SignLabel::VerifierReport,
            SignLabelKind::SignerReport => SignLabel::SignerReport,
            SignLabelKind::StationBinding => SignLabel::StationBinding,
            SignLabelKind::CredRow => SignLabel::CredRow,
            SignLabelKind::CredManifest => SignLabel::CredManifest,
            SignLabelKind::ScopeDirectory => SignLabel::ScopeDirectory,
            SignLabelKind::CredGrant => SignLabel::CredGrant,
            SignLabelKind::HostLock => SignLabel::HostLock,
            SignLabelKind::Custody => SignLabel::Custody,
            SignLabelKind::UnlockGrantV2 => SignLabel::UnlockGrantV2,
            SignLabelKind::AccountStateV2 => SignLabel::AccountStateV2,
            SignLabelKind::GrantV2 => SignLabel::GrantV2,
            SignLabelKind::Command => SignLabel::Command,
        }
    }
}

/// The purpose of a signing input, and the canonical body it signs (none
/// for the channel signatures, which sign a transcript hash).
pub fn describe(input: &SigningInput) -> (SigningPurpose, Option<String>) {
    let body = || {
        dec(input.as_bytes())
            .ok()
            .and_then(|fields| fields.get(1).map(|b| b.to_vec()))
            .and_then(|b| String::from_utf8(b).ok())
    };
    match input.label() {
        SignLabel::ChannelClient => (SigningPurpose::Channel, None),
        // A host's `enc_sig` signs fields, not a body (II.4.1).
        SignLabel::ChannelHost | SignLabel::HostEncKey => (SigningPurpose::HostSigning, None),
        // Signed bodies the host makes with its `host_key`: a host route
        // proof, an envelope and a result between hosts (II.4.2, II.4.4)
        // too, and a custody copy of its storage key (e2e-encryption.md
        // "Unlock custody (#234)").
        SignLabel::PushHint
        | SignLabel::Seen
        | SignLabel::HostRoute
        | SignLabel::Envelope
        | SignLabel::Result
        | SignLabel::Custody => (SigningPurpose::HostSigning, body()),
        SignLabel::BrowserGrant => (SigningPurpose::BrowserGrant, body()),
        // A native member's sealed object for a host's native mailbox
        // (designs/offline-tasks.md §1.3): R9.6 rule 3's routine class, its
        // body shown (agreed with Astation, #120 7689760742 item 3).
        SignLabel::NativeEnvelope => (SigningPurpose::NativeMail, body()),
        // A member's verifier report: no confirmation, the body shown.
        SignLabel::VerifierReport => (SigningPurpose::VerifierReport, body()),
        // A manager's signer report: a fresh confirmation of the body.
        SignLabel::SignerReport => (SigningPurpose::SignerReport, body()),
        // A manager's Station binding proof: a fresh confirmation of the
        // body, every time.
        SignLabel::StationBinding => (SigningPurpose::StationBinding, body()),
        // A manager's credential statement: a fresh confirmation every
        // time. Signed over fields, so no body (`statement()` on the
        // request shows them).
        SignLabel::CredRow
        | SignLabel::CredManifest
        | SignLabel::ScopeDirectory
        | SignLabel::CredGrant => (SigningPurpose::Credentials, None),
        // A manager's host lock statement (designs/credentials.md "Lock by
        // hand, and the off switch"): the statement alone doesn't say what
        // it replaces, so the input asks a fresh confirmation. Only
        // `HostLockRequest`, which holds the previous statement, asks the
        // routine purpose. Over fields, so no body.
        SignLabel::HostLock => (SigningPurpose::HostLock, None),
        // A custodian's unlock grant (e2e-encryption.md "Unlock custody
        // (#234)"): a fresh confirmation every time, over fields. The
        // statement alone doesn't say which confirmations the owner gives
        // (the stale-key one, its facts), so the input gives no body: the
        // core asks for this purpose only through `UnlockGrantRequest`,
        // whose `sign_request()` carries them in `body_json`, and a
        // provider refuses an `UnlockGrant` request without one.
        SignLabel::UnlockGrantV2 => (SigningPurpose::UnlockGrant, None),
        // K rotation v2 (e2e-encryption.md "K rotation v2 (#234)"): a
        // manager's state of one kid and its grant of `K` to a host are both
        // routine (owner decision 2026-12-20). Over fields, so no body
        // (`KeyStatementRequest.statement()` shows them).
        SignLabel::AccountStateV2 => (SigningPurpose::KeyState, None),
        SignLabel::GrantV2 => (SigningPurpose::KeyGrant, None),
        // A statement of the owner's commands (session-v1 R9.19): a fresh
        // confirmation every time. Over fields, so no body
        // (`CommandRequest.statement()` shows them).
        SignLabel::Command => (SigningPurpose::Command, None),
        // A host's unlock request, by its unlock-auth key: the host's own
        // signing (the cred agent's key), never an app's; over fields.
        SignLabel::UnlockRequest => (SigningPurpose::HostSigning, None),
        // A host's machine proof for one unlock request, by the machine's
        // hardware key: the host's own signing too; over fields.
        SignLabel::MachineProof => (SigningPurpose::HostSigning, None),
        // A control record (delegated host-work I.5.3), by its signer.
        SignLabel::HostWorkControl => {
            let body = body();
            (control_purpose(body.as_deref()), body)
        }
        SignLabel::RecoveryCosign => (SigningPurpose::Kit, body()),
        SignLabel::MembershipEntry => {
            let body = body();
            let action = body
                .as_deref()
                .and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok())
                .and_then(|v| v["action"].as_str().map(str::to_owned));
            let purpose = match action.as_deref() {
                Some("genesis") => SigningPurpose::Genesis,
                Some("remove") => SigningPurpose::Remove,
                Some("set_roles") => SigningPurpose::Roles,
                Some("add_host" | "remove_host") => SigningPurpose::Host,
                // Groups (designs/groups.md §2) and a host's
                // encryption key: each asks a fresh confirmation of the
                // exact body, as every manager entry does (R9.6 rule 4),
                // under a purpose that says what is being signed.
                Some("group_set" | "group_remove") => SigningPurpose::Group,
                Some("host_enc_key") => SigningPurpose::HostEncKey,
                Some("recovery_add" | "recovery_approve" | "recovery_veto") => {
                    SigningPurpose::Recovery
                }
                Some("set_recovery_key") => SigningPurpose::Kit,
                Some("k_backup") => SigningPurpose::KeyBackup,
                // `add`, and anything else (which the verifier refuses after
                // signing): a fresh confirmation either way.
                _ => SigningPurpose::Enroll,
            };
            (purpose, body)
        }
    }
}

/// A control record's purpose, by the signer its body names: the
/// principal's own service key (`signer` equal to a `service:` `principal`,
/// a Station signing for an integration it hosts) is `ServiceControl`, with
/// no owner confirmation; anything else, a native manager's `member:`
/// signature above all, is `ControlRecord`, with a fresh confirmation of the
/// body. A body that can't be read asks for the confirmation.
fn control_purpose(body: Option<&str>) -> SigningPurpose {
    let value = body.and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok());
    let own_service_key = value.is_some_and(|v| {
        let principal = v["principal"].as_str();
        principal.is_some_and(|p| p.starts_with("service:")) && v["signer"].as_str() == principal
    });
    if own_service_key {
        SigningPurpose::ServiceControl
    } else {
        SigningPurpose::ControlRecord
    }
}

/// The request the app sees for `input` signed by `key`.
pub fn sign_request(key: &KeyId, input: &SigningInput) -> SignRequest {
    let (purpose, body_json) = describe(input);
    SignRequest {
        key_id: key.0.clone(),
        purpose,
        fresh_confirmation: purpose.needs_fresh_confirmation(),
        label: input.label().as_str().into(),
        input: input.as_bytes().to_vec(),
        body_json,
    }
}

#[cfg(feature = "uniffi")]
fn provider_error(e: ProviderError) -> atem_client::Error {
    match e {
        ProviderError::UnknownKey => atem_client::Error::UnknownKey,
        ProviderError::OpenFailed => atem_client::Error::OpenFailed,
        other => atem_client::Error::Provider(other.to_string()),
    }
}

/// The app's provider as the core's `KeyProvider`.
#[cfg(feature = "uniffi")]
pub(crate) struct Platform(pub Arc<dyn AppKeyProvider>);

#[cfg(feature = "uniffi")]
impl KeyProvider for Platform {
    fn public_key(&self, key: &KeyId) -> atem_client::Result<PublicKey> {
        let data = self.0.public_key(key.0.clone()).map_err(provider_error)?;
        PublicKey::new(data.alg.into(), &data.raw)
    }

    fn sign(&self, key: &KeyId, input: &SigningInput) -> atem_client::Result<Vec<u8>> {
        self.0
            .sign(sign_request(key, input))
            .map_err(provider_error)
    }

    fn x25519(&self, key: &KeyId, peer: &[u8; 32]) -> atem_client::Result<Zeroizing<[u8; 32]>> {
        let out = Zeroizing::new(
            self.0
                .x25519(key.0.clone(), peer.to_vec())
                .map_err(provider_error)?,
        );
        let shared: [u8; 32] = out
            .as_slice()
            .try_into()
            .map_err(|_| atem_client::Error::Provider("x25519 must return 32 bytes".into()))?;
        let shared = Zeroizing::new(shared);
        if atem_client::encoding::ct_eq(&*shared, &[0u8; 32]) {
            return Err(atem_client::Error::ZeroSharedSecret);
        }
        Ok(shared)
    }

    fn hpke_open(
        &self,
        key: &KeyId,
        enc: &[u8],
        ct: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> atem_client::Result<Zeroizing<Vec<u8>>> {
        self.0
            .hpke_open(
                key.0.clone(),
                enc.to_vec(),
                ct.to_vec(),
                info.to_vec(),
                aad.to_vec(),
            )
            .map(Zeroizing::new)
            .map_err(provider_error)
    }
}

/// An in-memory key store (feature `software-keys`): for bots, whose
/// `service` key comes from their own secret store (R9.6 rule 5), and for
/// the conformance tests. Never for a native member's keys.
#[cfg(feature = "software-keys")]
#[cfg_attr(feature = "uniffi", derive(uniffi::Object))]
pub struct SoftwareKeyStore {
    keys: std::sync::Mutex<atem_client::SoftwareKeys>,
}

#[cfg(feature = "software-keys")]
fn secret32(secret: &[u8]) -> Result<Zeroizing<[u8; 32]>, AtemError> {
    let bytes: [u8; 32] = secret
        .try_into()
        .map_err(|_| AtemError::malformed("a secret is 32 bytes"))?;
    Ok(Zeroizing::new(bytes))
}

#[cfg(feature = "software-keys")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
impl SoftwareKeyStore {
    #[cfg_attr(feature = "uniffi", uniffi::constructor)]
    pub fn new() -> Arc<Self> {
        Arc::new(SoftwareKeyStore {
            keys: std::sync::Mutex::new(atem_client::SoftwareKeys::new()),
        })
    }

    /// A P-256 key from its 32-byte scalar.
    pub fn insert_p256(&self, key_id: String, secret: Vec<u8>) -> Result<(), AtemError> {
        let secret = Zeroizing::new(secret);
        self.lock()
            .insert_p256(KeyId(key_id), &*secret32(&secret)?)?;
        Ok(())
    }

    /// An Ed25519 key from its 32-byte seed.
    pub fn insert_ed25519(&self, key_id: String, seed: Vec<u8>) -> Result<(), AtemError> {
        let seed = Zeroizing::new(seed);
        self.lock()
            .insert_ed25519(KeyId(key_id), &*secret32(&seed)?);
        Ok(())
    }

    /// An X25519 key from its 32 secret bytes.
    pub fn insert_x25519(&self, key_id: String, secret: Vec<u8>) -> Result<(), AtemError> {
        let secret = Zeroizing::new(secret);
        self.lock()
            .insert_x25519(KeyId(key_id), &*secret32(&secret)?);
        Ok(())
    }

    /// A new random key; returns its public half.
    pub fn generate(&self, key_id: String, alg: KeyAlg) -> Result<PublicKeyData, AtemError> {
        let key = self.lock().generate(KeyId(key_id), alg.into())?;
        Ok((&key).into())
    }

    pub fn public_key_of(&self, key_id: String) -> Result<PublicKeyData, AtemError> {
        let key = self.lock().public_key(&KeyId(key_id))?;
        Ok((&key).into())
    }

    /// This store as an `AppKeyProvider` (pass it wherever one is asked).
    #[cfg(feature = "uniffi")]
    pub fn provider(self: Arc<Self>) -> Arc<dyn AppKeyProvider> {
        self
    }
}

#[cfg(feature = "software-keys")]
impl SoftwareKeyStore {
    pub(crate) fn lock(&self) -> std::sync::MutexGuard<'_, atem_client::SoftwareKeys> {
        self.keys.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(feature = "software-keys")]
impl KeyProvider for SoftwareKeyStore {
    fn public_key(&self, key: &KeyId) -> atem_client::Result<PublicKey> {
        self.lock().public_key(key)
    }
    fn sign(&self, key: &KeyId, input: &SigningInput) -> atem_client::Result<Vec<u8>> {
        self.lock().sign(key, input)
    }
    fn x25519(&self, key: &KeyId, peer: &[u8; 32]) -> atem_client::Result<Zeroizing<[u8; 32]>> {
        self.lock().x25519(key, peer)
    }
    fn hpke_open(
        &self,
        key: &KeyId,
        enc: &[u8],
        ct: &[u8],
        info: &[u8],
        aad: &[u8],
    ) -> atem_client::Result<Zeroizing<Vec<u8>>> {
        self.lock().hpke_open(key, enc, ct, info, aad)
    }
}

#[cfg(all(feature = "software-keys", feature = "uniffi"))]
impl AppKeyProvider for SoftwareKeyStore {
    fn public_key(&self, key_id: String) -> Result<PublicKeyData, ProviderError> {
        KeyProvider::public_key(self, &KeyId(key_id))
            .map(|k| (&k).into())
            .map_err(|e| match e {
                atem_client::Error::UnknownKey => ProviderError::UnknownKey,
                other => ProviderError::Failed {
                    reason: other.to_string(),
                },
            })
    }

    fn sign(&self, request: SignRequest) -> Result<Vec<u8>, ProviderError> {
        // The software store signs exactly the bytes it is handed; the label
        // is the first field of `input`, so the request can't lie about it
        // to a verifier.
        let fields = dec(&request.input).map_err(|_| ProviderError::Failed {
            reason: "not a signing input".into(),
        })?;
        let label = match fields.first().copied() {
            Some(l) => l,
            None => {
                return Err(ProviderError::Failed {
                    reason: "not a signing input".into(),
                });
            }
        };
        let label = [
            SignLabel::MembershipEntry,
            SignLabel::RecoveryCosign,
            SignLabel::BrowserGrant,
            SignLabel::PushHint,
            SignLabel::Seen,
            SignLabel::ChannelHost,
            SignLabel::ChannelClient,
            SignLabel::HostRoute,
            SignLabel::HostEncKey,
            SignLabel::HostWorkControl,
            // A host's mail (delegated host work II.4.2, II.4.4; host role,
            // planned): the conformance suites seal through this store.
            SignLabel::Envelope,
            SignLabel::Result,
            // A native's mail (designs/offline-tasks.md §1.3): the
            // conformance suites seal it here (a native's key is never a
            // software key, R9.6 rule 1).
            SignLabel::NativeEnvelope,
            // A service's verifier report (a bot's own key).
            SignLabel::VerifierReport,
            // A manager's signer report and Station binding proof: the
            // conformance suites sign them here (a native's key is never a
            // software key, R9.6 rule 1).
            SignLabel::SignerReport,
            SignLabel::StationBinding,
            // Unlock custody (#234): a host's copy (host role, the tests'
            // builders) and a custodian's grant, signed here by the
            // conformance suites only (a custodian's key is never a
            // software key).
            SignLabel::Custody,
            SignLabel::UnlockGrantV2,
            // K rotation v2 (#234): a manager's state and grant, signed here
            // by the conformance suites only.
            SignLabel::AccountStateV2,
            SignLabel::GrantV2,
        ]
        .into_iter()
        .find(|l| l.as_str().as_bytes() == label)
        .ok_or(ProviderError::Failed {
            reason: "unknown label".into(),
        })?;
        // One payload after the label, or a host's `enc_sig` fields (II.4.1)
        // or an unlock grant's.
        let payload = &fields[1..];
        if payload.len() != 1
            && !matches!(
                label,
                SignLabel::HostEncKey
                    | SignLabel::UnlockGrantV2
                    | SignLabel::AccountStateV2
                    | SignLabel::GrantV2
            )
        {
            return Err(ProviderError::Failed {
                reason: "not a signing input".into(),
            });
        }
        let input = SigningInput::fields(label, payload);
        if input.as_bytes() != request.input.as_slice() {
            return Err(ProviderError::Failed {
                reason: "not a signing input".into(),
            });
        }
        KeyProvider::sign(self, &KeyId(request.key_id), &input).map_err(|e| ProviderError::Failed {
            reason: e.to_string(),
        })
    }

    fn x25519(&self, key_id: String, peer: Vec<u8>) -> Result<Vec<u8>, ProviderError> {
        let peer: [u8; 32] = peer
            .as_slice()
            .try_into()
            .map_err(|_| ProviderError::Failed {
                reason: "peer is 32 bytes".into(),
            })?;
        KeyProvider::x25519(self, &KeyId(key_id), &peer)
            .map(|s| s.to_vec())
            .map_err(|e| ProviderError::Failed {
                reason: e.to_string(),
            })
    }

    fn hpke_open(
        &self,
        key_id: String,
        enc: Vec<u8>,
        ct: Vec<u8>,
        info: Vec<u8>,
        aad: Vec<u8>,
    ) -> Result<Vec<u8>, ProviderError> {
        KeyProvider::hpke_open(self, &KeyId(key_id), &enc, &ct, &info, &aad)
            .map(|p| p.to_vec())
            .map_err(|e| match e {
                // The seal doesn't open under this key: an AEAD refusal or
                // an `enc` that isn't a key (`open_with_secret`). Anything
                // else is the store's own.
                atem_client::Error::OpenFailed => ProviderError::OpenFailed,
                other => ProviderError::Failed {
                    reason: other.to_string(),
                },
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry_input(action: &str) -> SigningInput {
        let body = format!(r#"{{"action":"{action}","type":"atem-membership-entry"}}"#);
        SigningInput::new(SignLabel::MembershipEntry, body.as_bytes())
    }

    /// A native envelope (designs/offline-tasks.md §1.3, agreed with
    /// Astation, #120 7689760742 item 3) is `NativeMail`: R9.6 rule 3's
    /// routine class, as the channel signature that carries a
    /// `work_enqueue` today (no fresh confirmation), with its body shown.
    #[test]
    fn a_native_envelope_is_routine_native_mail() {
        let body = br#"{"type":"atem-native-envelope","v":1}"#;
        let request = sign_request(
            &KeyId::new("k"),
            &SigningInput::new(SignLabel::NativeEnvelope, body),
        );
        assert_eq!(request.purpose, SigningPurpose::NativeMail);
        assert!(!request.fresh_confirmation);
        assert!(!SigningPurpose::NativeMail.needs_fresh_confirmation());
        assert_eq!(request.label, "atem-native-envelope-v1");
        assert_eq!(
            request.body_json.as_deref(),
            Some(std::str::from_utf8(body).unwrap())
        );
    }

    /// R9.6 rules 3–4: only the channel signature may reuse a confirmation;
    /// every entry, the kit and grants ask afresh and show the body.
    #[test]
    fn every_signing_input_names_its_purpose() {
        let cases = [
            ("genesis", SigningPurpose::Genesis),
            ("add", SigningPurpose::Enroll),
            ("remove", SigningPurpose::Remove),
            ("set_roles", SigningPurpose::Roles),
            ("add_host", SigningPurpose::Host),
            ("remove_host", SigningPurpose::Host),
            // Groups and a host's encryption key: each names what the
            // owner confirms, never `Enroll`.
            ("group_set", SigningPurpose::Group),
            ("group_remove", SigningPurpose::Group),
            ("host_enc_key", SigningPurpose::HostEncKey),
            ("recovery_add", SigningPurpose::Recovery),
            ("recovery_approve", SigningPurpose::Recovery),
            ("recovery_veto", SigningPurpose::Recovery),
            ("set_recovery_key", SigningPurpose::Kit),
            ("k_backup", SigningPurpose::KeyBackup),
            ("unknown", SigningPurpose::Enroll),
        ];
        for (action, purpose) in cases {
            let request = sign_request(&KeyId::new("k"), &entry_input(action));
            assert_eq!(request.purpose, purpose, "{action}");
            assert!(request.fresh_confirmation, "{action}");
            assert!(request.body_json.unwrap().contains(action));
            assert_eq!(request.label, "atem-membership-entry-v1");
        }
        let enc_sig = sign_request(
            &KeyId::new("k"),
            &SigningInput::fields(SignLabel::HostEncKey, &[b"acct", &[7u8; 32]]),
        );
        assert_eq!(enc_sig.purpose, SigningPurpose::HostSigning);
        assert!(!enc_sig.fresh_confirmation);
        assert_eq!(enc_sig.body_json, None);
        assert_eq!(enc_sig.label, "atem-host-enc-key-v1");
        let channel = sign_request(
            &KeyId::new("k"),
            &SigningInput::new(SignLabel::ChannelClient, &[7u8; 32]),
        );
        assert_eq!(channel.purpose, SigningPurpose::Channel);
        assert!(!channel.fresh_confirmation);
        assert_eq!(channel.body_json, None);
        for (label, purpose) in [
            (SignLabel::RecoveryCosign, SigningPurpose::Kit),
            (SignLabel::BrowserGrant, SigningPurpose::BrowserGrant),
            (SignLabel::PushHint, SigningPurpose::HostSigning),
            (SignLabel::Seen, SigningPurpose::HostSigning),
            (SignLabel::ChannelHost, SigningPurpose::HostSigning),
            // A host route proof: the host's own signing.
            (SignLabel::HostRoute, SigningPurpose::HostSigning),
            // A custody copy of its storage key: the host's own signing
            // (e2e-encryption.md "Unlock custody (#234)").
            (SignLabel::Custody, SigningPurpose::HostSigning),
            // A control record whose body can't be read asks the owner.
            (SignLabel::HostWorkControl, SigningPurpose::ControlRecord),
        ] {
            let request = sign_request(&KeyId::new("k"), &SigningInput::new(label, b"{}"));
            assert_eq!(request.purpose, purpose, "{label:?}");
            assert_eq!(
                request.fresh_confirmation,
                purpose != SigningPurpose::HostSigning
            );
        }
    }

    /// A member's verifier report (Astation #101): its own purpose, never a
    /// fresh confirmation (the provider signs only a key that needs no
    /// interaction, else `Cancelled`), with the body shown.
    #[test]
    fn a_verifier_report_names_its_purpose_and_asks_no_confirmation() {
        let body = br#"{"slot":"astation-ios","type":"atem-verifier-report","v":1}"#;
        let request = sign_request(
            &KeyId::new("k"),
            &SigningInput::new(SignLabel::VerifierReport, body),
        );
        assert_eq!(request.purpose, SigningPurpose::VerifierReport);
        assert!(!request.fresh_confirmation);
        assert!(!SigningPurpose::VerifierReport.needs_fresh_confirmation());
        assert_eq!(request.label, "atem-verifier-report-v1");
        assert_eq!(
            request.body_json.as_deref().map(str::as_bytes),
            Some(&body[..])
        );
        assert_eq!(
            SignLabel::from(SignLabelKind::VerifierReport),
            SignLabel::VerifierReport
        );
    }

    /// A native manager's signer report (Astation #114 item 4): its own
    /// purpose and a fresh confirmation of the body (the plan, the origin,
    /// the counts, and the barrier holding this device's stops), never in
    /// the background.
    #[test]
    fn a_signer_report_names_its_purpose_and_asks_a_fresh_confirmation() {
        let body = br#"{"slot":"astation-ios","type":"atem-signer-report","v":2}"#;
        let request = sign_request(
            &KeyId::new("k"),
            &SigningInput::new(SignLabel::SignerReport, body),
        );
        assert_eq!(request.purpose, SigningPurpose::SignerReport);
        assert!(request.fresh_confirmation);
        assert!(SigningPurpose::SignerReport.needs_fresh_confirmation());
        assert_eq!(request.label, "atem-signer-report-v2");
        assert_eq!(
            request.body_json.as_deref().map(str::as_bytes),
            Some(&body[..])
        );
        assert_eq!(
            SignLabel::from(SignLabelKind::SignerReport),
            SignLabel::SignerReport
        );
    }

    /// A native manager's Station binding proof (delegated host-work III.5
    /// (b)): its own purpose and a fresh confirmation of the body every time
    /// (never the 5-minute reuse, never in the background), with the body
    /// shown: the Station, the action, the R9 account and the Agora.Build
    /// accounts it names.
    #[test]
    fn a_station_binding_names_its_purpose_and_asks_a_fresh_confirmation() {
        let body = br#"{"action":"bind","type":"atem-station-binding","v":1}"#;
        let request = sign_request(
            &KeyId::new("k"),
            &SigningInput::new(SignLabel::StationBinding, body),
        );
        assert_eq!(request.purpose, SigningPurpose::StationBinding);
        assert!(request.fresh_confirmation);
        assert!(SigningPurpose::StationBinding.needs_fresh_confirmation());
        assert_eq!(request.label, "atem-station-binding-v1");
        assert_eq!(
            request.body_json.as_deref().map(str::as_bytes),
            Some(&body[..])
        );
        assert_eq!(
            SignLabel::from(SignLabelKind::StationBinding),
            SignLabel::StationBinding
        );
    }

    /// A manager's account Credentials statement (e2e-encryption.md
    /// "Labels and signing", #236 review M4): its own purpose for all four
    /// labels, a fresh confirmation every time, and no body (the statement
    /// is signed over its fields).
    #[test]
    fn a_credential_statement_asks_a_fresh_confirmation() {
        for (kind, label, text) in [
            (
                SignLabelKind::CredRow,
                SignLabel::CredRow,
                "atem-cred-row-v1",
            ),
            (
                SignLabelKind::CredManifest,
                SignLabel::CredManifest,
                "atem-cred-manifest-v1",
            ),
            (
                SignLabelKind::ScopeDirectory,
                SignLabel::ScopeDirectory,
                "atem-scope-directory-v1",
            ),
            (
                SignLabelKind::CredGrant,
                SignLabel::CredGrant,
                "atem-cred-grant-v1",
            ),
        ] {
            assert_eq!(SignLabel::from(kind), label);
            let input = SigningInput::fields(label, &[b"acct-1", b"mgr-1"]);
            let request = sign_request(&KeyId::new("k"), &input);
            assert_eq!(request.purpose, SigningPurpose::Credentials, "{text}");
            assert!(request.fresh_confirmation);
            assert_eq!(request.label, text);
            assert_eq!(request.input, input.as_bytes());
            assert_eq!(request.body_json, None);
        }
        assert!(SigningPurpose::Credentials.needs_fresh_confirmation());
    }

    /// A manager's host lock statement (designs/credentials.md "Lock by
    /// hand, and the off switch"): from its input alone, a fresh
    /// confirmation and no body; the routine purpose is only the
    /// request's, which knows the previous statement.
    #[test]
    fn a_host_lock_statement_asks_a_fresh_confirmation_by_itself() {
        assert_eq!(
            SignLabel::from(SignLabelKind::HostLock),
            SignLabel::HostLock
        );
        let input = SigningInput::fields(SignLabel::HostLock, &[b"acct-1", b"mgr-1"]);
        let request = sign_request(&KeyId::new("k"), &input);
        assert_eq!(request.purpose, SigningPurpose::HostLock);
        assert!(request.fresh_confirmation);
        assert_eq!(request.label, "atem-host-lock-v1");
        assert_eq!(request.input, input.as_bytes());
        assert_eq!(request.body_json, None);
        assert!(SigningPurpose::HostLock.needs_fresh_confirmation());
        assert!(!SigningPurpose::HostLockRoutine.needs_fresh_confirmation());
    }

    /// A statement of the owner's commands (session-v1 R9.19), signed over
    /// its fields: a fresh confirmation every time.
    #[test]
    fn a_command_statement_asks_a_fresh_confirmation() {
        assert_eq!(SignLabel::from(SignLabelKind::Command), SignLabel::Command);
        let input = SigningInput::fields(SignLabel::Command, &[b"acct-1", b"mgr-1"]);
        let request = sign_request(&KeyId::new("k"), &input);
        assert_eq!(request.purpose, SigningPurpose::Command);
        assert!(request.fresh_confirmation);
        assert_eq!(request.label, "atem-command-v1");
        assert_eq!(request.input, input.as_bytes());
        assert_eq!(request.body_json, None);
    }

    /// Unlock custody's statements (e2e-encryption.md "Unlock custody
    /// (#234)"), each over fields, so the input gives no body: a
    /// custodian's grant has its own purpose, `UnlockGrant`, which asks a
    /// fresh confirmation every time ("A custodian's checks of an unlock
    /// request"; its `body_json` comes from `UnlockGrantRequest`, which
    /// knows the confirmations, and asks `UnlockGrantRoutine` for an
    /// automatic unlock's, which has none); a host's request, and its
    /// machine proof, are the host's own signing, never an app's.
    #[test]
    fn the_unlock_statements_name_their_purposes() {
        let grant = SigningInput::fields(SignLabel::UnlockGrantV2, &[b"acct-1", b"dev-mac"]);
        let request = sign_request(&KeyId::new("k"), &grant);
        assert_eq!(request.purpose, SigningPurpose::UnlockGrant);
        assert_eq!(
            SignLabel::from(SignLabelKind::UnlockGrantV2),
            SignLabel::UnlockGrantV2
        );
        assert_eq!(SignLabel::from(SignLabelKind::Custody), SignLabel::Custody);
        assert!(request.fresh_confirmation);
        assert!(request.purpose.needs_fresh_confirmation());
        assert!(!SigningPurpose::UnlockGrantRoutine.needs_fresh_confirmation());
        assert_eq!(request.label, "atem-unlock-grant-v2");
        assert_eq!(request.body_json, None);
        for (label, text) in [
            (SignLabel::UnlockRequest, "atem-unlock-request-v1"),
            (SignLabel::MachineProof, "atem-machine-proof-v1"),
        ] {
            let unlock = SigningInput::fields(label, &[b"acct-1", b"host-a"]);
            let request = sign_request(&KeyId::new("k"), &unlock);
            assert_eq!(request.purpose, SigningPurpose::HostSigning);
            assert!(!request.fresh_confirmation);
            assert_eq!(request.label, text);
            assert_eq!(request.body_json, None);
        }
    }

    /// K rotation v2's statements (e2e-encryption.md "K rotation v2
    /// (#234)"), each over fields, so no body: a manager's state and its
    /// grant to a host are both routine (owner decision 2026-12-20).
    #[test]
    fn the_key_statements_name_their_purposes() {
        for (label, kind, purpose, fresh) in [
            (
                SignLabel::AccountStateV2,
                SignLabelKind::AccountStateV2,
                SigningPurpose::KeyState,
                false,
            ),
            (
                SignLabel::GrantV2,
                SignLabelKind::GrantV2,
                SigningPurpose::KeyGrant,
                false,
            ),
        ] {
            let input = SigningInput::fields(label, &[b"acct-1", b"dev-mac"]);
            let request = sign_request(&KeyId::new("k"), &input);
            assert_eq!(request.purpose, purpose);
            assert_eq!(request.fresh_confirmation, fresh);
            assert_eq!(purpose.needs_fresh_confirmation(), fresh);
            assert_eq!(request.label, label.as_str());
            assert_eq!(request.body_json, None);
            assert_eq!(SignLabel::from(kind), label);
        }
    }

    /// A control record's purpose follows its signer (I.5.4): a native
    /// manager's needs a fresh confirmation of the body; a Station signing
    /// with the integration's own service key needs none.
    #[test]
    fn a_control_record_names_its_signer() {
        let control = |principal: &str, signer: &str| {
            let body = format!(
                r#"{{"action":"revoke","principal":"{principal}","signer":"{signer}","type":"atem-host-work-control"}}"#
            );
            sign_request(
                &KeyId::new("k"),
                &SigningInput::new(SignLabel::HostWorkControl, body.as_bytes()),
            )
        };
        for (principal, signer, purpose) in [
            (
                "service:svc-1",
                "member:dev-mac",
                SigningPurpose::ControlRecord,
            ),
            (
                "host:host-a",
                "member:dev-mac",
                SigningPurpose::ControlRecord,
            ),
            (
                "service:svc-1",
                "service:svc-1",
                SigningPurpose::ServiceControl,
            ),
            // A host's own key signs no record: never without the owner.
            ("host:host-a", "host:host-a", SigningPurpose::ControlRecord),
            (
                "service:svc-1",
                "service:svc-2",
                SigningPurpose::ControlRecord,
            ),
        ] {
            let request = control(principal, signer);
            assert_eq!(request.purpose, purpose, "{principal} by {signer}");
            assert_eq!(
                request.fresh_confirmation,
                purpose == SigningPurpose::ControlRecord,
                "{principal} by {signer}"
            );
            assert_eq!(request.label, "atem-host-work-control-v1");
            assert!(request.body_json.unwrap().contains(signer));
        }
    }

    /// The software store signs only a well-formed signing input, so a
    /// caller can't make it sign bytes outside a domain.
    #[cfg(all(feature = "software-keys", feature = "uniffi"))]
    #[test]
    fn the_software_store_signs_only_signing_inputs() {
        let store = SoftwareKeyStore::new();
        store.insert_ed25519("k".into(), vec![7u8; 32]).unwrap();
        let good = sign_request(&KeyId::new("k"), &entry_input("remove"));
        assert_eq!(
            AppKeyProvider::sign(&*store, good.clone()).unwrap().len(),
            64
        );
        let mut raw = good.clone();
        raw.input = b"just some bytes".to_vec();
        assert!(AppKeyProvider::sign(&*store, raw).is_err());
        let mut unlabelled = good;
        unlabelled.input = atem_client::encoding::enc(&[b"not-a-label", b"{}"]);
        assert!(AppKeyProvider::sign(&*store, unlabelled).is_err());
        // Every label the core signs with: a control record, a host route
        // proof, a service's verifier report, a manager's signer
        // report and Station binding proof (the conformance suites sign them
        // here), and a host's enc_sig over several fields.
        for input in [
            SigningInput::new(SignLabel::HostWorkControl, b"{}"),
            SigningInput::new(SignLabel::VerifierReport, b"{}"),
            SigningInput::new(SignLabel::SignerReport, b"{}"),
            SigningInput::new(SignLabel::StationBinding, b"{}"),
            SigningInput::new(SignLabel::HostRoute, b"{}"),
            SigningInput::fields(SignLabel::HostEncKey, &[b"acct", &[7u8; 32], b"host-a"]),
        ] {
            let request = sign_request(&KeyId::new("k"), &input);
            let sig = AppKeyProvider::sign(&*store, request).unwrap();
            let public = KeyProvider::public_key(&*store, &KeyId::new("k")).unwrap();
            public.verify(&input, &sig).unwrap();
        }
        // Bytes after a valid input, or a second field beside a body, are no
        // signing input.
        for extra in [&[0u8, 0, 0][..], &[0, 0, 0, 0]] {
            let mut trailing = sign_request(&KeyId::new("k"), &entry_input("remove"));
            trailing.input.extend_from_slice(extra);
            assert!(AppKeyProvider::sign(&*store, trailing).is_err());
        }
        // A host's mail is signed through the store too (host role).
        for label in [SignLabel::Envelope, SignLabel::Result] {
            let request = sign_request(&KeyId::new("k"), &SigningInput::new(label, b"{}"));
            assert_eq!(request.purpose, SigningPurpose::HostSigning);
            assert_eq!(AppKeyProvider::sign(&*store, request).unwrap().len(), 64);
        }
        // So is a native's envelope (the conformance suites; a native's key
        // is never a software key, R9.6 rule 1).
        let request = sign_request(
            &KeyId::new("k"),
            &SigningInput::new(SignLabel::NativeEnvelope, b"{}"),
        );
        assert_eq!(request.purpose, SigningPurpose::NativeMail);
        assert_eq!(AppKeyProvider::sign(&*store, request).unwrap().len(), 64);
    }

    /// A seal that doesn't open under the key is `ProviderError::OpenFailed`
    /// from a platform provider (`AppKeyProvider::hpke_open`) and the core's
    /// `OpenFailed` through it, so the core judges the object; a key the
    /// provider doesn't have stays the provider's failure.
    #[cfg(all(feature = "software-keys", feature = "uniffi"))]
    #[test]
    fn a_seal_that_does_not_open_is_open_failed_through_the_platform() {
        let store = SoftwareKeyStore::new();
        store.insert_x25519("enc".into(), vec![9u8; 32]).unwrap();
        let public = KeyProvider::public_key(&*store, &KeyId::new("enc")).unwrap();
        let sealed =
            atem_client::hpke::seal(public.as_32().unwrap(), b"info", b"", b"plain").unwrap();
        let platform = Platform(store.clone().provider());
        let enc_key = KeyId::new("enc");
        let open =
            |info: &[u8], ct: &[u8]| platform.hpke_open(&enc_key, &sealed.enc, ct, info, b"");
        assert_eq!(&open(b"info", &sealed.ct).unwrap()[..], b"plain");
        assert_eq!(
            open(b"other info", &sealed.ct),
            Err(atem_client::Error::OpenFailed)
        );
        let mut flipped = sealed.ct.clone();
        flipped[0] ^= 1;
        assert_eq!(open(b"info", &flipped), Err(atem_client::Error::OpenFailed));
        // The store itself, as a foreign provider: the typed case, for an
        // AEAD refusal and for an `enc` that isn't a key.
        let foreign = |enc: &[u8], ct: &[u8], info: &[u8]| {
            AppKeyProvider::hpke_open(
                &*store,
                "enc".into(),
                enc.to_vec(),
                ct.to_vec(),
                info.to_vec(),
                vec![],
            )
        };
        assert_eq!(
            foreign(&sealed.enc, &flipped, b"info"),
            Err(ProviderError::OpenFailed)
        );
        assert_eq!(
            foreign(&[1u8; 31], &sealed.ct, b"info"),
            Err(ProviderError::OpenFailed)
        );
        assert!(matches!(
            AppKeyProvider::hpke_open(
                &*store,
                "gone".into(),
                sealed.enc.to_vec(),
                sealed.ct.clone(),
                b"info".to_vec(),
                vec![]
            ),
            Err(ProviderError::Failed { .. } | ProviderError::UnknownKey)
        ));
        let missing =
            platform.hpke_open(&KeyId::new("gone"), &sealed.enc, &sealed.ct, b"info", b"");
        assert!(
            matches!(
                missing,
                Err(atem_client::Error::Provider(_) | atem_client::Error::UnknownKey)
            ),
            "{missing:?}"
        );
    }
}
