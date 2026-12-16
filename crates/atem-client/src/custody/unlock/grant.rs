//! The grant back: `atem-unlock-grant-v2` (e2e-encryption.md "Unlock
//! custody (#234)", "The grant back: `atem-unlock-grant-v2`" and "The home
//! Astation's branch"; agreed with Astation, #120 7727695614). The grant
//! names its signer instead of a `sign_gen`, as the credential statements
//! do:
//!
//! ```text
//! atem-unlock-grant-v2 = enc(label, account, signer, device_id, storage_kid,
//!                            SHA-256(request statement bytes), sealed_hash)
//! ```
//!
//! - `signer` is the custodian's device-list `device_id`. It signs with its
//!   `auth_key`: P-256 ECDSA over SHA-256 of the statement, 64-byte `r ‖ s`
//!   with low S, with a fresh confirmation every time.
//! - The seal is step 2a's: HPKE to the request's `e_pub` with
//!   [`unlock_info`], an empty AAD, the 32-byte storage key;
//!   `sealed_hash = SHA-256(enc(encapped_key, ciphertext))`.
//! - On the wire, today's `unlockGrant` shape ([`GrantWire`]): `{"grant":
//!   {"statement", "signature"}, "encapped_key", "ciphertext"}`, each
//!   standard base64.
//!
//! The custodian's side: [`UnlockGrantRequest::new`] from a
//! [`CheckedRequest`] and the key it holds (sealing it with a fresh
//! ephemeral), then [`UnlockGrantRequest::finish`] with the provider's
//! signature, or [`sign_unlock_grant`].
//!
//! **The host's acceptance** ([`check_grant`]), in this order; the first
//! check that fails decides:
//!
//! 1. `malformed`: not the v2 label, not seven fields, an id outside the id
//!    rule, a kid that isn't 8 lowercase hex characters, a hash that isn't
//!    32 bytes ([`UnlockGrantV2::parse`]; and a wire that doesn't read);
//! 2. the signer's class at the host's committed head ([`Judge::List`]):
//!    absent, `signer_unknown` (the host's list may be behind); an Ed25519
//!    manager, `signer_not_p256`; removed, demoted or a service,
//!    `signer_not_custodian`. With no list pinned, the home's branch instead
//!    ([`Judge::Home`]): the home Astation's `astation_sign_pub` the host
//!    pinned in `cred/state.json`, the Mac's device-list `auth_key`;
//! 3. `bad_signature`: not 64 bytes, a high S, or not verifying with the
//!    signer's `auth_key` (or the home's key);
//! 4. `mismatch`: another `account` or `device_id` than the host's own, a
//!    request hash other than the request in flight's, a `storage_kid` other
//!    than the request's, a `sealed_hash` other than the seal's;
//! 5. the open with `E` ([`CheckedGrant::finish_open`] on what the open
//!    gave), whose plaintext must be 32 bytes (`open_failed` otherwise); then
//!    the sealed file that carries that kid (the cred agent's).
//!
//! The host accepts grants on a frozen list too, by its last committed head
//! (e2e-encryption.md "The cred agent reads the list itself"), and after a
//! custody alarm (plan ruling O24: the alarm stops new copies, not grants).
//!
//! Atem's readings, for Astation's agreement:
//! - step 2 (the list's): a signer the list holds but never as a member (a
//!   host, current or removed, or the recovery key) is
//!   `signer_not_custodian`, as the credentials reader's
//!   `signer_not_manager`; the subject of a `recovery_add` still pending or
//!   cancelled on the host is `signer_not_custodian` (the list isn't
//!   behind);
//! - step 2 (the home's): a pinned home key that isn't P-256 is
//!   `signer_not_p256`;
//! - step 1: `account` needs only to be UTF-8 (the design's list names no
//!   bound; its value is step 4's); the wire is exactly its three fields
//!   and the grant's two, each standard base64 with canonical padding;
//! - step 4 also refuses a request in flight that doesn't read or names
//!   another account or device than the host's, and on the list's branch a
//!   list of another account than the host's: fail closed;
//! - step 5 (plan ruling O12, posted to Astation on #234 7761400937): `E` is
//!   used once, by the open that succeeds. A grant that passes 1 to 4 but
//!   doesn't open is refused to its custodian (`unlock_result` `refused`)
//!   and `E` is kept for the next grant.
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use super::check::{CheckedRequest, Confirmation, DeniedCode, RequestRefusal, require_custodian};
use super::request::{UnlockRequest, request_hash, unlock_info};
use crate::custody::custodians::{Standing, custodian, standing};
use crate::custody::object::{STORAGE_KEY_BYTES, kid_ok};
use crate::domain::{SignLabel, SigningInput};
use crate::encoding::{Hash32, dec};
use crate::error::{Error, Result};
use crate::hpke::{self, Sealed};
use crate::keys::{Alg, PublicKey, normalize_signature};
use crate::membership::entry::id_ok;
use crate::membership::{Membership, RECOVERY_SIGNER};
use crate::provider::{KeyId, KeyProvider};

/// A custodian's answer to exactly one unlock request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockGrantV2 {
    pub account: String,
    /// The custodian's device-list `device_id`.
    pub signer: String,
    /// The host's `atem_device_id`.
    pub device_id: String,
    /// The kid released: the request's.
    pub storage_kid: String,
    /// `SHA-256` of the request's exact statement bytes.
    pub request_hash: Hash32,
    /// `SHA-256(enc(encapped_key, ciphertext))` of the seal.
    pub sealed_hash: Hash32,
}

impl UnlockGrantV2 {
    pub const LABEL: &'static str = SignLabel::UnlockGrantV2.as_str();
    /// The statement's fields, its label first.
    pub const FIELDS: usize = 7;

    /// The statement: its exact bytes, which are its signing input.
    pub fn encode(&self) -> Vec<u8> {
        self.signing_input().as_bytes().to_vec()
    }

    /// What the custodian's `auth_key` signs: the statement itself.
    pub fn signing_input(&self) -> SigningInput {
        SigningInput::fields(
            SignLabel::UnlockGrantV2,
            &[
                self.account.as_bytes(),
                self.signer.as_bytes(),
                self.device_id.as_bytes(),
                self.storage_kid.as_bytes(),
                self.request_hash.as_bytes(),
                self.sealed_hash.as_bytes(),
            ],
        )
    }

    /// Step 1: the strict reader of a statement's exact bytes. Every
    /// refusal is `malformed`.
    pub fn parse(statement: &[u8]) -> std::result::Result<UnlockGrantV2, GrantRefusal> {
        let fields =
            dec(statement).map_err(|_| GrantRefusal::malformed("the statement doesn't decode"))?;
        if fields.first().copied() != Some(Self::LABEL.as_bytes()) {
            return Err(GrantRefusal::malformed("not an atem-unlock-grant-v2"));
        }
        if fields.len() != Self::FIELDS {
            return Err(GrantRefusal::malformed("a v2 grant has seven fields"));
        }
        let text = |field: &[u8]| {
            String::from_utf8(field.to_vec())
                .map_err(|_| GrantRefusal::malformed("a text field isn't UTF-8"))
        };
        let id = |field: &[u8], what: &'static str| {
            let id = text(field)?;
            if id_ok(&id) {
                Ok(id)
            } else {
                Err(GrantRefusal::malformed(what))
            }
        };
        let hash = |field: &[u8], what: &'static str| {
            <[u8; 32]>::try_from(field)
                .map(Hash32)
                .map_err(|_| GrantRefusal::malformed(what))
        };
        let storage_kid = text(fields[4])?;
        if !kid_ok(&storage_kid) {
            return Err(GrantRefusal::malformed("storage_kid isn't 8 lowercase hex"));
        }
        let grant = UnlockGrantV2 {
            account: text(fields[1])?,
            signer: id(fields[2], "signer is outside the id rule")?,
            device_id: id(fields[3], "device_id is outside the id rule")?,
            storage_kid,
            request_hash: hash(fields[5], "the request hash isn't 32 bytes")?,
            sealed_hash: hash(fields[6], "sealed_hash isn't 32 bytes")?,
        };
        debug_assert_eq!(grant.encode(), statement);
        Ok(grant)
    }
}

/// The grant as it travels (today's `unlockGrant` shape): the statement's
/// exact bytes and its 64-byte `r ‖ s` signature (`grant`, a `SignedWire`),
/// the HPKE encapsulated key and the ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantWire {
    pub statement: Vec<u8>,
    pub signature: Vec<u8>,
    pub encapped_key: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl GrantWire {
    /// `{"grant": {"statement", "signature"}, "encapped_key",
    /// "ciphertext"}`, each standard base64.
    pub fn to_json(&self) -> Value {
        json!({
            "grant": {
                "statement": STANDARD.encode(&self.statement),
                "signature": STANDARD.encode(&self.signature),
            },
            "encapped_key": STANDARD.encode(&self.encapped_key),
            "ciphertext": STANDARD.encode(&self.ciphertext),
        })
    }

    /// Exactly those fields, each standard base64 with canonical padding;
    /// anything else is `malformed` (step 1).
    pub fn from_json(value: &Value) -> std::result::Result<GrantWire, GrantRefusal> {
        fn exactly<'a>(
            value: &'a Value,
            keys: &[&str],
            what: &'static str,
        ) -> std::result::Result<&'a Map<String, Value>, GrantRefusal> {
            value
                .as_object()
                .filter(|o| o.len() == keys.len() && keys.iter().all(|k| o.contains_key(*k)))
                .ok_or_else(|| GrantRefusal::malformed(what))
        }
        let b64 = |o: &Map<String, Value>, k: &str| {
            o[k].as_str()
                .and_then(|t| STANDARD.decode(t).ok())
                .ok_or_else(|| GrantRefusal::malformed("a field isn't standard base64"))
        };
        let o = exactly(
            value,
            &["grant", "encapped_key", "ciphertext"],
            "a grant is exactly {grant, encapped_key, ciphertext}",
        )?;
        let g = exactly(
            &o["grant"],
            &["statement", "signature"],
            "grant is exactly {statement, signature}",
        )?;
        Ok(GrantWire {
            statement: b64(g, "statement")?,
            signature: b64(g, "signature")?,
            encapped_key: b64(o, "encapped_key")?,
            ciphertext: b64(o, "ciphertext")?,
        })
    }

    /// `SHA-256(enc(encapped_key, ciphertext))`: what the statement must
    /// name.
    pub fn sealed_hash(&self) -> Hash32 {
        Hash32::of_enc(&[&self.encapped_key, &self.ciphertext])
    }
}

/// Why the host refuses a grant (steps 1 to 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantCode {
    /// 1. Not a v2 grant by its rules.
    Malformed,
    /// 2. The signer is absent from the host's committed list.
    SignerUnknown,
    /// 2. The signer is a manager whose `auth_key` isn't P-256.
    SignerNotP256,
    /// 2. The signer is removed, demoted, a service (or not a custodian
    ///    otherwise).
    SignerNotCustodian,
    /// 3. The signature doesn't verify (64 bytes, low S).
    BadSignature,
    /// 4. Another account, device, request, kid or seal.
    Mismatch,
    /// 5. The seal doesn't open with `E`, or its plaintext isn't 32 bytes.
    OpenFailed,
}

impl GrantCode {
    pub const ALL: [GrantCode; 7] = [
        GrantCode::Malformed,
        GrantCode::SignerUnknown,
        GrantCode::SignerNotP256,
        GrantCode::SignerNotCustodian,
        GrantCode::BadSignature,
        GrantCode::Mismatch,
        GrantCode::OpenFailed,
    ];

    /// The stable code (the vectors' `outcome`).
    pub const fn as_str(self) -> &'static str {
        match self {
            GrantCode::Malformed => "malformed",
            GrantCode::SignerUnknown => "signer_unknown",
            GrantCode::SignerNotP256 => "signer_not_p256",
            GrantCode::SignerNotCustodian => "signer_not_custodian",
            GrantCode::BadSignature => "bad_signature",
            GrantCode::Mismatch => "mismatch",
            GrantCode::OpenFailed => "open_failed",
        }
    }

    pub fn of_str(code: &str) -> Option<GrantCode> {
        GrantCode::ALL.into_iter().find(|c| c.as_str() == code)
    }
}

/// A refused grant: its code and why, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRefusal {
    pub code: GrantCode,
    pub reason: String,
}

impl GrantRefusal {
    pub fn new(code: GrantCode, reason: impl Into<String>) -> Self {
        GrantRefusal {
            code,
            reason: reason.into(),
        }
    }

    fn malformed(reason: impl Into<String>) -> Self {
        GrantRefusal::new(GrantCode::Malformed, reason)
    }

    fn mismatch(reason: impl Into<String>) -> Self {
        GrantRefusal::new(GrantCode::Mismatch, reason)
    }

    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }
}

impl std::fmt::Display for GrantRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.reason)
    }
}

impl std::error::Error for GrantRefusal {}

/// Who judges a grant's signer (step 2).
#[derive(Debug, Clone, Copy)]
pub enum Judge<'a> {
    /// The host's committed device list: a custodian at its head (its last
    /// committed head on a frozen list).
    List(&'a Membership),
    /// No list pinned: the home Astation's branch, with the
    /// `astation_sign_pub` the host pinned for its home (P-256 SEC1, the
    /// Mac's device-list `auth_key`). The host takes this branch only for
    /// its home, the paired Astation, on a link that Astation
    /// authenticated (plan ruling O26); the core checks the signature.
    Home { astation_sign_pub: &'a PublicKey },
}

/// Step 2 on the list's branch: the signer's `auth_key` if it is a
/// custodian at the list's head.
fn signer_key(list: &Membership, signer: &str) -> std::result::Result<PublicKey, GrantRefusal> {
    match standing(list, signer) {
        Standing::Custodian => custodian(list, signer).map(|c| c.auth_key).ok_or_else(|| {
            GrantRefusal::new(GrantCode::SignerNotCustodian, "the signer has no keys")
        }),
        Standing::Absent
            if signer != RECOVERY_SIGNER
                && list.host(signer).is_none()
                && list.removed_host(signer).is_none() =>
        {
            Err(GrantRefusal::new(
                GrantCode::SignerUnknown,
                format!("{signer} isn't in the host's committed device list"),
            ))
        }
        Standing::NotP256 => Err(GrantRefusal::new(
            GrantCode::SignerNotP256,
            format!("{signer} is a manager whose auth_key isn't P-256"),
        )),
        other => Err(GrantRefusal::new(
            GrantCode::SignerNotCustodian,
            format!(
                "{signer} isn't a custodian at the host's committed head ({})",
                if other == Standing::Absent {
                    "a host or the recovery key"
                } else {
                    other.as_str()
                }
            ),
        )),
    }
}

/// The host's check of `grant` for the request in flight (`request`, its
/// exact statement bytes), steps 1 to 4, by `judge`, as the host
/// `account_id`/`device_id` (its own). Gives what step 5 opens with `E`.
pub fn check_grant(
    grant: &GrantWire,
    request: &[u8],
    judge: Judge<'_>,
    account_id: &str,
    device_id: &str,
) -> std::result::Result<CheckedGrant, GrantRefusal> {
    // 1.
    let statement = UnlockGrantV2::parse(&grant.statement)?;
    // 2.
    let key = match judge {
        Judge::List(list) => signer_key(list, &statement.signer)?,
        Judge::Home { astation_sign_pub } => {
            if astation_sign_pub.alg() != Alg::P256 {
                return Err(GrantRefusal::new(
                    GrantCode::SignerNotP256,
                    "the home Astation's pinned key isn't P-256",
                ));
            }
            astation_sign_pub.clone()
        }
    };
    // 3.
    if grant.signature.len() != 64
        || key
            .verify(&statement.signing_input(), &grant.signature)
            .is_err()
    {
        return Err(GrantRefusal::new(
            GrantCode::BadSignature,
            "the signature doesn't verify with the signer's auth_key (64 bytes, low S)",
        ));
    }
    // 4.
    if let Judge::List(list) = judge
        && list.account_id() != account_id
    {
        return Err(GrantRefusal::mismatch(
            "the list is another account's than the host's",
        ));
    }
    if statement.account != account_id || statement.device_id != device_id {
        return Err(GrantRefusal::mismatch(
            "another account or device than the host's",
        ));
    }
    let in_flight = UnlockRequest::parse(request)
        .map_err(|_| GrantRefusal::mismatch("the request in flight isn't an unlock request"))?;
    if in_flight.account != account_id || in_flight.device_id != device_id {
        return Err(GrantRefusal::mismatch(
            "the request in flight names another account or device than the host's",
        ));
    }
    if statement.request_hash != request_hash(request) {
        return Err(GrantRefusal::mismatch("it answers another request"));
    }
    if statement.storage_kid != in_flight.storage_kid {
        return Err(GrantRefusal::mismatch(format!(
            "it releases {}, the request names {}",
            statement.storage_kid, in_flight.storage_kid
        )));
    }
    if statement.sealed_hash != grant.sealed_hash() {
        return Err(GrantRefusal::mismatch("sealed_hash isn't the seal's"));
    }
    let info = unlock_info(
        &statement.account,
        &statement.device_id,
        &statement.storage_kid,
        statement.request_hash.as_bytes(),
    );
    Ok(CheckedGrant {
        grant: statement,
        encapped_key: grant.encapped_key.clone(),
        ciphertext: grant.ciphertext.clone(),
        info,
    })
}

/// A grant that passed steps 1 to 4: what the cred agent opens with `E`
/// (its `info`, `encapped_key` and `ciphertext`, an empty AAD), then hands
/// to [`finish_open`](Self::finish_open).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedGrant {
    grant: UnlockGrantV2,
    encapped_key: Vec<u8>,
    ciphertext: Vec<u8>,
    info: Vec<u8>,
}

impl CheckedGrant {
    pub fn grant(&self) -> &UnlockGrantV2 {
        &self.grant
    }

    /// Who granted it: the custodian's device id (the home's, on its
    /// branch, as its grant names it).
    pub fn signer(&self) -> &str {
        &self.grant.signer
    }

    /// The kid of the key released: the sealed file to open with it.
    pub fn storage_kid(&self) -> &str {
        &self.grant.storage_kid
    }

    /// The seal's HPKE `info`, to open with an empty AAD.
    pub fn info(&self) -> &[u8] {
        &self.info
    }

    pub fn encapped_key(&self) -> &[u8] {
        &self.encapped_key
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.ciphertext
    }

    /// Step 5 on what the open with `E` gave: `None` when the seal didn't
    /// open, else the plaintext, which must be exactly 32 bytes; either
    /// failure is `open_failed`. The key comes back in a wiped buffer.
    ///
    /// `E` is used once, by the open that succeeds (plan ruling O12, Atem's
    /// reading, for Astation's agreement): after `open_failed` the cred agent
    /// keeps `E`, the host answers that custodian `refused`, and the next
    /// grant for the request may still open.
    pub fn finish_open(
        &self,
        opened: Option<&[u8]>,
    ) -> std::result::Result<Zeroizing<[u8; STORAGE_KEY_BYTES]>, GrantRefusal> {
        let plaintext = opened.ok_or_else(|| {
            GrantRefusal::new(GrantCode::OpenFailed, "the seal doesn't open with E")
        })?;
        if plaintext.len() != STORAGE_KEY_BYTES {
            return Err(GrantRefusal::new(
                GrantCode::OpenFailed,
                format!("the plaintext is {} bytes, not 32", plaintext.len()),
            ));
        }
        let mut key = Zeroizing::new([0u8; STORAGE_KEY_BYTES]);
        key.copy_from_slice(plaintext);
        Ok(key)
    }
}

/// A grant waiting for its signature: built from a [`CheckedRequest`] and
/// the key the custodian holds, sealed, held as its exact bytes. Nothing
/// changes the held statement or seal. The signature is the custodian's
/// `auth_key`'s with a fresh confirmation every time (the confirmations the
/// verdict names, [`confirmations`](Self::confirmations), come first).
#[derive(Debug, Clone)]
pub struct UnlockGrantRequest {
    statement: UnlockGrantV2,
    bytes: Vec<u8>,
    key: PublicKey,
    sealed: Sealed,
    confirmations: &'static [Confirmation],
}

impl UnlockGrantRequest {
    /// The grant for `checked`, by its custodian at `list`'s head (the list
    /// it signs at), releasing `storage_key`, sealed with a fresh ephemeral.
    /// Refused before anything is sealed: the signer isn't a custodian at
    /// `list`'s head, or the list is frozen (`not_a_custodian`; the owner
    /// may have taken a while); the list is another account's than the
    /// request's (`bad_request`); `storage_key` isn't the held copy's (its
    /// `key_check`; `no_custody`); a request `e_pub` no seal takes (a
    /// low-order point; `bad_request`).
    pub fn new(
        list: &Membership,
        checked: &CheckedRequest,
        storage_key: &[u8; STORAGE_KEY_BYTES],
    ) -> std::result::Result<UnlockGrantRequest, RequestRefusal> {
        Self::build(list, checked, storage_key, |recipient, info, key| {
            hpke::seal(recipient, info, b"", key)
        })
    }

    /// `new` with the HPKE ephemeral `DeriveKeyPair(ikm_e)` (known-answer
    /// vectors only).
    #[cfg(feature = "test-vectors")]
    pub fn new_with_ikm(
        list: &Membership,
        checked: &CheckedRequest,
        storage_key: &[u8; STORAGE_KEY_BYTES],
        ikm_e: &[u8; 32],
    ) -> std::result::Result<UnlockGrantRequest, RequestRefusal> {
        Self::build(list, checked, storage_key, |recipient, info, key| {
            hpke::seal_with_ikm(recipient, info, b"", key, ikm_e)
        })
    }

    fn build(
        list: &Membership,
        checked: &CheckedRequest,
        storage_key: &[u8; STORAGE_KEY_BYTES],
        seal: impl FnOnce(&[u8; 32], &[u8], &[u8]) -> Result<Sealed>,
    ) -> std::result::Result<UnlockGrantRequest, RequestRefusal> {
        let signer = require_custodian(list, checked.custodian())?;
        let request = checked.request();
        if request.account != list.account_id() {
            return Err(RequestRefusal::new(
                DeniedCode::BadRequest,
                "the request's account isn't the custodian's list's",
            ));
        }
        let held = checked.held();
        if held.rotation.key_check(storage_key) != held.key_check {
            return Err(RequestRefusal::new(
                DeniedCode::NoCustody,
                "the key given isn't the held copy's (its key_check)",
            ));
        }
        let request_hash = checked.request_hash();
        let info = unlock_info(
            &request.account,
            &request.device_id,
            &request.storage_kid,
            request_hash.as_bytes(),
        );
        let sealed = seal(&request.e_pub, &info, storage_key).map_err(|e| {
            RequestRefusal::new(
                DeniedCode::BadRequest,
                format!("the request's e_pub takes no seal: {e}"),
            )
        })?;
        let statement = UnlockGrantV2 {
            account: request.account.clone(),
            signer: signer.device_id.clone(),
            device_id: request.device_id.clone(),
            storage_kid: request.storage_kid.clone(),
            request_hash,
            sealed_hash: sealed.hash(),
        };
        Ok(UnlockGrantRequest {
            bytes: statement.encode(),
            statement,
            key: signer.auth_key,
            sealed,
            confirmations: checked.verdict().confirmations(),
        })
    }

    /// The held statement, for the confirmation.
    pub fn statement(&self) -> &UnlockGrantV2 {
        &self.statement
    }

    /// Its exact bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The custodian signing it.
    pub fn signer(&self) -> &str {
        &self.statement.signer
    }

    /// The confirmations the owner gives first, in order (the verdict's).
    pub fn confirmations(&self) -> &'static [Confirmation] {
        self.confirmations
    }

    pub fn encapped_key(&self) -> &[u8] {
        &self.sealed.enc
    }

    pub fn ciphertext(&self) -> &[u8] {
        &self.sealed.ct
    }

    /// What the custodian's `auth_key` signs: the statement under its label.
    pub fn signing_input(&self) -> SigningInput {
        self.statement.signing_input()
    }

    /// The grant on the wire with `signature` (64-byte `r‖s`, either S)
    /// normalized to low S, once it verifies under the custodian's
    /// `auth_key` over the held statement; `Error::BadSignature` otherwise
    /// (another statement, another key).
    pub fn finish(&self, signature: &[u8]) -> Result<GrantWire> {
        if signature.len() != 64 {
            return Err(Error::BadSignature);
        }
        let low = normalize_signature(self.key.alg(), signature.to_vec())?;
        self.key.verify(&self.signing_input(), &low)?;
        Ok(GrantWire {
            statement: self.bytes.clone(),
            signature: low,
            encapped_key: self.sealed.enc.to_vec(),
            ciphertext: self.sealed.ct.clone(),
        })
    }
}

/// Signs `request` at once with `key` through `provider` (the owner's fresh
/// confirmation is the provider's), then [`UnlockGrantRequest::finish`].
pub fn sign_unlock_grant(
    provider: &dyn KeyProvider,
    key: &KeyId,
    request: &UnlockGrantRequest,
) -> Result<GrantWire> {
    let signature = provider.sign(key, &request.signing_input())?;
    request.finish(&signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::enc;

    fn grant() -> UnlockGrantV2 {
        UnlockGrantV2 {
            account: "acct-1".into(),
            signer: "dev-mac".into(),
            device_id: "host-a".into(),
            storage_kid: "5c6d7e8f".into(),
            request_hash: Hash32([1; 32]),
            sealed_hash: Hash32([2; 32]),
        }
    }

    fn fields_of(g: &UnlockGrantV2) -> Vec<Vec<u8>> {
        dec(&g.encode())
            .unwrap()
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect()
    }

    fn statement(fields: &[Vec<u8>]) -> Vec<u8> {
        enc(&fields.iter().map(Vec::as_slice).collect::<Vec<_>>())
    }

    #[test]
    fn a_grant_reads_back_exactly() {
        let g = grant();
        assert_eq!(UnlockGrantV2::parse(&g.encode()), Ok(g.clone()));
        assert_eq!(fields_of(&g)[0], b"atem-unlock-grant-v2");
        // `account` needs only to be UTF-8: step 4 judges its value.
        for account in ["", "é", &"a".repeat(300)] {
            let g = UnlockGrantV2 {
                account: account.into(),
                ..grant()
            };
            assert_eq!(UnlockGrantV2::parse(&g.encode()), Ok(g));
        }
    }

    /// Step 1: every refusal is `malformed`.
    #[test]
    fn the_grant_is_read_strictly() {
        let good = fields_of(&grant());
        let with = |i: usize, value: &[u8]| {
            let mut f = good.clone();
            f[i] = value.to_vec();
            statement(&f)
        };
        let whole = grant().encode();
        for (what, bytes) in [
            ("the v1 label", with(0, b"atem-unlock-grant-v1")),
            ("a request's label", with(0, b"atem-unlock-request-v1")),
            ("six fields", statement(&good[..6])),
            ("eight fields", {
                let mut f = good.clone();
                f.push(b"x".to_vec());
                statement(&f)
            }),
            ("an account not UTF-8", with(1, b"\xff")),
            ("a signer outside the id rule", with(2, b"dev mac")),
            ("an empty signer", with(2, b"")),
            ("a signer of 129 bytes", with(2, &[b'd'; 129])),
            ("a device_id outside the id rule", with(3, b"host/a")),
            ("an uppercase kid", with(4, b"5C6D7E8F")),
            ("a kid of 9", with(4, b"5c6d7e8f0")),
            ("a request hash of 31 bytes", with(5, &[1; 31])),
            ("a sealed_hash of 33 bytes", with(6, &[2; 33])),
            ("truncated", whole[..whole.len() - 1].to_vec()),
            ("empty", Vec::new()),
        ] {
            assert_eq!(
                UnlockGrantV2::parse(&bytes).map_err(|r| r.code),
                Err(GrantCode::Malformed),
                "{what}"
            );
        }
    }

    #[test]
    fn the_wire_is_read_strictly() {
        let wire = GrantWire {
            statement: grant().encode(),
            signature: vec![3; 64],
            encapped_key: vec![4; 32],
            ciphertext: vec![5; 48],
        };
        let v = wire.to_json();
        assert_eq!(GrantWire::from_json(&v), Ok(wire.clone()));
        assert_eq!(
            wire.sealed_hash(),
            Hash32::of_enc(&[&[4; 32][..], &[5; 48][..]])
        );
        let mut bad = vec![
            json!(null),
            json!({"grant": v["grant"], "encapped_key": v["encapped_key"]}),
            json!({"grant": v["grant"], "encapped_key": v["encapped_key"], "ciphertext": v["ciphertext"], "x": 1}),
            json!({"grant": {"statement": v["grant"]["statement"]}, "encapped_key": v["encapped_key"], "ciphertext": v["ciphertext"]}),
            json!({"grant": {"statement": v["grant"]["statement"], "signature": v["grant"]["signature"], "x": 1}, "encapped_key": v["encapped_key"], "ciphertext": v["ciphertext"]}),
        ];
        // Each base64 field: not standard base64 with canonical padding.
        for not_b64 in [
            json!(7),
            json!("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ"),
            json!("BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ=!"),
            json!("-_-_"),
            json!("BB=="),
        ] {
            for path in [
                &["encapped_key"][..],
                &["ciphertext"],
                &["grant", "statement"],
                &["grant", "signature"],
            ] {
                let mut w = v.clone();
                let mut at = &mut w;
                for key in path {
                    at = &mut at[*key];
                }
                *at = not_b64.clone();
                bad.push(w);
            }
        }
        for b in bad {
            assert_eq!(
                GrantWire::from_json(&b).map_err(|r| r.code),
                Err(GrantCode::Malformed),
                "{b}"
            );
        }
    }

    #[test]
    fn every_grant_code_reads_back() {
        for code in GrantCode::ALL {
            assert_eq!(GrantCode::of_str(code.as_str()), Some(code));
        }
        assert_eq!(GrantCode::of_str("accepted"), None);
        let refusal = GrantRefusal::new(GrantCode::Mismatch, "another kid");
        assert_eq!(refusal.to_string(), "mismatch: another kid");
    }
}
