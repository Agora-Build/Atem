//! The host's judgement of one item (e2e-encryption.md "K rotation v2
//! (#234)", "The host's judgement of one item"), at its committed head (the
//! last committed head on a frozen or held list, as custody judges: a
//! frozen list's last head still says who the managers were), in this
//! order; the first step that fails decides:
//!
//! **A state** ([`check_state`]):
//! 1. `malformed`: the parse ([`AccountStateV2::parse`]);
//! 2. the signer's class ([`signer_key`]): absent from the list (not a
//!    member, not a host, not the recovery key), **pending**
//!    `signer_unknown` (the list may be behind); an Ed25519 manager,
//!    `signer_not_p256`; removed, demoted, a service, a host, the recovery
//!    key, the subject of a `recovery_add` still pending or cancelled on
//!    this host, `signer_not_manager` (Atem's reading R-3: the list isn't
//!    behind);
//! 3. `bad_signature`: not 64 bytes, a high S, or not verifying with the
//!    signer's `auth_key` in the list (never a pinned key);
//! 4. `mismatch`: another account than the list's;
//! 5. the kid: no `k_backup`, or not in the newest `k_backup`'s `kids`,
//!    **pending** `kid_not_listed`; listed but not `kids[0]`,
//!    `not_current_kid` (Atem's reading R-4: it can never count again).
//!
//! Step 6, a state already applied, is the book's
//! ([`super::book::KeyBook::offer_state`]).
//!
//! **A grant** ([`check_k_grant`]), steps 1 to 3 as above, then:
//! 4. `mismatch`: another account than the list's or the host's, a
//!    `device_id` other than the host's `atem_device_id`, a `device_pub`
//!    other than its pinned one, a `sealed_hash` other than the seal's;
//! 5. the kid not in the newest `k_backup`'s `kids`, **pending**
//!    `kid_not_listed` (a grant counts for any listed kid).
//!
//! Steps 6 to 8 are the cred agent's, which holds the device key: the agent
//! locked, **pending** `locked` (the book's); the open
//! ([`CheckedKGrant::finish_open`], `open_failed`); the kid's `K` already
//! held, the same bytes `duplicate`, others `key_conflict`
//! ([`super::book::Outcome::of_installed`]).
use zeroize::Zeroizing;

use super::statements::{AccountStateV2, KGrantV2, KGrantWire, SignedStatement};
use super::{KeyCode, KeyRefusal, KeyResult};
use crate::custody::custodians::{Standing, custodian, standing};
use crate::domain::SigningInput;
use crate::keys::PublicKey;
use crate::membership::{Membership, RECOVERY_SIGNER};

/// A host's own identity, as a grant must name it: its account, its
/// `atem_device_id` (its device-list `host_id`) and the X25519 device key
/// pinned at its verification (the list doesn't carry it: `key_info` hands
/// it to a manager).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeyIdentity {
    pub account_id: String,
    pub device_id: String,
    pub device_pub: [u8; 32],
}

/// The kids the newest committed `k_backup` lists, current first; none
/// before the account's first `k_backup` ("no key yet").
pub fn listed_kids(list: &Membership) -> &[String] {
    list.k_backup().map(|k| k.kids.as_slice()).unwrap_or(&[])
}

/// The current kid: `kids[0]` of the newest `k_backup` at the list's head.
/// None: no key yet.
pub fn current_kid(list: &Membership) -> Option<&str> {
    listed_kids(list).first().map(String::as_str)
}

/// Step 2: the signer's `auth_key` if it is a custodian at the list's head
/// (a native member in effect holding `manage` with a P-256 `auth_key`:
/// [`crate::custody::custodian`]). Otherwise `signer_unknown` (absent:
/// pending), `signer_not_p256` (an Ed25519 manager) or
/// `signer_not_manager` (anything else the list names).
pub fn signer_key(list: &Membership, signer: &str) -> KeyResult<PublicKey> {
    match standing(list, signer) {
        Standing::Custodian => custodian(list, signer)
            .map(|c| c.auth_key)
            .ok_or_else(|| KeyRefusal::new(KeyCode::SignerNotManager, "the signer has no keys")),
        Standing::Absent
            if signer != RECOVERY_SIGNER
                && list.host(signer).is_none()
                && list.removed_host(signer).is_none() =>
        {
            Err(KeyRefusal::new(
                KeyCode::SignerUnknown,
                format!("{signer} isn't in the host's committed device list"),
            ))
        }
        Standing::NotP256 => Err(KeyRefusal::new(
            KeyCode::SignerNotP256,
            format!("{signer} is a manager whose auth_key isn't P-256"),
        )),
        other => Err(KeyRefusal::new(
            KeyCode::SignerNotManager,
            format!(
                "{signer} isn't a current manager at the host's committed head ({})",
                if other == Standing::Absent {
                    "a host or the recovery key"
                } else {
                    other.as_str()
                }
            ),
        )),
    }
}

/// Step 3: 64 bytes, low S, verifying over `input` with `key`.
fn check_signature(key: &PublicKey, input: &SigningInput, signature: &[u8]) -> KeyResult<()> {
    if signature.len() != 64 || key.verify(input, signature).is_err() {
        return Err(KeyRefusal::new(
            KeyCode::BadSignature,
            "the signature doesn't verify with the signer's auth_key (64 bytes, low S)",
        ));
    }
    Ok(())
}

/// The host's judgement of a state, steps 1 to 5, at `list`'s head (the
/// host's committed head). A pending refusal ([`KeyRefusal::is_pending`])
/// is kept and judged again when the list moves.
pub fn check_state(list: &Membership, signed: &SignedStatement) -> KeyResult<AccountStateV2> {
    // 1.
    let state = AccountStateV2::parse(&signed.statement)?;
    // 2.
    let key = signer_key(list, &state.signer)?;
    // 3.
    check_signature(&key, &state.signing_input(), &signed.signature)?;
    // 4.
    if state.account != list.account_id() {
        return Err(KeyRefusal::new(
            KeyCode::Mismatch,
            "the state names another account than the host's list",
        ));
    }
    // 5.
    match listed_kids(list).iter().position(|k| *k == state.kid) {
        None => Err(KeyRefusal::new(
            KeyCode::KidNotListed,
            format!("{} isn't in the host's newest k_backup", state.kid),
        )),
        Some(0) => Ok(state),
        Some(_) => Err(KeyRefusal::new(
            KeyCode::NotCurrentKid,
            format!(
                "{} is listed but isn't the current kid ({})",
                state.kid,
                current_kid(list).unwrap_or_default()
            ),
        )),
    }
}

/// The host's judgement of a grant, steps 1 to 5, at `list`'s head, as
/// `host` (its own account, device id and pinned device key). Gives what
/// the cred agent opens with the device key (steps 6 to 8 are its own).
pub fn check_k_grant(
    list: &Membership,
    host: &HostKeyIdentity,
    wire: &KGrantWire,
) -> KeyResult<CheckedKGrant> {
    // 1.
    let grant = KGrantV2::parse(&wire.statement)?;
    // 2.
    let key = signer_key(list, &grant.signer)?;
    // 3.
    check_signature(&key, &grant.signing_input(), &wire.signature)?;
    // 4.
    let mismatch = |why: &str| Err(KeyRefusal::new(KeyCode::Mismatch, why));
    if list.account_id() != host.account_id {
        return mismatch("the list is another account's than the host's");
    }
    if grant.account != host.account_id {
        return mismatch("the grant names another account than the host's");
    }
    if grant.device_id != host.device_id {
        return mismatch("the grant names another device than the host");
    }
    if grant.device_pub != host.device_pub {
        return mismatch("the grant names another device key than the host's pinned one");
    }
    if grant.sealed_hash != wire.sealed_hash() {
        return mismatch("sealed_hash isn't the seal's");
    }
    // 5.
    if !listed_kids(list).contains(&grant.kid) {
        return Err(KeyRefusal::new(
            KeyCode::KidNotListed,
            format!("{} isn't in the host's newest k_backup", grant.kid),
        ));
    }
    Ok(CheckedKGrant {
        info: grant.info(),
        grant,
        signature: wire.signature.clone(),
        encapped_key: wire.encapped_key.clone(),
        ciphertext: wire.ciphertext.clone(),
    })
}

/// A `K` opened from a grant: its 32 bytes in a buffer wiped when dropped,
/// whose `Debug` never prints them (a `{:?}` in a log can't leak the key).
pub struct OpenedKey(Zeroizing<[u8; 32]>);

impl OpenedKey {
    /// The key's bytes, for the cred agent's install.
    pub fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl std::fmt::Debug for OpenedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OpenedKey(..)")
    }
}

/// A grant that passed steps 1 to 5: what the cred agent opens with the
/// device key (its `info`, `encapped_key` and `ciphertext`, an empty AAD),
/// then hands to [`finish_open`](Self::finish_open).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedKGrant {
    grant: KGrantV2,
    signature: Vec<u8>,
    info: Vec<u8>,
    encapped_key: Vec<u8>,
    ciphertext: Vec<u8>,
}

impl CheckedKGrant {
    pub fn grant(&self) -> &KGrantV2 {
        &self.grant
    }

    /// Who granted it, verified at the host's committed head.
    pub fn signer(&self) -> &str {
        &self.grant.signer
    }

    /// The kid of the key granted.
    pub fn kid(&self) -> &str {
        &self.grant.kid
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

    /// The wire it came as (the book keeps it pending while the cred agent
    /// is locked).
    pub fn wire(&self) -> KGrantWire {
        KGrantWire {
            statement: self.grant.encode(),
            signature: self.signature.clone(),
            encapped_key: self.encapped_key.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }

    /// Step 7 on what the open with the device key gave: `None` when the
    /// seal didn't open, else the plaintext, which must be exactly 32
    /// bytes; either failure is `open_failed`. The key comes back in a
    /// wiped buffer that never prints ([`OpenedKey`]).
    pub fn finish_open(&self, opened: Option<&[u8]>) -> KeyResult<OpenedKey> {
        let plaintext = opened.ok_or_else(|| {
            KeyRefusal::new(
                KeyCode::OpenFailed,
                "the seal doesn't open with the device key",
            )
        })?;
        if plaintext.len() != 32 {
            return Err(KeyRefusal::new(
                KeyCode::OpenFailed,
                format!("the plaintext is {} bytes, not 32", plaintext.len()),
            ));
        }
        let mut key = Zeroizing::new([0u8; 32]);
        key.copy_from_slice(plaintext);
        Ok(OpenedKey(key))
    }

    /// Steps 7 with a raw X25519 device secret (the cred agent's own open):
    /// the seal opened with [`crate::hpke::open_with_secret`], then
    /// [`finish_open`](Self::finish_open).
    pub fn open_with_secret(&self, device_secret: &[u8; 32]) -> KeyResult<OpenedKey> {
        let opened = crate::hpke::open_with_secret(
            device_secret,
            &self.encapped_key,
            &self.ciphertext,
            &self.info,
            b"",
        )
        .ok();
        self.finish_open(opened.as_deref().map(|p| p.as_slice()))
    }
}
