//! The account-key field seal (`atem_client::field_seal`; e2e-encryption.md
//! "What gets encrypted"): `e1.<kid>.<base64(nonce ‖ ciphertext)>`,
//! XChaCha20-Poly1305 under the account key `K` that `kid` names, bound to
//! a record and a field; empty plain text is the empty string both ways.
//!
//! `field_seal` (a fresh random nonce), `field_open` and `field_kid` (which
//! key a text needs). The `Vec` a key or plain text arrives in is wiped
//! before the call returns; an opened plain text is the app's to wipe.
//! Every refusal is `AtemError::Field{code, detail}`: `malformed`,
//! `unavailable_kid`, `invalid`, `too_short`, `auth_failed` in an open's
//! order, a seal's `bad_kid` and `seal_failed`, and `bad_key` (a key that
//! isn't 32 bytes); `project_repos_open` adds `too_long`.
use atem_client::field_seal as core;
use atem_client::field_seal::FieldRefusal;
use zeroize::Zeroizing;

use crate::error::{AtemError, Result};

impl From<FieldRefusal> for AtemError {
    fn from(refused: FieldRefusal) -> Self {
        AtemError::Field {
            code: refused.code().into(),
            detail: refused.to_string(),
        }
    }
}

/// An account key argument: the caller's `Vec` is wiped when this returns,
/// whatever it returns, and the key is held in a wiped array.
pub(crate) fn account_key(bytes: Vec<u8>) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(bytes);
    let mut key = Zeroizing::new([0u8; 32]);
    if bytes.len() != key.len() {
        return Err(AtemError::Field {
            code: "bad_key".into(),
            detail: "an account key is 32 bytes".into(),
        });
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// A known answer's nonce argument.
#[cfg(feature = "test-vectors")]
pub(crate) fn nonce24(bytes: &[u8]) -> Result<[u8; 24]> {
    bytes.try_into().map_err(|_| AtemError::Field {
        code: "bad_nonce".into(),
        detail: "a nonce is 24 bytes".into(),
    })
}

/// Seals `plain` as `record`'s `field` under the 32-byte account key `kid`
/// names, with a fresh random nonce: the `e1.` text, `""` for empty plain
/// text.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn field_seal(
    kid: String,
    account_key: Vec<u8>,
    record: String,
    field: String,
    plain: Vec<u8>,
) -> Result<String> {
    let plain = Zeroizing::new(plain);
    let key = self::account_key(account_key)?;
    Ok(core::seal_field(&kid, &key, &record, &field, &plain)?)
}

/// `field_seal` with a given 24-byte nonce (known-answer vectors only).
#[cfg(feature = "test-vectors")]
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn field_seal_with_nonce(
    kid: String,
    account_key: Vec<u8>,
    record: String,
    field: String,
    plain: Vec<u8>,
    nonce: Vec<u8>,
) -> Result<String> {
    let plain = Zeroizing::new(plain);
    let key = self::account_key(account_key)?;
    let nonce = nonce24(&nonce)?;
    Ok(core::seal_field_with_nonce(
        &kid, &key, &record, &field, &plain, &nonce,
    )?)
}

/// Opens an `e1.` text as `record`'s `field` with the account key `kid`
/// names; a text under another kid is `Field{unavailable_kid}` (ask
/// [`field_kid`] first which key it needs).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn field_open(
    kid: String,
    account_key: Vec<u8>,
    record: String,
    field: String,
    text: String,
) -> Result<Vec<u8>> {
    let key = self::account_key(account_key)?;
    let mut plain = core::open_field(|k| (k == kid).then_some(&*key), &record, &field, &text)?;
    Ok(std::mem::take(&mut *plain))
}

/// The kid an `e1.` text names (`Field{malformed}` for any other text, the
/// empty one too). Nothing is authenticated until the text opens.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn field_kid(text: String) -> Result<String> {
    Ok(core::field_kid(&text)?.to_owned())
}
