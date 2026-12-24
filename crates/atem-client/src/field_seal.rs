//! The `e1.` field seal under the account key `K` (e2e-encryption.md "What
//! gets encrypted"): the one definition, which the host's cred agent seals
//! and opens memory, skill and vault fields with, and the apps and the host
//! a project's repos document ([`crate::project_repos`]).
//!
//! ```text
//! e1.<kid>.<base64(nonce ‖ ciphertext ‖ tag)>
//! AD = "<record>\n<field>"
//! ```
//!
//! XChaCha20-Poly1305 under the `K` generation `kid` names, a random
//! 24-byte nonce, RFC 4648 standard base64 with padding. Empty plain text
//! is the empty string, both ways: it is not sealed, so whoever carries the
//! text can empty a field. The associated data binds a text to its record
//! and field only, not to the kid (the key is the kid's) or a version.
//!
//! `K` stays where the caller keeps it, borrowed for the call, and an
//! opened field is wiped when dropped.
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::credentials::statements::kid_ok;

const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;

/// Why a field doesn't seal or open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldRefusal {
    /// A seal's kid isn't 8 lowercase hex characters.
    BadKid,
    /// The text isn't `e1.<kid>.<payload>`.
    Malformed,
    /// The caller has no key by the text's kid, or may not open under it.
    UnavailableKid,
    /// The payload isn't standard base64 with padding.
    Invalid(base64::DecodeError),
    /// The payload is shorter than a nonce and a tag.
    TooShort,
    /// The text doesn't open: another key, record or field, or a changed
    /// text.
    AuthFailed,
    /// A repos document's text longer than the Station keeps
    /// ([`crate::project_repos::open`]; [`open_field`] has no bound).
    TooLong,
    /// The cipher refused the plain text (longer than it can seal).
    SealFailed,
}

impl FieldRefusal {
    /// The stable code (the vectors' and the bindings' `code`).
    pub const fn code(&self) -> &'static str {
        match self {
            FieldRefusal::BadKid => "bad_kid",
            FieldRefusal::Malformed => "malformed",
            FieldRefusal::UnavailableKid => "unavailable_kid",
            FieldRefusal::Invalid(_) => "invalid",
            FieldRefusal::TooShort => "too_short",
            FieldRefusal::AuthFailed => "auth_failed",
            FieldRefusal::TooLong => "too_long",
            FieldRefusal::SealFailed => "seal_failed",
        }
    }
}

impl std::fmt::Display for FieldRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            FieldRefusal::BadKid => "a field's kid isn't 8 lowercase hex characters",
            FieldRefusal::Malformed => "a sealed field is e1.<kid>.<base64>",
            FieldRefusal::UnavailableKid => "no key to open the field with by the kid it names",
            FieldRefusal::Invalid(_) => {
                "a sealed field's payload isn't standard base64 with padding"
            }
            FieldRefusal::TooShort => "a sealed field's payload is at least 40 bytes",
            FieldRefusal::AuthFailed => "the sealed field doesn't open",
            FieldRefusal::TooLong => "the sealed text is over 131,072 bytes",
            FieldRefusal::SealFailed => "the field doesn't seal",
        })
    }
}

impl std::error::Error for FieldRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            FieldRefusal::Invalid(why) => Some(why),
            _ => None,
        }
    }
}

/// The associated data: `record`, a newline, `field`. The caller's records
/// and fields are the design's own names; neither is checked here.
fn associated_data(record: &str, field: &str) -> Vec<u8> {
    format!("{record}\n{field}").into_bytes()
}

/// Seals `plain` as `record`'s `field` under `key`, the `K` generation
/// `kid`, with a fresh random nonce: the `e1.` text (`""` for empty plain
/// text).
pub fn seal_field(
    kid: &str,
    key: &[u8; 32],
    record: &str,
    field: &str,
    plain: &[u8],
) -> Result<String, FieldRefusal> {
    let mut nonce = [0u8; NONCE_BYTES];
    OsRng.fill_bytes(&mut nonce);
    seal_nonce(kid, key, record, field, plain, &nonce)
}

/// [`seal_field`] with a given nonce, for the known-answer vectors only
/// (feature `test-vectors`; never exported in an app's package). A nonce
/// must never be used twice under one key.
#[cfg(feature = "test-vectors")]
pub fn seal_field_with_nonce(
    kid: &str,
    key: &[u8; 32],
    record: &str,
    field: &str,
    plain: &[u8],
    nonce: &[u8; 24],
) -> Result<String, FieldRefusal> {
    seal_nonce(kid, key, record, field, plain, nonce)
}

fn seal_nonce(
    kid: &str,
    key: &[u8; 32],
    record: &str,
    field: &str,
    plain: &[u8],
    nonce: &[u8; NONCE_BYTES],
) -> Result<String, FieldRefusal> {
    if !kid_ok(kid) {
        return Err(FieldRefusal::BadKid);
    }
    if plain.is_empty() {
        return Ok(String::new());
    }
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plain,
                aad: &associated_data(record, field),
            },
        )
        .map_err(|_| FieldRefusal::SealFailed)?;
    let mut payload = Vec::with_capacity(NONCE_BYTES + sealed.len());
    payload.extend_from_slice(nonce);
    payload.extend_from_slice(&sealed);
    Ok(format!("e1.{kid}.{}", STANDARD.encode(payload)))
}

/// The text's kid and payload.
fn split(text: &str) -> Result<(&str, &str), FieldRefusal> {
    text.strip_prefix("e1.")
        .and_then(|rest| rest.split_once('.'))
        .ok_or(FieldRefusal::Malformed)
}

/// The kid an `e1.` text names, as it is there (the empty text names none:
/// `Malformed`). It says which key to open with, nothing more: the text
/// isn't authenticated until it opens.
pub fn field_kid(text: &str) -> Result<&str, FieldRefusal> {
    split(text).map(|(kid, _)| kid)
}

/// Opens an `e1.` text as `record`'s `field`, with the key `key_of` gives
/// for the kid the text names (none: [`FieldRefusal::UnavailableKid`]). The
/// empty text opens to empty plain text, no key asked. The refusals in
/// order: the form, the kid, the base64, the length, the cipher.
pub fn open_field<'a>(
    key_of: impl FnOnce(&str) -> Option<&'a [u8; 32]>,
    record: &str,
    field: &str,
    text: &str,
) -> Result<Zeroizing<Vec<u8>>, FieldRefusal> {
    if text.is_empty() {
        return Ok(Zeroizing::default());
    }
    let (kid, encoded) = split(text)?;
    let key = key_of(kid).ok_or(FieldRefusal::UnavailableKid)?;
    let payload = STANDARD.decode(encoded).map_err(FieldRefusal::Invalid)?;
    if payload.len() < NONCE_BYTES + TAG_BYTES {
        return Err(FieldRefusal::TooShort);
    }
    let (nonce, sealed) = payload.split_at(NONCE_BYTES);
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad: &associated_data(record, field),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| FieldRefusal::AuthFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KID: &str = "0123abcd";
    const KEY: [u8; 32] = [7; 32];

    fn open(text: &str) -> Result<Vec<u8>, FieldRefusal> {
        open_field(|kid| (kid == KID).then_some(&KEY), "mem-1", "content", text)
            .map(|plain| plain.to_vec())
    }

    #[test]
    fn a_seal_opens_only_as_its_record_and_field_and_never_repeats_a_nonce() {
        let text = seal_field(KID, &KEY, "mem-1", "content", b"hello").unwrap();
        assert_eq!(field_kid(&text), Ok(KID));
        assert_eq!(open(&text).unwrap(), b"hello");
        assert_ne!(
            seal_field(KID, &KEY, "mem-1", "content", b"hello").unwrap(),
            text
        );
        for (record, field) in [("mem-2", "content"), ("mem-1", "title")] {
            assert_eq!(
                open_field(|_| Some(&KEY), record, field, &text),
                Err(FieldRefusal::AuthFailed)
            );
        }
        assert_eq!(
            open_field(|_| Some(&[8; 32]), "mem-1", "content", &text),
            Err(FieldRefusal::AuthFailed)
        );
    }

    #[test]
    fn empty_plain_text_stays_the_empty_string() {
        assert_eq!(seal_field(KID, &KEY, "r", "f", b"").as_deref(), Ok(""));
        let opened = open_field(|_| panic!("no key asked"), "r", "f", "").unwrap();
        assert!(opened.is_empty());
        assert_eq!(field_kid(""), Err(FieldRefusal::Malformed));
    }

    /// Each adjacent pair of the open's order: a text failing both is
    /// refused by the first.
    #[test]
    fn the_opens_refusals_keep_their_order() {
        let short = STANDARD.encode([0u8; 39]);
        // The form before the kid.
        assert_eq!(open("e1.ffffffff"), Err(FieldRefusal::Malformed));
        assert_eq!(open("c1.ffffffff.AAAA"), Err(FieldRefusal::Malformed));
        // The kid before the base64.
        assert_eq!(open("e1.ffffffff.!"), Err(FieldRefusal::UnavailableKid));
        // The base64 before the length.
        assert!(matches!(
            open("e1.0123abcd.!"),
            Err(FieldRefusal::Invalid(_))
        ));
        // The length before the cipher.
        assert_eq!(
            open(&format!("e1.0123abcd.{short}")),
            Err(FieldRefusal::TooShort)
        );
        assert_eq!(
            open(&format!("e1.0123abcd.{}", STANDARD.encode([0u8; 40]))),
            Err(FieldRefusal::AuthFailed)
        );
    }

    #[test]
    fn a_seal_needs_a_kid_a_text_can_carry() {
        for bad in ["", "0123ABCD", "0123abc", "0123.bcd", "0123abcde"] {
            for plain in [&b"x"[..], b""] {
                assert_eq!(
                    seal_field(bad, &KEY, "r", "f", plain),
                    Err(FieldRefusal::BadKid),
                    "{bad}"
                );
            }
        }
    }
}
