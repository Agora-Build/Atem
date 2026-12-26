//! Values and display names: `c1.` (e2e-encryption.md "Credentials formats
//! (build step 5)", "Values and display names: `c1.`" and "`ct_hash`").
//!
//! ```text
//! c1.<kid>.<base64(nonce ‖ ciphertext ‖ tag)>
//! value:        AD = enc("atem-cred-v1",      account, scope_hmac, kid, name_hmac, u64(version))
//! display name: AD = enc("atem-cred-name-v1", account, scope_hmac, kid, name_hmac, u64(version))
//! ```
//!
//! XChaCha20-Poly1305 under the scope key `kid` names, a random 24-byte
//! nonce, RFC 4648 standard base64 with padding (as `e1.`); the payload is
//! at least 24 + 1 + 16 bytes. A value's plaintext is the sealed value's
//! JSON, at most 65,536 bytes ([`super::sealed`], which seals and opens
//! it); a display name's is the row's reference in its own spelling. The
//! display name's associated data binds what the value's binds under its
//! own label, so neither ciphertext can be read as the other or moved to
//! another row, version or key. `ct_hash` is SHA-256 of a `c1.` text's
//! exact ASCII bytes, so a reader hashes the very text it received and no
//! two encodings of one ciphertext pass for each other.
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use super::names::{MAX_VALUE_BYTES, Reference};
use super::statements::kid_ok;
use super::{CredResult, Refusal};
use crate::domain::{CRED_NAME, CRED_VALUE};
use crate::encoding::{Hash32, enc, u64_field};

/// The nonce, then at least one byte of ciphertext, then the tag.
pub const MIN_PAYLOAD: usize = 24 + 1 + 16;
/// The largest payload: a sealed value of 65,536 bytes.
pub const MAX_PAYLOAD: usize = 24 + MAX_VALUE_BYTES + 16;

/// Which `c1.` text: a value or a display name (their own associated-data
/// labels).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredText {
    Value,
    DisplayName,
}

impl CredText {
    /// The associated data's label.
    pub const fn label(self) -> &'static str {
        match self {
            CredText::Value => CRED_VALUE,
            CredText::DisplayName => CRED_NAME,
        }
    }
}

/// What a `c1.` text is bound to: its row's account, scope, the scope key's
/// kid, the name and the version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextBinding {
    pub account: String,
    pub scope_hmac: Hash32,
    pub kid: String,
    pub name_hmac: Hash32,
    pub version: u64,
}

impl TextBinding {
    /// `enc(label, account, scope_hmac, kid, name_hmac, u64(version))`.
    pub fn associated_data(&self, kind: CredText) -> Vec<u8> {
        enc(&[
            kind.label().as_bytes(),
            self.account.as_bytes(),
            self.scope_hmac.as_bytes(),
            self.kid.as_bytes(),
            self.name_hmac.as_bytes(),
            &u64_field(self.version),
        ])
    }

    fn check(&self) -> CredResult<()> {
        if self.account.is_empty() {
            return Err(Refusal::malformed("account is empty"));
        }
        if !kid_ok(&self.kid) {
            return Err(Refusal::malformed("kid isn't 8 lowercase hex characters"));
        }
        if self.version == 0 {
            return Err(Refusal::malformed("version is 0"));
        }
        Ok(())
    }
}

/// A `c1.` text, read strictly.
#[derive(Clone, PartialEq, Eq)]
pub struct C1 {
    kid: String,
    nonce: [u8; 24],
    sealed: Vec<u8>,
}

impl C1 {
    /// `c1.<kid>.<base64>`: the prefix, a kid of 8 lowercase hex
    /// characters, standard base64 with padding (no other alphabet, no
    /// non-zero trailing bits) of 41 to 65,576 bytes. Refused `malformed`.
    pub fn parse(text: &str) -> CredResult<C1> {
        let Some(rest) = text.strip_prefix("c1.") else {
            return Err(Refusal::malformed("a c1. text starts with c1."));
        };
        let Some((kid, payload)) = rest.split_once('.') else {
            return Err(Refusal::malformed("a c1. text is c1.<kid>.<base64>"));
        };
        if !kid_ok(kid) {
            return Err(Refusal::malformed(
                "a c1. kid isn't 8 lowercase hex characters",
            ));
        }
        if payload.len() > MAX_PAYLOAD.div_ceil(3) * 4 {
            return Err(Refusal::malformed("a c1. payload is too large"));
        }
        let bytes = STANDARD
            .decode(payload)
            .map_err(|_| Refusal::malformed("a c1. payload isn't standard base64 with padding"))?;
        if bytes.len() < MIN_PAYLOAD {
            return Err(Refusal::malformed("a c1. payload is at least 41 bytes"));
        }
        if bytes.len() > MAX_PAYLOAD {
            return Err(Refusal::malformed("a c1. payload is too large"));
        }
        let (nonce, sealed) = bytes.split_at(24);
        Ok(C1 {
            kid: kid.to_owned(),
            nonce: nonce.try_into().expect("24 bytes"),
            sealed: sealed.to_vec(),
        })
    }

    /// The kid the text names.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The text.
    pub fn to_text(&self) -> String {
        let mut payload = Vec::with_capacity(24 + self.sealed.len());
        payload.extend_from_slice(&self.nonce);
        payload.extend_from_slice(&self.sealed);
        format!("c1.{}.{}", self.kid, STANDARD.encode(payload))
    }
}

impl std::fmt::Debug for C1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "C1({}, {} bytes)", self.kid, self.sealed.len())
    }
}

/// SHA-256 of a `c1.` text's exact bytes: a row's `ct_hash` (a value) or
/// `name_ct_hash` (a display name).
pub fn ct_hash(text: &str) -> Hash32 {
    Hash32::of(text.as_bytes())
}

pub(super) fn fresh_nonce() -> [u8; 24] {
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Seals a plaintext of `kind` under the scope key `binding.kid` names.
/// Refused (`malformed`): a binding outside its rules (an empty account, a
/// kid that isn't 8 lowercase hex characters, version 0). The plaintext's
/// own rule is its caller's.
pub(super) fn seal_text(
    kind: CredText,
    scope_key: &[u8; 32],
    binding: &TextBinding,
    plaintext: &str,
    nonce: &[u8; 24],
) -> CredResult<String> {
    binding.check()?;
    let aad = binding.associated_data(kind);
    let sealed = XChaCha20Poly1305::new(scope_key.into())
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| Refusal::malformed("the plaintext doesn't seal"))?;
    Ok(C1 {
        kid: binding.kid.clone(),
        nonce: *nonce,
        sealed,
    }
    .to_text())
}

/// Opens a `c1.` text of `kind` under the scope key: the text read strictly
/// (`malformed`), its kid the binding's, then the AEAD under the binding's
/// associated data, to UTF-8 (`mismatch`: a text that doesn't open is an
/// integrity failure, exit 6). The plaintext is wiped when dropped; its own
/// rule is the caller's.
pub(super) fn open_text(
    kind: CredText,
    scope_key: &[u8; 32],
    binding: &TextBinding,
    text: &str,
) -> CredResult<Zeroizing<String>> {
    binding.check()?;
    let c1 = C1::parse(text)?;
    if c1.kid != binding.kid {
        return Err(Refusal::mismatch("the c1. text's kid isn't its row's kid"));
    }
    let aad = binding.associated_data(kind);
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(scope_key.into())
            .decrypt(
                XNonce::from_slice(&c1.nonce),
                Payload {
                    msg: &c1.sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| Refusal::mismatch("the c1. text doesn't open"))?,
    );
    let text = std::str::from_utf8(&plain)
        .map_err(|_| Refusal::mismatch("the c1. text doesn't open to UTF-8"))?;
    Ok(Zeroizing::new(text.to_owned()))
}

/// Seals a row's display name, its reference in its own spelling, under the
/// scope key `binding.kid` names, with a fresh random nonce. Refused
/// (`malformed`): a binding outside its rules.
pub fn seal_name(
    scope_key: &[u8; 32],
    binding: &TextBinding,
    reference: &Reference,
) -> CredResult<String> {
    seal_text(
        CredText::DisplayName,
        scope_key,
        binding,
        reference.as_str(),
        &fresh_nonce(),
    )
}

/// [`seal_name`] with a given nonce, for the known-answer vectors only
/// (feature `test-vectors`; never exported in an app's package). A nonce
/// must never be used twice under one key.
#[cfg(feature = "test-vectors")]
pub fn seal_name_with_nonce(
    scope_key: &[u8; 32],
    binding: &TextBinding,
    reference: &Reference,
    nonce: &[u8; 24],
) -> CredResult<String> {
    seal_text(
        CredText::DisplayName,
        scope_key,
        binding,
        reference.as_str(),
        nonce,
    )
}

/// Opens a row's display name: the `c1.` text read strictly (`malformed`),
/// then the AEAD under the binding's associated data and the reference's
/// rule (`mismatch`).
pub fn open_name(scope_key: &[u8; 32], binding: &TextBinding, text: &str) -> CredResult<Reference> {
    let name = open_text(CredText::DisplayName, scope_key, binding, text)?;
    Reference::parse(&name)
        .map_err(|_| Refusal::mismatch("the c1. text opens to a name outside the reference rule"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binding() -> TextBinding {
        TextBinding {
            account: "acct-1".into(),
            scope_hmac: Hash32([1; 32]),
            kid: "3c4d5e6f".into(),
            name_hmac: Hash32([2; 32]),
            version: 3,
        }
    }

    #[test]
    fn a_seal_opens_only_under_its_binding_and_kind() {
        let key = [0x14; 32];
        let b = binding();
        let name = Reference::parse("OpenAI_API_Key").unwrap();
        let text = seal_name(&key, &b, &name).unwrap();
        assert_eq!(C1::parse(&text).unwrap().to_text(), text);
        assert_eq!(open_name(&key, &b, &text).unwrap(), name);
        // Another nonce each time.
        assert_ne!(seal_name(&key, &b, &name).unwrap(), text);
        // Not a value, not another version, key or row.
        assert_eq!(
            open_text(CredText::Value, &key, &b, &text)
                .unwrap_err()
                .code(),
            "mismatch"
        );
        let other = TextBinding {
            version: 4,
            ..binding()
        };
        assert_eq!(
            open_name(&key, &other, &text).unwrap_err().code(),
            "mismatch"
        );
        assert_eq!(
            open_name(&[0x15; 32], &b, &text).unwrap_err().code(),
            "mismatch"
        );
        let moved = TextBinding {
            kid: "4d5e6f70".into(),
            ..binding()
        };
        assert_eq!(
            open_name(&key, &moved, &text).unwrap_err().reason,
            "the c1. text's kid isn't its row's kid"
        );
    }

    #[test]
    fn a_binding_and_a_name_follow_their_rules() {
        let key = [0x14; 32];
        let b = binding();
        let name = Reference::parse("Agora:Astation dev").unwrap();
        let bad_kid = TextBinding {
            kid: "3C4D5E6F".into(),
            ..binding()
        };
        assert_eq!(
            seal_name(&key, &bad_kid, &name).unwrap_err().code(),
            "malformed"
        );
        let v0 = TextBinding {
            version: 0,
            ..binding()
        };
        assert_eq!(seal_name(&key, &v0, &name).unwrap_err().code(), "malformed");
        let text = seal_name(&key, &b, &name).unwrap();
        assert_eq!(open_name(&key, &b, &text).unwrap(), name);
        // A display name that opens to no reference.
        let forged = seal_text(CredText::DisplayName, &key, &b, "has space", &[7; 24]).unwrap();
        let refusal = open_name(&key, &b, &forged).unwrap_err();
        assert_eq!(
            (refusal.code(), refusal.reason.as_str()),
            (
                "mismatch",
                "the c1. text opens to a name outside the reference rule"
            )
        );
        // Bytes that aren't UTF-8.
        let aad = b.associated_data(CredText::DisplayName);
        let sealed = XChaCha20Poly1305::new((&key).into())
            .encrypt(
                XNonce::from_slice(&[7; 24]),
                Payload {
                    msg: &[0xff, 0xfe],
                    aad: &aad,
                },
            )
            .unwrap();
        let bytes = C1 {
            kid: b.kid.clone(),
            nonce: [7; 24],
            sealed,
        }
        .to_text();
        assert_eq!(
            open_name(&key, &b, &bytes).unwrap_err().reason,
            "the c1. text doesn't open to UTF-8"
        );
    }

    #[test]
    fn a_c1_text_is_read_strictly() {
        let good = format!("c1.3c4d5e6f.{}", STANDARD.encode([0u8; 41]));
        assert!(C1::parse(&good).is_ok());
        for bad in [
            "e1.3c4d5e6f.AAAA".to_owned(),
            "c1.3c4d5e6f".to_owned(),
            format!("c1.3C4D5E6F.{}", STANDARD.encode([0u8; 41])),
            format!("c1.3c4d5e6.{}", STANDARD.encode([0u8; 41])),
            format!("c1.3c4d5e6f.{}", STANDARD.encode([0u8; 40])),
            format!(
                "c1.3c4d5e6f.{}",
                STANDARD.encode([0u8; 41]).trim_end_matches('=')
            ),
            format!(
                "c1.3c4d5e6f.{}",
                base64::engine::general_purpose::URL_SAFE.encode([0xfbu8; 42])
            ),
            format!("c1.3c4d5e6f.{}.x", STANDARD.encode([0u8; 41])),
            format!(
                "c1.3c4d5e6f.{}",
                STANDARD.encode(vec![0u8; MAX_PAYLOAD + 1])
            ),
        ] {
            assert_eq!(C1::parse(&bad).unwrap_err().code(), "malformed", "{bad}");
        }
        assert_eq!(
            ct_hash("c1.x").to_hex(),
            crate::encoding::hex(&<sha2::Sha256 as sha2::Digest>::digest(b"c1.x"))
        );
    }
}
