//! Index and scope grants: the key sealed to a host (e2e-encryption.md
//! "Credentials formats (build step 5)", "Credential grants").
//!
//! ```text
//! info        = enc("atem-cred-grant-info-v1", account, type, device_id, device_pub, kid, scope_hmac)
//! sealed_hash = SHA-256(enc(encapped_key, ciphertext))
//! ```
//!
//! Sealed as `K` grants are: HPKE RFC 9180 base mode, DHKEM(X25519,
//! HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305, empty AAD, to the host's
//! pinned device key; the plaintext is the 32-byte key. An index grant's
//! `scope_hmac` is the empty field. The signed `atem-cred-grant-v1` names
//! the seal by `sealed_hash` ([`super::statements::Grant`]); `K` grants keep
//! `atem-grant-v1` and `open_grant` (atem's) keeps opening only them.
use zeroize::Zeroizing;

use super::statements::{Grant, GrantType, id_ok, kid_ok};
use super::verify::{Device, VerifiedGrant};
use super::{CredResult, Refusal};
use crate::domain::CRED_GRANT_INFO;
use crate::encoding::{Hash32, enc};
use crate::hpke::{self, Sealed};
use crate::keys::Alg;
use crate::provider::{KeyId, KeyProvider};

/// A grant's HPKE `info`.
pub fn grant_info(
    account: &str,
    grant_type: GrantType,
    device_id: &str,
    device_pub: &[u8; 32],
    kid: &str,
    scope_hmac: Option<&Hash32>,
) -> Vec<u8> {
    let scope: &[u8] = scope_hmac.map(|h| &h.0[..]).unwrap_or(b"");
    enc(&[
        CRED_GRANT_INFO.as_bytes(),
        account.as_bytes(),
        grant_type.as_str().as_bytes(),
        device_id.as_bytes(),
        device_pub,
        kid.as_bytes(),
        scope,
    ])
}

/// The `info` of a parsed grant statement.
pub fn info_of(grant: &Grant) -> Vec<u8> {
    grant_info(
        &grant.account,
        grant.grant_type,
        &grant.device_id,
        &grant.device_pub,
        &grant.kid,
        grant.scope_hmac.as_ref(),
    )
}

/// A grant's sealed key: the encapsulated key and the ciphertext (with its
/// tag), as `GrantWire` carries them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedGrant {
    pub encapped_key: [u8; 32],
    pub ciphertext: Vec<u8>,
}

impl SealedGrant {
    /// `SHA-256(enc(encapped_key, ciphertext))`: the statement's
    /// `sealed_hash`.
    pub fn sealed_hash(&self) -> Hash32 {
        Hash32::of_enc(&[&self.encapped_key, &self.ciphertext])
    }
}

/// What a manager seals a grant for: the account, the type, the host, the
/// key's kid and, for a scope grant, its `scope_hmac`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantFor {
    pub account: String,
    pub grant_type: GrantType,
    pub device: Device,
    pub kid: String,
    pub scope_hmac: Option<Hash32>,
}

impl GrantFor {
    fn check(&self) -> CredResult<Vec<u8>> {
        if self.account.is_empty() {
            return Err(Refusal::malformed("account is empty"));
        }
        if !id_ok(&self.device.device_id) {
            return Err(Refusal::malformed("device_id is outside the id rule"));
        }
        if !kid_ok(&self.kid) {
            return Err(Refusal::malformed("kid isn't 8 lowercase hex characters"));
        }
        match (self.grant_type, &self.scope_hmac) {
            (GrantType::Index, Some(_)) => {
                return Err(Refusal::malformed("an index grant names a scope"));
            }
            (GrantType::Scope, None) => {
                return Err(Refusal::malformed("scope_hmac isn't 32 bytes"));
            }
            _ => {}
        }
        Ok(grant_info(
            &self.account,
            self.grant_type,
            &self.device.device_id,
            &self.device.device_pub,
            &self.kid,
            self.scope_hmac.as_ref(),
        ))
    }
}

/// Seals `key` to the host's device key with a fresh ephemeral (the
/// manager's side). Refused `malformed` for fields outside their rules (as
/// the grant statement's parse would refuse them).
pub fn seal_grant(grant: &GrantFor, key: &[u8; 32]) -> CredResult<SealedGrant> {
    let info = grant.check()?;
    let sealed = hpke::seal(&grant.device.device_pub, &info, b"", key)
        .map_err(|_| Refusal::malformed("the device key doesn't take a seal"))?;
    Ok(sealed_grant(sealed))
}

/// [`seal_grant`] with the ephemeral `DeriveKeyPair(ikm_e)`, for the
/// known-answer vectors only (feature `test-vectors`).
#[cfg(feature = "test-vectors")]
pub fn seal_grant_with_ikm(
    grant: &GrantFor,
    key: &[u8; 32],
    ikm_e: &[u8; 32],
) -> CredResult<SealedGrant> {
    let info = grant.check()?;
    let sealed = hpke::seal_with_ikm(&grant.device.device_pub, &info, b"", key, ikm_e)
        .map_err(|_| Refusal::malformed("the device key doesn't take a seal"))?;
    Ok(sealed_grant(sealed))
}

fn sealed_grant(sealed: Sealed) -> SealedGrant {
    SealedGrant {
        encapped_key: sealed.enc,
        ciphertext: sealed.ct,
    }
}

/// The key of a grant verified for this device
/// ([`super::verify::verify_grant`], the only maker of a [`VerifiedGrant`])
/// with the device's X25519 secret: the secret is the verified device's key,
/// the seal is the statement's (`sealed_hash`), then it opens under the
/// statement's `info` to 32 bytes. `mismatch` otherwise (exit 6).
pub fn open_grant_with_secret(
    grant: &VerifiedGrant,
    sealed: &SealedGrant,
    device_secret: &[u8; 32],
) -> CredResult<Zeroizing<[u8; 32]>> {
    let public = hpke::public_of(device_secret)
        .map_err(|_| Refusal::mismatch("the device secret isn't an X25519 key"))?;
    check_device(grant, &public)?;
    check_sealed(grant, sealed)?;
    let plain = hpke::open_with_secret(
        device_secret,
        &sealed.encapped_key,
        &sealed.ciphertext,
        &info_of(grant),
        b"",
    )
    .map_err(|_| Refusal::mismatch("the grant doesn't open"))?;
    key_of(&plain)
}

/// [`open_grant_with_secret`] through a [`KeyProvider`] holding the device
/// key (`key`, an X25519 key whose public half is the verified device's).
pub fn open_grant(
    provider: &dyn KeyProvider,
    key: &KeyId,
    grant: &VerifiedGrant,
    sealed: &SealedGrant,
) -> CredResult<Zeroizing<[u8; 32]>> {
    let public = provider
        .public_key(key)
        .ok()
        .filter(|k| k.alg() == Alg::X25519)
        .and_then(|k| k.as_32().copied())
        .ok_or_else(|| Refusal::mismatch("the device key isn't an X25519 key"))?;
    check_device(grant, &public)?;
    check_sealed(grant, sealed)?;
    let plain = provider
        .hpke_open(
            key,
            &sealed.encapped_key,
            &sealed.ciphertext,
            &info_of(grant),
            b"",
        )
        .map_err(|_| Refusal::mismatch("the grant doesn't open"))?;
    key_of(&plain)
}

/// The key opening is the device's the grant was verified for, and names.
fn check_device(grant: &VerifiedGrant, public: &[u8; 32]) -> CredResult<()> {
    if grant.device().device_pub != *public || grant.device_pub != *public {
        return Err(Refusal::mismatch(
            "the device key isn't the one the grant was verified for",
        ));
    }
    Ok(())
}

fn check_sealed(grant: &Grant, sealed: &SealedGrant) -> CredResult<()> {
    if sealed.sealed_hash() != grant.sealed_hash {
        return Err(Refusal::mismatch(
            "the sealed key isn't the grant's sealed_hash",
        ));
    }
    Ok(())
}

fn key_of(plain: &[u8]) -> CredResult<Zeroizing<[u8; 32]>> {
    let key: [u8; 32] = plain
        .try_into()
        .map_err(|_| Refusal::mismatch("a granted key is 32 bytes"))?;
    Ok(Zeroizing::new(key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(secret: &[u8; 32]) -> Device {
        Device {
            device_id: "dev-1".into(),
            device_pub: hpke::public_of(secret).unwrap(),
        }
    }

    fn statement(g: &GrantFor, sealed: &SealedGrant) -> VerifiedGrant {
        let grant = Grant::new(Grant {
            account: g.account.clone(),
            signer: "mgr-1".into(),
            grant_type: g.grant_type,
            device_id: g.device.device_id.clone(),
            device_pub: g.device.device_pub,
            kid: g.kid.clone(),
            scope_hmac: g.scope_hmac,
            dir_counter: 7,
            sealed_hash: sealed.sealed_hash(),
        })
        .unwrap();
        VerifiedGrant::assume_verified(grant, g.device.clone())
    }

    #[test]
    fn a_grant_opens_only_as_its_statement_names_it() {
        let secret = [0x11; 32];
        let g = GrantFor {
            account: "acct-1".into(),
            grant_type: GrantType::Scope,
            device: device(&secret),
            kid: "3c4d5e6f".into(),
            scope_hmac: Some(Hash32([1; 32])),
        };
        let sealed = seal_grant(&g, &[0x14; 32]).unwrap();
        let st = statement(&g, &sealed);
        assert_eq!(
            *open_grant_with_secret(&st, &sealed, &secret).unwrap(),
            [0x14; 32]
        );
        // Another seal than the statement names.
        let other = seal_grant(&g, &[0x14; 32]).unwrap();
        assert_eq!(
            open_grant_with_secret(&st, &other, &secret)
                .unwrap_err()
                .reason,
            "the sealed key isn't the grant's sealed_hash"
        );
        // The statement's info, not another scope's.
        let moved = VerifiedGrant::assume_verified(
            Grant {
                scope_hmac: Some(Hash32([2; 32])),
                ..st.grant().clone()
            },
            st.device().clone(),
        );
        assert_eq!(
            open_grant_with_secret(&moved, &sealed, &secret)
                .unwrap_err()
                .reason,
            "the grant doesn't open"
        );
        // Another device's secret: refused before any open.
        assert_eq!(
            open_grant_with_secret(&st, &sealed, &[0x12; 32])
                .unwrap_err()
                .reason,
            "the device key isn't the one the grant was verified for"
        );
        // Through a provider: the verified device's key only.
        let mut keys = crate::SoftwareKeys::new();
        keys.insert_x25519(KeyId::new("dev"), &secret);
        keys.insert_x25519(KeyId::new("other"), &[0x12; 32]);
        keys.insert_ed25519(KeyId::new("signing"), &[0x13; 32]);
        assert_eq!(
            *open_grant(&keys, &KeyId::new("dev"), &st, &sealed).unwrap(),
            [0x14; 32]
        );
        for key in ["other", "signing", "missing"] {
            assert!(
                open_grant(&keys, &KeyId::new(key), &st, &sealed).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn a_seal_refuses_what_the_statement_would() {
        let g = GrantFor {
            account: "acct-1".into(),
            grant_type: GrantType::Index,
            device: device(&[0x11; 32]),
            kid: "1d2e3f40".into(),
            scope_hmac: Some(Hash32([1; 32])),
        };
        assert_eq!(
            seal_grant(&g, &[0x12; 32]).unwrap_err().reason,
            "an index grant names a scope"
        );
        let g = GrantFor {
            grant_type: GrantType::Scope,
            scope_hmac: None,
            ..g
        };
        assert!(seal_grant(&g, &[0x12; 32]).is_err());
        let g = GrantFor {
            kid: "1D2E3F40".into(),
            grant_type: GrantType::Index,
            ..g
        };
        assert!(seal_grant(&g, &[0x12; 32]).is_err());
    }
}
