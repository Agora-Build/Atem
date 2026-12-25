//! Keys sealed to this device: RFC 9180 HPKE (this module's suite, empty
//! AAD), and the wire of a sealed grant with its signed statement
//! (account Credentials' grants, `cred_keys.rs`). The account key `K`'s
//! grants are K rotation v2's `atem-grant-v2`
//! (`atem_client::account_key`). See designs/e2e-encryption.md "Sealing a
//! key to a device".
use anyhow::{Result, anyhow};
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256,
};
use serde::{Deserialize, Serialize};

use crate::memory::statements::SignedWire;

type Kem = X25519HkdfSha256;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantWire {
    pub signed: SignedWire,
    pub encapped_key: String,
    pub ciphertext: String,
}

/// RFC 9180 base-mode seal with this module's suite and empty AAD, as a
/// manager seals.
#[cfg(test)]
pub(crate) fn hpke_seal(
    recipient: &[u8; 32],
    info: &[u8],
    plain: &[u8],
) -> Result<(Vec<u8>, Vec<u8>)> {
    use hpke::{OpModeS, Serializable};
    let public = <Kem as KemTrait>::PublicKey::from_bytes(recipient)
        .map_err(|error| anyhow!("recipient key is unusable for HPKE: {error:?}"))?;
    let (encapped, ciphertext) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem, _>(
        &OpModeS::Base,
        &public,
        info,
        plain,
        b"",
        &mut rand::rngs::OsRng,
    )
    .map_err(|error| anyhow!("HPKE seal failed: {error:?}"))?;
    Ok((encapped.to_bytes().to_vec(), ciphertext))
}

/// The matching open; the plain text is wiped when dropped.
pub(crate) fn hpke_open(
    secret: &[u8; 32],
    encapped: &[u8],
    ciphertext: &[u8],
    info: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let secret = <Kem as KemTrait>::PrivateKey::from_bytes(secret)
        .map_err(|error| anyhow!("key is unusable for HPKE: {error:?}"))?;
    let encapped = <Kem as KemTrait>::EncappedKey::from_bytes(encapped)
        .map_err(|error| anyhow!("key encapsulation is malformed: {error:?}"))?;
    hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeR::Base,
        &secret,
        &encapped,
        info,
        ciphertext,
        b"",
    )
    .map(zeroize::Zeroizing::new)
    .map_err(|_| HpkeOpenFailed.into())
}

/// The seal itself didn't open (wrong key, info or tampered ciphertext), as
/// opposed to an unusable key or encapsulation.
#[derive(Debug)]
pub(crate) struct HpkeOpenFailed;

impl std::fmt::Display for HpkeOpenFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("sealed key could not be opened")
    }
}

impl std::error::Error for HpkeOpenFailed {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_helpers_round_trip_and_bind_info() {
        let recipient = x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = x25519_dalek::PublicKey::from(&recipient).to_bytes();
        let (encapped, ciphertext) = hpke_seal(&public, b"info", b"secret").unwrap();
        let plain = hpke_open(&recipient.to_bytes(), &encapped, &ciphertext, b"info").unwrap();
        assert_eq!(plain.as_slice(), b"secret");
        assert!(hpke_open(&recipient.to_bytes(), &encapped, &ciphertext, b"other").is_err());
    }
}
