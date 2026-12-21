//! A manager builds and signs a state or a grant (e2e-encryption.md "K
//! rotation v2 (#234)", "Signer and signature"): any current manager, a
//! native member in effect holding `manage` whose `auth_key` is P-256 (the
//! custodian rule), at the signer's own head. The builder refuses before it
//! asks for a signature what the host would refuse at that head:
//!
//! - **a state** ([`key_state_request`]): a frozen list (Atem's reading:
//!   a manager whose list forked signs nothing until it is reconciled,
//!   `signer_not_manager`), the signer's class ([`super::signer_key`]), a
//!   kid that isn't 8 lowercase hex (`malformed`), and a kid other than the
//!   list's current kid (`kid_not_listed` or `not_current_kid`);
//! - **a grant** ([`key_grant_request`]): the same frozen list and signer;
//!   a host of another account or not current in the list (`mismatch`); a
//!   kid the newest `k_backup` doesn't list (`kid_not_listed`); then `K` is
//!   sealed to the host's device key with a fresh ephemeral.
//!
//! A signature is P-256 ECDSA over SHA-256 of the statement's exact bytes,
//! normalized to low S and checked under the signer's key in the list
//! ([`KeyStatementRequest::finish`]). The app's provider sees purpose
//! `KeyState` (a fresh confirmation) or `KeyGrant` (routine, Atem's
//! proposal pending Astation's answer).
use super::statements::{AccountStateV2, KGrantV2, KGrantWire, KeyMode, SignedStatement};
use super::verify::{HostKeyIdentity, current_kid, listed_kids, signer_key};
use super::{KeyCode, KeyRefusal, KeyResult};
use crate::credentials::statements::kid_ok;
use crate::domain::SigningInput;
use crate::error::Result;
use crate::hpke::{self, Sealed};
use crate::keys::{PublicKey, normalize_signature};
use crate::membership::Membership;
use crate::membership::entry::id_ok;
use crate::provider::{KeyId, KeyProvider};

/// The statement a request holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyStatement {
    State(AccountStateV2),
    Grant(KGrantV2),
}

/// A signed item, as `key_put` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeySigned {
    State(SignedStatement),
    Grant(KGrantWire),
}

/// A statement waiting for its signature: checked against the signer's
/// list, held as its exact bytes (a grant with its seal). Nothing changes
/// the held statement or seal.
#[derive(Debug, Clone)]
pub struct KeyStatementRequest {
    statement: KeyStatement,
    bytes: Vec<u8>,
    key: PublicKey,
    sealed: Option<Sealed>,
}

/// The signer's key, a frozen list refused first.
fn signer(list: &Membership, signer: &str) -> KeyResult<PublicKey> {
    if list.frozen().is_some() {
        return Err(KeyRefusal::new(
            KeyCode::SignerNotManager,
            "the signer's device list is frozen (a fork): it signs nothing until the list is reconciled",
        ));
    }
    signer_key(list, signer)
}

fn kid_shape(kid: &str) -> KeyResult<()> {
    if kid_ok(kid) {
        Ok(())
    } else {
        Err(KeyRefusal::malformed("kid isn't 8 lowercase hex"))
    }
}

/// A state of `kid` with `mode`, by `signer` (this app's device-list
/// `device_id`) at its list's head. `kid` must be the list's current kid.
pub fn key_state_request(
    list: &Membership,
    signer_id: &str,
    mode: KeyMode,
    kid: &str,
) -> KeyResult<KeyStatementRequest> {
    let key = signer(list, signer_id)?;
    kid_shape(kid)?;
    if current_kid(list) != Some(kid) {
        return Err(if listed_kids(list).iter().any(|k| k == kid) {
            KeyRefusal::new(
                KeyCode::NotCurrentKid,
                format!("{kid} is listed but isn't the current kid"),
            )
        } else {
            KeyRefusal::new(
                KeyCode::KidNotListed,
                format!("{kid} isn't in the newest k_backup"),
            )
        });
    }
    let statement = AccountStateV2 {
        account: list.account_id().to_owned(),
        signer: signer_id.to_owned(),
        mode,
        kid: kid.to_owned(),
    };
    Ok(KeyStatementRequest {
        bytes: statement.encode(),
        statement: KeyStatement::State(statement),
        key,
        sealed: None,
    })
}

/// A grant of `kid`'s `K` (`key`) to `host` by `signer` at its list's head,
/// sealed with a fresh ephemeral. The host must be current in the list
/// (its `device_pub` is the one its `key_info` gave over its channel, which
/// its `host_channel_key` authenticates) and `kid` listed.
pub fn key_grant_request(
    list: &Membership,
    signer_id: &str,
    host: &HostKeyIdentity,
    kid: &str,
    key: &[u8; 32],
) -> KeyResult<KeyStatementRequest> {
    build_grant(list, signer_id, host, kid, key, |recipient, info, plain| {
        hpke::seal(recipient, info, b"", plain)
    })
}

/// `key_grant_request` with the HPKE ephemeral `DeriveKeyPair(ikm_e)`
/// (known-answer vectors only).
#[cfg(feature = "test-vectors")]
pub fn key_grant_request_with_ikm(
    list: &Membership,
    signer_id: &str,
    host: &HostKeyIdentity,
    kid: &str,
    key: &[u8; 32],
    ikm_e: &[u8; 32],
) -> KeyResult<KeyStatementRequest> {
    build_grant(list, signer_id, host, kid, key, |recipient, info, plain| {
        hpke::seal_with_ikm(recipient, info, b"", plain, ikm_e)
    })
}

fn build_grant(
    list: &Membership,
    signer_id: &str,
    host: &HostKeyIdentity,
    kid: &str,
    key: &[u8; 32],
    seal: impl FnOnce(&[u8; 32], &[u8], &[u8]) -> Result<Sealed>,
) -> KeyResult<KeyStatementRequest> {
    let signing_key = signer(list, signer_id)?;
    if !id_ok(&host.device_id) {
        return Err(KeyRefusal::malformed("device_id is outside the id rule"));
    }
    if host.account_id != list.account_id() {
        return Err(KeyRefusal::new(
            KeyCode::Mismatch,
            "the host is another account's than the signer's list",
        ));
    }
    if list.host(&host.device_id).is_none() {
        return Err(KeyRefusal::new(
            KeyCode::Mismatch,
            format!(
                "{} isn't a current host in the signer's list",
                host.device_id
            ),
        ));
    }
    kid_shape(kid)?;
    if !listed_kids(list).iter().any(|k| k == kid) {
        return Err(KeyRefusal::new(
            KeyCode::KidNotListed,
            format!("{kid} isn't in the newest k_backup"),
        ));
    }
    let info =
        super::statements::k_grant_info(&host.account_id, &host.device_id, &host.device_pub, kid);
    let sealed = seal(&host.device_pub, &info, key).map_err(|e| {
        KeyRefusal::new(
            KeyCode::Mismatch,
            format!("the host's device key takes no seal: {e}"),
        )
    })?;
    let statement = KGrantV2 {
        account: host.account_id.clone(),
        signer: signer_id.to_owned(),
        device_id: host.device_id.clone(),
        device_pub: host.device_pub,
        kid: kid.to_owned(),
        sealed_hash: sealed.hash(),
    };
    Ok(KeyStatementRequest {
        bytes: statement.encode(),
        statement: KeyStatement::Grant(statement),
        key: signing_key,
        sealed: Some(sealed),
    })
}

impl KeyStatementRequest {
    /// The held statement, for the confirmation (the kid and the mode, or
    /// the host and the kid).
    pub fn statement(&self) -> &KeyStatement {
        &self.statement
    }

    /// Its exact bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The manager signing it.
    pub fn signer(&self) -> &str {
        match &self.statement {
            KeyStatement::State(s) => &s.signer,
            KeyStatement::Grant(g) => &g.signer,
        }
    }

    /// What the signer's `auth_key` signs: the statement under its label.
    pub fn signing_input(&self) -> SigningInput {
        match &self.statement {
            KeyStatement::State(s) => s.signing_input(),
            KeyStatement::Grant(g) => g.signing_input(),
        }
    }

    /// The item as a host takes it: `signature` (64-byte `r‖s`, either S)
    /// normalized to low S, once it verifies under the signer's key over the
    /// held statement (`bad_signature` otherwise); a grant with its seal.
    pub fn finish(&self, signature: &[u8]) -> KeyResult<KeySigned> {
        let bad = || {
            KeyRefusal::new(
                KeyCode::BadSignature,
                "the signature doesn't verify with the signer's auth_key (low S)",
            )
        };
        if signature.len() != 64 {
            return Err(KeyRefusal::new(
                KeyCode::BadSignature,
                "a signature is 64 bytes",
            ));
        }
        let low = normalize_signature(self.key.alg(), signature.to_vec()).map_err(|_| bad())?;
        self.key
            .verify(&self.signing_input(), &low)
            .map_err(|_| bad())?;
        Ok(match (&self.statement, &self.sealed) {
            (KeyStatement::State(_), _) => KeySigned::State(SignedStatement {
                statement: self.bytes.clone(),
                signature: low,
            }),
            (KeyStatement::Grant(_), Some(sealed)) => KeySigned::Grant(KGrantWire {
                statement: self.bytes.clone(),
                signature: low,
                encapped_key: sealed.enc.to_vec(),
                ciphertext: sealed.ct.clone(),
            }),
            (KeyStatement::Grant(_), None) => unreachable!("a grant request holds its seal"),
        })
    }
}

/// Signs the request at once with `key` through `provider` (the owner's
/// confirmation, if any, is the provider's): the item, or `signing_failed`
/// when the provider declines or fails, `bad_signature` when `key` isn't
/// the signer's key in the list.
pub fn sign_key_statement(
    provider: &dyn KeyProvider,
    key: &KeyId,
    request: &KeyStatementRequest,
) -> KeyResult<KeySigned> {
    let signature = provider
        .sign(key, &request.signing_input())
        .map_err(|e| KeyRefusal::new(KeyCode::SigningFailed, e.to_string()))?;
    request.finish(&signature)
}
