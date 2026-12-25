//! A manager signs a statement (e2e-encryption.md "Writing", "Labels and
//! signing", #236 review M4; session-v1 §R9.1's table).
//!
//! Only a current native member holding `manage` at the signer's own head
//! whose `auth_key` is P-256 signs credential statements: the builder
//! refuses anyone else before it asks for a signature, as a reader would
//! refuse the statement. A signature is P-256 ECDSA over SHA-256 of the
//! statement's exact bytes (its own signing input, `enc([label, f1, …])`),
//! normalized to low S and checked under the signer's key in the list.
//! The app's provider sees purpose credentials: **a fresh confirmation
//! every time**, never a cached approval; one confirmation may cover the
//! statements of one write (showing the scope, the names, what changes) or
//! of one grant (the host and the scope), how is the app's. The one
//! exception is a commit the builder finds routine (commit.rs,
//! `Confirmation::Routine`; credentials.md "The two kinds"), which is
//! signed with no confirmation.
//!
//! What every writing manager keeps to (Atem's readings, agreed with
//! Astation, #236 7671136081): one statement per counter (a retry resends
//! the bytes it signed; a commit a Station refused outright, with the
//! directory unmoved, is built again at the same counters, #320
//! 8053786038), counters never restart, its own durable floor,
//! and a takeover at least 2^32 above the counters it read; it refuses to
//! sign a counter more than 2^33 above the highest it can verify
//! ([`check_counter`], [`takeover_counter`]).
use super::statements::{Statement, StatementKind};
use super::verify::signer_key;
use super::{COUNTER_MAX, CredResult, Refusal, RefusalClass};
use crate::domain::SigningInput;
use crate::keys::{PublicKey, normalize_signature};
use crate::membership::Membership;
use crate::provider::{KeyId, KeyProvider};

/// A takeover's margin above the counters it read.
pub const TAKEOVER_MARGIN: u64 = 1 << 32;

/// The most a manager signs above the highest counter it can verify.
pub const MAX_COUNTER_STEP: u64 = 1 << 33;

/// A statement waiting for its signature: checked against the signer's
/// list, held as its exact bytes. Nothing changes the held statement.
#[derive(Debug, Clone)]
pub struct CredStatementRequest {
    statement: Statement,
    bytes: Vec<u8>,
    key: PublicKey,
}

/// The request for `statement` (its exact bytes, of `kind`) as `signer`
/// (this app's device-list `device_id`), against the app's `list` at its
/// head. Refused, in this order: a statement that doesn't parse
/// (`malformed`, the reader's reason); one naming another `signer`
/// (`signer_mismatch`); a signer absent from the list (`signer_unknown`),
/// not a current member holding `manage` (`signer_not_manager`) or whose
/// `auth_key` isn't P-256 (`signer_not_p256`); an account other than the
/// list's (`mismatch`).
pub fn cred_statement_request(
    list: &Membership,
    kind: StatementKind,
    statement: &[u8],
    signer: &str,
) -> CredResult<CredStatementRequest> {
    let parsed = Statement::parse(kind, statement)?;
    if parsed.signer() != signer {
        return Err(Refusal::new(
            RefusalClass::SignerMismatch,
            "the statement names another signer",
        ));
    }
    let key = signer_key(list, signer)?;
    if parsed.account() != list.account_id() {
        return Err(Refusal::mismatch("another account"));
    }
    // The strict parse is lossless: the statement re-encodes to the exact
    // bytes given, which are its signing input.
    let bytes = parsed.encode();
    debug_assert_eq!(bytes, statement);
    Ok(CredStatementRequest {
        bytes,
        statement: parsed,
        key,
    })
}

impl CredStatementRequest {
    /// The held statement, for the confirmation.
    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// Its exact bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// What the signer's key signs: the statement under its label.
    pub fn signing_input(&self) -> SigningInput {
        self.statement.signing_input()
    }

    /// The signature as a reader accepts it: `signature` (64-byte `r‖s`,
    /// either S) normalized to low S, once it verifies under the signer's
    /// key over the held statement; `bad_signature` otherwise (another
    /// statement, another key).
    pub fn finish(&self, signature: &[u8]) -> CredResult<Vec<u8>> {
        let bad = || {
            Refusal::new(
                RefusalClass::BadSignature,
                "the signature doesn't verify with the signer's auth_key (low S)",
            )
        };
        if signature.len() != 64 {
            return Err(Refusal::new(
                RefusalClass::BadSignature,
                "a signature is 64 bytes",
            ));
        }
        let low = normalize_signature(self.key.alg(), signature.to_vec()).map_err(|_| bad())?;
        self.key
            .verify(&self.signing_input(), &low)
            .map_err(|_| bad())?;
        Ok(low)
    }
}

/// Signs the request at once with `key` through `provider` (the owner's
/// fresh confirmation is the provider's): the signature, or
/// `signing_failed` when the provider declines or fails, `bad_signature`
/// when `key` isn't the signer's key in the list.
pub fn sign_cred_statement(
    provider: &dyn KeyProvider,
    key: &KeyId,
    request: &CredStatementRequest,
) -> CredResult<Vec<u8>> {
    let signature = provider
        .sign(key, &request.signing_input())
        .map_err(|e| Refusal::new(RefusalClass::SigningFailed, e.to_string()))?;
    request.finish(&signature)
}

/// Whether a manager may sign `counter` in a sequence whose highest counter
/// it can verify is `highest_verified` (0 when it verified none: the
/// account's first directory starts at 1; a new scope's first manifest is
/// judged against the counter of the directory that first lists it): above
/// it, at most 2^33 above it and at most 2^62 (`counter_refused`). A retry
/// after a lost answer resends the bytes already signed, never a second
/// statement at one counter.
pub fn check_counter(highest_verified: u64, counter: u64) -> CredResult<()> {
    if counter > COUNTER_MAX {
        return Err(Refusal::new(
            RefusalClass::CounterRefused,
            "counter is above 2^62",
        ));
    }
    if counter <= highest_verified {
        return Err(Refusal::new(
            RefusalClass::CounterRefused,
            format!("counter {counter} isn't above the highest verified {highest_verified}"),
        ));
    }
    if counter - highest_verified > MAX_COUNTER_STEP {
        return Err(Refusal::new(
            RefusalClass::CounterRefused,
            format!(
                "counter {counter} is more than 2^33 above the highest verified {highest_verified}"
            ),
        ));
    }
    Ok(())
}

/// The first counter of a manager that takes over while the Station holds
/// statements it didn't sign: exactly 2^32 above the highest counter it
/// read of that sequence (the Station may have withheld newer statements
/// hosts accepted). `counter_refused` above 2^62.
pub fn takeover_counter(highest_read: u64) -> CredResult<u64> {
    let counter = highest_read.saturating_add(TAKEOVER_MARGIN);
    check_counter(highest_read, counter)?;
    Ok(counter)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counters() {
        assert!(check_counter(0, 1).is_ok());
        assert!(check_counter(7, 8).is_ok());
        assert!(check_counter(7, 7 + MAX_COUNTER_STEP).is_ok());
        assert_eq!(check_counter(7, 7).unwrap_err().code(), "counter_refused");
        assert_eq!(
            check_counter(7, 8 + MAX_COUNTER_STEP).unwrap_err().reason,
            "counter 8589934600 is more than 2^33 above the highest verified 7"
        );
        assert!(check_counter(COUNTER_MAX - 1, COUNTER_MAX).is_ok());
        assert!(check_counter(COUNTER_MAX, COUNTER_MAX + 1).is_err());
        assert_eq!(takeover_counter(7).unwrap(), 7 + (1 << 32));
        assert!(takeover_counter(COUNTER_MAX - 5).is_err());
        assert_eq!(
            takeover_counter(COUNTER_MAX - TAKEOVER_MARGIN).unwrap(),
            COUNTER_MAX
        );
    }
}
