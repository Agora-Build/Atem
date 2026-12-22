//! K rotation v2 (e2e-encryption.md "K rotation v2 (#234)"; the design
//! agreed on Atem #234, Atem's answer 7891606941 and Astation's 7891927757,
//! with the owner's decisions of 2026-12-20): the account key `K` delivered
//! to a host by any current manager, judged against the host's committed
//! device list, with no pinned Astation key, no `sign_gen` and no epoch.
//!
//! - [`statements`]: `atem-account-state-v2` (a manager's `enabling` or
//!   `on` for one kid) and `atem-grant-v2` (one `K` sealed to one host's
//!   device key), built and read strictly; their wires (a
//!   [`SignedStatement`], a [`KGrantWire`]); the grant's HPKE `info`;
//! - [`verify`]: the host's judgement of one item at its committed head, in
//!   the design's order (the parse, the signer's class, the signature, the
//!   account or host, the kid), whose first failing step decides;
//! - [`book`]: what the host keeps and what counts: the applied states, the
//!   items kept pending (at most 8, 24 h each), the current kid (`kids[0]`
//!   of the newest `k_backup`), the counting state, and a host's
//!   [`KeyStatus`] (what it may seal and open, what it needs);
//! - [`sign`]: a manager's builders and signer of a state and of a grant
//!   (refused before signing as the host would refuse them);
//! - [`report`]: a host's migration report under the counting `enabling`
//!   state (it replaces `atem-migration-complete-v1`), its proof of `K`.
//!
//! The carrier is [`crate::session::keys`] (`host.keys`: `key_get`,
//! `key_put`) and the `key_needed` push hint ([`crate::push::KeyHint`]).
//!
//! Every refusal is a [`KeyRefusal`]: its [`KeyCode`] and the reason in
//! words. A code is either kept **pending** (the host's list may be behind,
//! or its cred agent is locked: [`KeyCode::is_pending`]) or **refused**.
pub mod book;
pub mod report;
pub mod sign;
pub mod statements;
pub mod verify;

pub use book::{
    AppliedState, GrantStep, Installed, KeyBook, KeyNeed, KeyStatus, MAX_DROPPED, MAX_PENDING,
    MAX_RETIRED, Outcome, PENDING_TTL_MS, PendingItem, PendingKind, Rejudged,
};
pub use report::{
    MIGRATION_REMAINING, MIGRATION_STORES, MigrationReport, STORE_MEMORY, STORE_SKILLS,
    STORE_VAULT, migration_proof, migration_proof_input, migration_report, verify_migration_report,
};
#[cfg(feature = "test-vectors")]
pub use sign::key_grant_request_with_ikm;
pub use sign::{
    KeySigned, KeyStatement, KeyStatementRequest, key_grant_request, key_state_request,
    sign_key_statement,
};
pub use statements::{
    AccountStateV2, KGrantV2, KGrantWire, KeyMode, MAX_STATEMENT_BYTES, SignedStatement,
    k_grant_info, state_hash,
};
pub use verify::{
    CheckedKGrant, HostKeyIdentity, OpenedKey, check_k_grant, check_state, current_kid,
    listed_kids, signer_key,
};

/// What the host makes of one item (e2e-encryption.md "K rotation v2
/// (#234)", "The host's judgement of one item"), and a manager's builder's
/// refusals, which are the same: a builder refuses what a host would.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyCode {
    /// 1. Not a v2 statement (or wire) by its rules.
    Malformed,
    /// 2. The signer is absent from the host's committed list (not a
    ///    member, not a host, not the recovery key): the list may be
    ///    behind. **Pending.**
    SignerUnknown,
    /// 2. The signer is a manager whose `auth_key` isn't P-256.
    SignerNotP256,
    /// 2. The signer is removed, demoted, a service, a host, the recovery
    ///    key, or the subject of a `recovery_add` still pending or
    ///    cancelled on the host (Atem's reading R-3): the list isn't behind.
    SignerNotManager,
    /// 3. Not 64 bytes, a high S, or not verifying with the signer's
    ///    `auth_key`.
    BadSignature,
    /// 4. Another account (the list's, the host's), another host
    ///    (`device_id`, `device_pub`), or a `sealed_hash` other than the
    ///    seal's.
    Mismatch,
    /// 5. The kid isn't in the newest committed `k_backup`'s `kids` (or
    ///    there is no `k_backup` yet). **Pending.**
    KidNotListed,
    /// 5. A state for a listed kid that isn't `kids[0]`: it can never count
    ///    again (Atem's reading R-4).
    NotCurrentKid,
    /// 6. A grant while the host's cred agent is locked: applied at the
    ///    next unlock (Atem's reading R-5). **Pending.**
    Locked,
    /// 7. The seal doesn't open with the device key, or its plaintext
    ///    isn't 32 bytes.
    OpenFailed,
    /// 8. The kid's `K` is already held with other bytes: one kid never
    ///    names two keys (Atem's reading R-6).
    KeyConflict,
    /// A manager's signer only, never on the wire: the provider declined
    /// (the owner cancelled) or failed.
    SigningFailed,
}

impl KeyCode {
    /// The codes on the wire (a `key_put_result` item's `code`), in the
    /// judgement's order. [`KeyCode::SigningFailed`] is a builder's only.
    pub const ALL: [KeyCode; 11] = [
        KeyCode::Malformed,
        KeyCode::SignerUnknown,
        KeyCode::SignerNotP256,
        KeyCode::SignerNotManager,
        KeyCode::BadSignature,
        KeyCode::Mismatch,
        KeyCode::KidNotListed,
        KeyCode::NotCurrentKid,
        KeyCode::Locked,
        KeyCode::OpenFailed,
        KeyCode::KeyConflict,
    ];

    /// The stable code (the vectors' and the wire's `code`).
    pub const fn as_str(self) -> &'static str {
        match self {
            KeyCode::Malformed => "malformed",
            KeyCode::SignerUnknown => "signer_unknown",
            KeyCode::SignerNotP256 => "signer_not_p256",
            KeyCode::SignerNotManager => "signer_not_manager",
            KeyCode::BadSignature => "bad_signature",
            KeyCode::Mismatch => "mismatch",
            KeyCode::KidNotListed => "kid_not_listed",
            KeyCode::NotCurrentKid => "not_current_kid",
            KeyCode::Locked => "locked",
            KeyCode::OpenFailed => "open_failed",
            KeyCode::KeyConflict => "key_conflict",
            KeyCode::SigningFailed => "signing_failed",
        }
    }

    /// A wire code ([`KeyCode::ALL`]); `None` for anything else, the
    /// builder's `signing_failed` included.
    pub fn of_str(code: &str) -> Option<KeyCode> {
        KeyCode::ALL.into_iter().find(|c| c.as_str() == code)
    }

    /// Whether the host keeps the item pending (judged again when its list
    /// moves, or at its next unlock) rather than refusing it.
    pub const fn is_pending(self) -> bool {
        matches!(
            self,
            KeyCode::SignerUnknown | KeyCode::KidNotListed | KeyCode::Locked
        )
    }

    /// Why a pending item waits, as a `key_put_result` `detail` says it
    /// (service text; none for a code that isn't pending).
    pub const fn pending_reason(self) -> Option<&'static str> {
        match self {
            KeyCode::SignerUnknown => Some(
                "the signer isn't in the host's committed device list yet: kept, judged again as the list moves",
            ),
            KeyCode::KidNotListed => Some(
                "the kid isn't in the host's newest k_backup yet: kept, judged again as the list moves",
            ),
            KeyCode::Locked => {
                Some("the host's cred agent is locked: kept, judged again at its unlock")
            }
            _ => None,
        }
    }
}

/// A refused (or pending) item: its code and why, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRefusal {
    pub code: KeyCode,
    pub reason: String,
}

impl KeyRefusal {
    pub fn new(code: KeyCode, reason: impl Into<String>) -> Self {
        KeyRefusal {
            code,
            reason: reason.into(),
        }
    }

    pub fn malformed(reason: impl Into<String>) -> Self {
        KeyRefusal::new(KeyCode::Malformed, reason)
    }

    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }

    /// Whether the host keeps the item pending.
    pub fn is_pending(&self) -> bool {
        self.code.is_pending()
    }
}

impl std::fmt::Display for KeyRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.reason)
    }
}

impl std::error::Error for KeyRefusal {}

/// A `key_*` result: a refusal or what was asked.
pub type KeyResult<T> = std::result::Result<T, KeyRefusal>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_reads_back() {
        for code in KeyCode::ALL {
            assert_eq!(KeyCode::of_str(code.as_str()), Some(code));
        }
        assert_eq!(KeyCode::of_str("signing_failed"), None, "a builder's only");
        assert_eq!(KeyCode::of_str("applied"), None);
        let pending: Vec<_> = KeyCode::ALL
            .into_iter()
            .filter(|c| c.is_pending())
            .collect();
        assert_eq!(
            pending,
            [
                KeyCode::SignerUnknown,
                KeyCode::KidNotListed,
                KeyCode::Locked
            ]
        );
        let refusal = KeyRefusal::new(KeyCode::Mismatch, "another account");
        assert_eq!(refusal.to_string(), "mismatch: another account");
        assert!(!refusal.is_pending());
    }
}
