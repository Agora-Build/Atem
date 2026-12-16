//! Unlock custody's formats, the one definition (e2e-encryption.md "Unlock
//! custody (#234)", agreed with Astation, #120 7727695614; W = 7 days, owner
//! decision 2026-12-14). The host builds a copy of its storage key for each
//! custodian, the Station checks it, and the Mac and the phones read
//! it through the bindings, so no two of them can drift. Sans-I/O: no
//! Station, no cred agent, no clock (a custodian's clock is its caller's,
//! [`custodian_now`]).
//!
//! - [`custodians`](mod@custodians): who a custodian is at a device list's head: a native
//!   member in effect holding `manage` whose `auth_key` is P-256
//!   (`Membership::current_manager_key` with a P-256 key), with its
//!   `enc_key` and `enc_kid`; and the [`Standing`] of any device id;
//! - [`object`]: the `atem-custody` object, an r9 signed object with a
//!   sealed part (the shape of an open push hint): its body and strict
//!   reader ([`CustodyObject::parse`]), the seal's `info`
//!   ([`seal_info`]), [`key_check`], [`sealed_hash`], and the host's
//!   builder ([`seal_body`] then [`SealedCopy::sign`], or [`seal_copy`]):
//!   HPKE base mode with R9.9's suite and an empty AAD, the plaintext the
//!   32-byte storage key, then Ed25519 by the host's `host_channel_key`
//!   over `enc(["atem-custody-v1", jcs(body)])`; [`seal_rotation`] seals
//!   a rotation to the custodians of the list it is at, and only then;
//! - [`reader`]: a custodian's read, checks 1 to 15 in the design's order,
//!   in two phases because the app opens the seal itself (the Mac's
//!   `enc_key` is derived from a Secure Enclave key): [`check_copy`] runs 2
//!   to 13 and gives the seal's `info`; [`CheckedCopy::finish_open`] takes
//!   what the app's open gave (the plaintext, or nothing) and runs 14 and
//!   15. [`read_copy`] is both, with the
//!   open through a [`KeyProvider`](crate::KeyProvider). Its [`Floor`]
//!   (the order and body hash of the newest copy read per host) and its
//!   clock ([`custodian_now`], the larger of the wall clock and a durable
//!   high-water mark);
//! - [`bridge`]: a manager handoff's copy and key, checked by the receiving
//!   manager ([`check_bridge`]);
//! - [`station`]: the Station's rule for a host's `custody_put`: the slot
//!   it names ([`slot_of`]), its checks in the design's order and the order
//!   against the slot's copy ([`put_check`]: `stored`, `unchanged`,
//!   `custody_conflict`, `custody_superseded` or a refusal, with the slot's
//!   object after the put), and which stored copies it keeps at a head
//!   ([`keeps`]); the Station must read, judge and write a slot as one
//!   atomic step;
//! - [`reference`](mod@reference): the Station's custody store as a pure
//!   state machine ([`ReferenceStore`]): each put one atomic step, or judged
//!   and committed by compare-and-swap;
//! - [`answers`]: the host's reading of the Station's answers through their
//!   `stored` object ([`read_answer`]), with its write log ([`WriteLog`])
//!   and the keys it holds ([`HeldKeys`]): `done`, the next epoch, the
//!   alarm, or nothing moves;
//! - [`unlock`]: the unlock statements and rules: `atem-unlock-request-v1`
//!   (its one definition, which the host's `src/memory/` re-exports) and
//!   its seal's `info`, a custodian's checks of a request
//!   ([`unlock::check_request`]), the time bound (W, the stale-key facts,
//!   the release log), `atem-unlock-grant-v2` (the custodian's builder and
//!   the host's check, with the home's branch, [`unlock::check_grant`]),
//!   and which answers end an unlock ([`unlock::UnlockRun`]). Their codes
//!   are their own ([`unlock::DeniedCode`], [`unlock::GrantCode`]): a
//!   custodian's `denied.code` and the host's refusal of a grant.
//!
//! Every refusal is a [`Refusal`]: its [`Code`], the stable code the
//! vectors use (`designs/protocol/fixtures/custody/custody-v1.json`,
//! written by `scripts/gen-custody-vectors.py`), and the reason in words.
//! The first check that fails decides.

pub mod answers;
pub mod bridge;
pub mod custodians;
pub mod object;
pub mod reader;
pub mod reference;
pub mod station;
pub mod unlock;

pub use answers::{Alarm, AnswerAction, HeldKeys, PutRef, Retry, WriteLog, Written, read_answer};
pub use bridge::check_bridge;
pub use custodians::{Custodian, Standing, custodian, custodians, standing};
pub use object::{
    CustodianRef, CustodyBody, CustodyObject, Order, Rotation, SealedCopy, key_check, seal_body,
    seal_copy, seal_info, seal_rotation, sealed_hash,
};
#[cfg(feature = "test-vectors")]
pub use object::{seal_body_with_ikm, seal_copy_with_ikm};
pub use reader::{CheckedCopy, FUTURE_MS, Floor, Opened, check_copy, custodian_now, read_copy};
pub use reference::{Judged, ReferenceStore};
pub use station::{Outcome, PutAnswer, Slot, keeps, put_check, slot_of};

/// Why a copy is refused: the codes of a custodian's read (its checks 1 to
/// 15, e2e-encryption.md "What a custodian checks when it reads a copy"),
/// the Station's own put refusals, and the one that decides nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Code {
    /// 1. The object's shape or grammar (exact fields, their bounds, the
    ///    sizes of `sig`, `enc` and `ct`, strict I-JSON, 4,096 bytes of
    ///    body `jcs`, 16 KiB of object).
    Malformed,
    /// 2. `account_id` or `genesis_hash` isn't the reader's verified list's.
    Binding,
    /// 3. `signed_at_head.seq` is beyond the reader's head: unauthenticated,
    ///    it only triggers a fetch of the list (at most once a minute per
    ///    host), then a new read.
    ListBehind,
    /// 4. No `add_host` of `host_id` in effect at the reader's head.
    HostNotCurrent,
    /// 5. `host_trust_gen` isn't the generation of the host's newest
    ///    `add_host`.
    HostTrustGenNotCurrent,
    /// 6. The signature doesn't verify with that `add_host`'s `host_key`.
    BadSignature,
    /// 7. The reader's entry at `signed_at_head.seq` has another hash (a
    ///    forked list).
    HeadMismatch,
    /// 8. `custodian.device_id` isn't the reader's own (at the bridge: the
    ///    handing manager's).
    NotForThisDevice,
    /// 9. The reader isn't a custodian at its own head (at the bridge: the
    ///    handing manager or the receiver).
    NotACustodian,
    /// 10. `custodian.enc_kid` isn't the reader's `enc_key`'s.
    NotForThisKey,
    /// 11. `sealed_hash` isn't `SHA-256(enc([enc, ct]))`.
    BadSealed,
    /// 12. `created_at` is more than 5 minutes ahead of the reader's clock.
    CreatedInFuture,
    /// 13. Below the reader's floor for the host.
    Stale,
    /// 13. At the reader's floor with another body.
    Conflict,
    /// 14. The seal doesn't open (another `info`, a non-empty AAD, other
    ///     bytes), or its plaintext isn't 32 bytes.
    OpenFailed,
    /// 15. `key_check` isn't the opened (or handed) key's.
    KeyCheckMismatch,
    /// The Station's put: `host_id` isn't the host the link proved.
    NotThisHost,
    /// The Station's put: a read's step 3 at the Station's head (signed
    /// beyond it).
    HeadUnknown,
    /// Not a verdict on the copy: the reader's key provider failed (other
    /// than a seal that doesn't open), or its `enc_key` isn't the one its
    /// device list names. Nothing was decided: read again later. Never a
    /// reason to report the host (as `open_failed` and `key_check_mismatch`
    /// on a signed copy are).
    Unavailable,
}

impl Code {
    /// The stable code (the vectors' `outcome`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Code::Malformed => "malformed",
            Code::Binding => "binding",
            Code::ListBehind => "list_behind",
            Code::HostNotCurrent => "host_not_current",
            Code::HostTrustGenNotCurrent => "host_trust_gen_not_current",
            Code::BadSignature => "bad_signature",
            Code::HeadMismatch => "head_mismatch",
            Code::NotForThisDevice => "not_for_this_device",
            Code::NotACustodian => "not_a_custodian",
            Code::NotForThisKey => "not_for_this_key",
            Code::BadSealed => "bad_sealed",
            Code::CreatedInFuture => "created_in_future",
            Code::Stale => "stale",
            Code::Conflict => "conflict",
            Code::OpenFailed => "open_failed",
            Code::KeyCheckMismatch => "key_check_mismatch",
            Code::NotThisHost => "not_this_host",
            Code::HeadUnknown => "head_unknown",
            Code::Unavailable => "unavailable",
        }
    }

    /// Every code, in the order above.
    pub const ALL: [Code; 19] = [
        Code::Malformed,
        Code::Binding,
        Code::ListBehind,
        Code::HostNotCurrent,
        Code::HostTrustGenNotCurrent,
        Code::BadSignature,
        Code::HeadMismatch,
        Code::NotForThisDevice,
        Code::NotACustodian,
        Code::NotForThisKey,
        Code::BadSealed,
        Code::CreatedInFuture,
        Code::Stale,
        Code::Conflict,
        Code::OpenFailed,
        Code::KeyCheckMismatch,
        Code::NotThisHost,
        Code::HeadUnknown,
        Code::Unavailable,
    ];

    /// The code of a string, for the bindings.
    pub fn of_str(code: &str) -> Option<Code> {
        Code::ALL.into_iter().find(|c| c.as_str() == code)
    }
}

/// A refusal: its code and why, in words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub code: Code,
    pub reason: String,
}

impl Refusal {
    pub fn new(code: Code, reason: impl Into<String>) -> Self {
        Refusal {
            code,
            reason: reason.into(),
        }
    }

    pub(crate) fn malformed(reason: impl Into<String>) -> Self {
        Refusal::new(Code::Malformed, reason)
    }

    /// The stable code.
    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.reason)
    }
}

impl std::error::Error for Refusal {}

pub type CustodyResult<T> = std::result::Result<T, Refusal>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_is_distinct_and_reads_back() {
        let mut codes: Vec<&str> = Code::ALL.iter().map(|c| c.as_str()).collect();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), Code::ALL.len());
        for code in Code::ALL {
            assert_eq!(Code::of_str(code.as_str()), Some(code));
        }
        assert_eq!(Code::of_str("accepted"), None);
        let refusal = Refusal::new(Code::Stale, "below the floor");
        assert_eq!(refusal.code(), "stale");
        assert_eq!(refusal.to_string(), "stale: below the floor");
    }
}
