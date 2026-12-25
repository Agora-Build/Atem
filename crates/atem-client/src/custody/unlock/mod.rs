//! Unlock custody's unlock statements and rules (e2e-encryption.md "Unlock
//! custody (#234)", agreed with Astation, #120 7727695614; W = 7 days, owner
//! decision 2026-12-14), the one definition the host, the Mac and the phones
//! share:
//!
//! - [`request`]: `atem-unlock-request-v1` (step 2a's, unchanged), its
//!   strict reader, [`request_hash`] and the seal's [`unlock_info`]
//!   (`atem-unlock-info-v1`);
//! - [`ask`]: what an unlock says about itself ([`Ask`]: who asks, for
//!   which session, why) with the machine proof ([`MachineProof`]) and a
//!   custodian's check of it ([`verify_machine_proof`]);
//! - [`check`]: a custodian's checks of a request, 1 to 7 in the design's
//!   order ([`check_request`]), its [`DeniedCode`]s and the [`Verdict`]
//!   with the confirmations the owner gives; a custodian on a frozen list
//!   releases nothing;
//! - [`auto`]: whether a custodian's app grants a request by itself
//!   ([`check_request_auto`]: checks 1 to 6, then the five conditions of an
//!   automatic unlock, the first that fails named in [`AskPerson`]);
//! - [`grant`]: `atem-unlock-grant-v2` ([`UnlockGrantV2`]), its wire
//!   ([`GrantWire`]), the custodian's builder ([`UnlockGrantRequest`],
//!   [`sign_unlock_grant`]) and the host's acceptance, steps 1 to 4 at its
//!   committed head ([`check_grant`], [`Judge`]), then step 5 on what the
//!   open with `E` gave ([`CheckedGrant::finish_open`]); a host with no list
//!   pinned accepts no grant;
//! - [`window`]: old disk images' time bound: W ([`W_MS`]), the stale-key
//!   confirmation's facts ([`StaleKey`]), the release log and its alarm
//!   ([`Released`], [`release_alarm`]), UTC dates;
//! - [`run`]: which answers end an unlock ([`UnlockRun`]: a grant, the
//!   owner's denial or expiry; automatic refusals recorded), with the retry
//!   for a held kid (plan rulings O10 and O11) and `revoked` (O16).
//!
//! Every Atem reading here, for Astation's agreement, is marked where it is
//! made.
pub mod ask;
pub mod auto;
pub mod check;
pub mod grant;
pub mod request;
pub mod run;
pub mod window;

pub use ask::{
    Ask, AskedBy, MachineProof, MachineRefusal, machine_proof_input, verify_machine_proof,
};
pub use auto::{AskPerson, AutoEvidence, AutoUnlock, StationLock, check_request_auto};
pub use check::{
    CheckedRequest, Confirmation, DeniedCode, HeldKid, Mode, REQUEST_WINDOW_MS, RequestRefusal,
    Verdict, check_request,
};
pub use grant::{
    CheckedGrant, GrantCode, GrantRefusal, GrantWire, Judge, SignRefusal, UnlockGrantRequest,
    UnlockGrantV2, check_grant, sign_unlock_grant,
};
pub use request::{
    MAX_BOOT_ID_BYTES, MAX_STATEMENT_BYTES, UnlockRequest, request_hash, unlock_info,
};
pub use run::{Answer, Ended, Recorded, Step, UNLOCK_TTL_MS, UnlockRun};
pub use window::{
    DAY_MS, KEEP_ALIVE_MS, RELEASE_MARGIN_MS, ReleaseAlarm, Released, StaleKey, W_MS,
    release_alarm, utc_date,
};
