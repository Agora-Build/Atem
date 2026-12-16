//! Unlock custody's unlock statements and rules (e2e-encryption.md "Unlock
//! custody (#234)", agreed with Astation, #120 7727695614; W = 7 days, owner
//! decision 2026-12-14), the one definition the host, the Mac and the phones
//! share:
//!
//! - [`request`]: `atem-unlock-request-v1` (step 2a's, unchanged), its
//!   strict reader, [`request_hash`] and the seal's [`unlock_info`]
//!   (`atem-unlock-info-v1`).
pub mod request;

pub use request::{MAX_BOOT_ID_BYTES, UnlockRequest, request_hash, unlock_info};
