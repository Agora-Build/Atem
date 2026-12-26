//! The pairing record (`pairing/pairing.enc`) as plain serde types; its
//! behaviour is in `pairing.rs`. Dependency-free besides serde, so binary
//! tests include this file (`#[path]`) to write fixtures of the very same
//! shape.
use serde::{Deserialize, Serialize};

/// The session Astation granted this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedSession {
    pub session_id: String,
    pub token: String,
    pub hostname: String,
    /// Unix seconds of the last connection that used it.
    pub last_activity: u64,
}

/// A binding as the record keeps it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BindingRecord {
    pub binding_id: String,
    pub host_trust_gen: u64,
    pub created_at: u64,
}

/// `pairing.enc`: the pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingRecord {
    pub astation_id: String,
    /// Set by `atem pair` once Astation approved it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<BindingRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<SavedSession>,
}
