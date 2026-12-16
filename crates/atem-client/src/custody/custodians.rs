//! Who holds a host's storage key (e2e-encryption.md "Unlock custody
//! (#234)", "Custodians"): at a device list's head, a member that is
//! native and in effect (`MemberStatus::Active`: a `recovery_add` still
//! pending isn't), holds `manage`, and has a P-256 `auth_key`. That is
//! [`Membership::current_manager_key`] with a P-256 key. An Ed25519
//! manager, a native member without `manage`, a service and a browser
//! grant are not custodians.
//!
//! Each judge reads its own head: the host its committed head, the Station
//! its own, a custodian its own. A kit-restored manager's standing also
//! depends on the judge's own clock (its `recovery_add` takes effect 24
//! hours after that judge first saw it, §R9.5), which its [`Membership`]
//! already reflects.
use crate::keys::{Alg, PublicKey, enc_kid};
use crate::membership::{MemberKind, MemberStatus, Membership, Role};

/// A custodian at a head, with the keys a copy for it needs: its
/// `auth_key` (P-256, which signs its grants) and its `enc_key` (X25519,
/// which its copy is sealed to) with that key's R9.9 `enc_kid`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Custodian {
    pub device_id: String,
    pub auth_key: PublicKey,
    pub enc_key: PublicKey,
    /// `hex(SHA-256(enc(["atem-enc-kid-v1", enc_pub]))[0..8])`.
    pub enc_kid: String,
}

/// A device id's standing at a head, as custody judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Standing {
    /// A native member in effect holding `manage` with a P-256 `auth_key`.
    Custodian,
    /// A native manager in effect whose `auth_key` isn't P-256 (Ed25519):
    /// a manager, never a custodian.
    NotP256,
    /// A native member in effect without `manage`.
    NotManager,
    /// A service member (whatever its scope).
    Service,
    /// The subject of a `recovery_add` still pending on this judge.
    Pending,
    /// The subject of a cancelled `recovery_add`: never a member.
    Cancelled,
    /// Removed (ids are never reused).
    Removed,
    /// No member entry names it at this head (never added, or added after
    /// it; a browser grant is never a member).
    Absent,
}

impl Standing {
    /// The standing in words, as a stable code.
    pub const fn as_str(self) -> &'static str {
        match self {
            Standing::Custodian => "custodian",
            Standing::NotP256 => "not_p256",
            Standing::NotManager => "not_manager",
            Standing::Service => "service",
            Standing::Pending => "pending",
            Standing::Cancelled => "cancelled",
            Standing::Removed => "removed",
            Standing::Absent => "absent",
        }
    }
}

/// `device_id`'s standing at `list`'s head.
pub fn standing(list: &Membership, device_id: &str) -> Standing {
    let Some(state) = list.member(device_id) else {
        return Standing::Absent;
    };
    match state.status {
        MemberStatus::Removed => Standing::Removed,
        MemberStatus::Pending { .. } => Standing::Pending,
        MemberStatus::Cancelled => Standing::Cancelled,
        MemberStatus::Active => match &state.member.kind {
            MemberKind::Service { .. } => Standing::Service,
            MemberKind::Native { roles, .. } if !roles.contains(&Role::Manage) => {
                Standing::NotManager
            }
            MemberKind::Native { .. } if state.member.auth_key.alg() != Alg::P256 => {
                Standing::NotP256
            }
            MemberKind::Native { .. } => Standing::Custodian,
        },
    }
}

/// `device_id` with its keys, if it is a custodian at `list`'s head.
pub fn custodian(list: &Membership, device_id: &str) -> Option<Custodian> {
    let auth_key = list
        .current_manager_key(device_id)
        .filter(|key| key.alg() == Alg::P256)?;
    let MemberKind::Native { enc_key, .. } = &list.member(device_id)?.member.kind else {
        return None;
    };
    Some(Custodian {
        device_id: device_id.to_owned(),
        auth_key,
        enc_kid: enc_kid(enc_key).ok()?,
        enc_key: enc_key.clone(),
    })
}

/// Every custodian at `list`'s head, by device id.
pub fn custodians(list: &Membership) -> Vec<Custodian> {
    list.members()
        .into_iter()
        .filter_map(|id| custodian(list, id))
        .collect()
}
