//! Groups (designs/groups.md §2, §6) and a host's encryption key
//! (delegated host-work II.4.1) in the device list, through the bindings:
//!
//! - **Builders** (`group_set_action`, `group_remove_action`,
//!   `host_enc_key_action`) return the action JSON `MembershipLog::
//!   check_change` and `draft_entry` take, already checked by the
//!   verifier's own structural parse (as `service_add_action` does): a shape
//!   the verifier refuses on its own is its refusal here (`Membership`
//!   `bad_group`, `malformed`, `wrong_alg`). Whether the entry is valid
//!   on a chain (a group's id not removed, its hosts current, its address
//!   free, a host's key binding) is the verifier's, after signing;
//!   `check_change` says first when the list already holds 64 groups.
//! - **`group_address_from_name`** and `MembershipLog::group_address`:
//!   the one way an app makes a group's address from its name.
//! - **`verify_host_enc_sig`**: a host's `enc_sig` over its `enc_key`,
//!   checked with its `host_key` as the manager receives the pair from the
//!   host, before it signs `host_enc_key_action`.
//! - **Queries** on the verified log: the live groups, a host's groups,
//!   under which groups two hosts may message each other, a host's
//!   membership epoch and its encryption keys.
//!
//! The host signs its own `enc_sig` in Rust (it has no binding label); a
//! manager's signature over the entry asks its key store under the
//! purposes `Group` and `HostEncKey` (a fresh confirmation of the exact
//! body, R9.6 rule 4). Atem itself never signs these entries; an app signs
//! a group entry only once every verifier of the account passed the
//! device check (designs/groups.md §9, `membership_required_version`).
use atem_client::encoding::b64u_decode;
use atem_client::membership::{self, Group, HostEncKeys, verify_host_enc_sig as verify};

use crate::encoding::{hash_of, safe_int};
use crate::error::{AtemError, Result};
use crate::log::MembershipLog;
use crate::service::action_json;
use crate::types::{
    GroupInfo, HostEncKeyInfo, HostEncKeysInfo, PreviousHostEncKeyInfo, PublicKeyData,
};

/// The core's group of `info`. A `repos_hash` that isn't 64 lowercase
/// hex characters is `Membership` `bad_group`, as the verifier refuses
/// it; every other field goes to the verifier's own parse as given.
pub(crate) fn group_of(info: GroupInfo) -> Result<Group> {
    let repos_hash = info
        .repos_hash
        .map(|hex| {
            atem_client::encoding::Hash32::from_hex(&hex)
                .map_err(|_| AtemError::membership(&membership::Invalid::BadGroup, None))
        })
        .transpose()?;
    Ok(Group {
        id: info.id,
        name: info.name,
        address: info.address,
        hosts: info.hosts,
        messaging: info.messaging,
        repos_hash,
    })
}

pub(crate) fn group_info(group: &Group) -> GroupInfo {
    GroupInfo {
        id: group.id.clone(),
        name: group.name.clone(),
        address: group.address.clone(),
        hosts: group.hosts.clone(),
        messaging: group.messaging,
        repos_hash: group.repos_hash.as_ref().map(|hash| hash.to_hex()),
    }
}

/// A `group_set` of `group`: its whole new state, replacing any
/// earlier state of that id (designs/groups.md §2). `hosts` in any
/// order, duplicates dropped; an empty `hosts` is a group no host is in.
/// Returns the action JSON `{"action":"group_set","group":{…}}`; a
/// shape the verifier refuses is `Membership` `bad_group`. That the id
/// wasn't removed (`group_removed`), each host is current
/// (`not_a_host`), the address is free (`address_taken`) and the list has
/// room (`too_many_groups`) is checked against the chain.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_set_action(group: GroupInfo, signed_at: u64) -> Result<String> {
    let action = membership::group_set(group_of(group)?, safe_int(signed_at, "signed_at")?)?;
    action_json(&action)
}

/// A `group_remove` of the group `group_id` (it must be live: the
/// verifier refuses another with `not_a_group`). The id never returns.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_remove_action(group_id: String, signed_at: u64) -> Result<String> {
    action_json(&membership::group_remove(
        &group_id,
        safe_int(signed_at, "signed_at")?,
    )?)
}

/// The address an app gives a group named `name`: its ASCII letters and
/// digits kept as written, every other run of characters one `-`, none at
/// either end, cut to 32 characters, `group` when nothing is left; when
/// that is one of `taken` (compared ignoring ASCII case) or is `astation`,
/// the first free of `<address>-2`, `<address>-3`, …, the address cut so
/// each stays within 32 characters. `taken` is the addresses of the list's
/// live groups (`MembershipLog::group_address` passes them itself).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn group_address_from_name(name: String, taken: Vec<String>) -> String {
    membership::address_from_name(&name, taken.iter().map(String::as_str))
}

/// A `host_enc_key` for `host_id` at its `host_trust_gen`: `enc_key` is
/// X25519 (`wrong_alg` otherwise) and `enc_sig_b64u` the host's own
/// signature over it (64 bytes of strict base64url; check it with
/// `verify_host_enc_sig` first). `retire_previous` retires the key this one
/// replaces at once (after a suspected compromise); false is omitted from
/// the body (its only form). That the host is current, the generation its
/// newest, `enc_sig` valid and the key none set for the host since its
/// newest `add_host` (`enc_key_reused`; `check_change` says it first) is
/// the verifier's to judge.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_enc_key_action(
    host_id: String,
    host_trust_gen: u64,
    enc_key: PublicKeyData,
    enc_sig_b64u: String,
    retire_previous: bool,
    signed_at: u64,
) -> Result<String> {
    let enc_sig = b64u_decode(&enc_sig_b64u).map_err(|_| AtemError::malformed("enc_sig"))?;
    let action = membership::host_enc_key(
        &host_id,
        safe_int(host_trust_gen, "host_trust_gen")?,
        &enc_key.to_key()?,
        &enc_sig,
        retire_previous,
        safe_int(signed_at, "signed_at")?,
    )?;
    action_json(&action)
}

/// Whether `enc_sig_b64u` is `host_key`'s signature (Ed25519, strict) over
/// `enc_key` for this account, genesis, host and trust generation: the
/// binding a `host_enc_key` entry carries, which the verifier checks again
/// against the host's `add_host`. `false` for anything else, a value that
/// isn't a key, a hash or a signature included.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn verify_host_enc_sig(
    host_key: PublicKeyData,
    account_id: String,
    genesis_hash: String,
    host_id: String,
    host_trust_gen: u64,
    enc_key: PublicKeyData,
    enc_sig_b64u: String,
) -> bool {
    let check = || -> Result<()> {
        let host_key = host_key.to_key()?;
        let enc_key = enc_key.to_key()?;
        let enc_pub = enc_key
            .as_32()
            .filter(|_| enc_key.alg() == atem_client::keys::Alg::X25519)
            .ok_or_else(|| AtemError::malformed("enc_key is an X25519 key"))?;
        let sig = b64u_decode(&enc_sig_b64u)?;
        Ok(verify(
            &host_key,
            &account_id,
            &hash_of(&genesis_hash)?,
            &host_id,
            host_trust_gen,
            enc_pub,
            &sig,
        )?)
    };
    check().is_ok()
}

fn enc_key_info(key: &membership::EncKey) -> HostEncKeyInfo {
    HostEncKeyInfo {
        enc_kid: key.kid.iter().map(|b| format!("{b:02x}")).collect(),
        key: (&key.key).into(),
        seq: key.seq,
        host_trust_gen: key.host_trust_gen,
    }
}

fn enc_keys_info(keys: &HostEncKeys) -> HostEncKeysInfo {
    HostEncKeysInfo {
        current: enc_key_info(&keys.current),
        previous: keys.previous.as_ref().map(|p| PreviousHostEncKeyInfo {
            key: enc_key_info(&p.key),
            retired: p.retired,
            replaced_at_seq: p.replaced_at_seq,
        }),
    }
}

#[cfg_attr(feature = "uniffi", uniffi::export)]
impl MembershipLog {
    /// `host_id`'s membership epoch: the `seq` of its first `add_host` after
    /// its last `remove_host`; `None` for a host never added, or removed and
    /// not added again.
    pub fn host_membership_epoch(&self, host_id: String) -> Option<u64> {
        self.lock().host_membership_epoch(&host_id)
    }

    /// The live groups (set and not removed), by id, each as it stands:
    /// its newest `group_set`'s state, without the hosts a `remove_host`
    /// took out since.
    pub fn groups(&self) -> Vec<GroupInfo> {
        self.lock().groups().map(group_info).collect()
    }

    /// The live group `group_id`.
    pub fn group(&self, group_id: String) -> Option<GroupInfo> {
        self.lock().group(&group_id).map(group_info)
    }

    /// The live group with `address`, ignoring ASCII case.
    pub fn group_by_address(&self, address: String) -> Option<GroupInfo> {
        self.lock().group_by_address(&address).map(group_info)
    }

    /// Whether a `group_remove` ended `group_id` (its id is never set
    /// again).
    pub fn group_removed(&self, group_id: String) -> bool {
        self.lock().group_removed(&group_id)
    }

    /// The live groups `host_id` is in, by id.
    pub fn host_groups(&self, host_id: String) -> Vec<GroupInfo> {
        self.lock()
            .host_groups(&host_id)
            .into_iter()
            .map(group_info)
            .collect()
    }

    /// The groups under which `a` and `b` may send each other messages
    /// and tasks (designs/groups.md §6): the live ones whose `messaging`
    /// is true and that hold both, by id. Empty when they may not, and
    /// when `a` is `b`.
    pub fn messaging_groups(&self, a: String, b: String) -> Vec<GroupInfo> {
        self.lock()
            .messaging_groups(&a, &b)
            .into_iter()
            .map(group_info)
            .collect()
    }

    /// Whether `a` and `b` may message each other: `messaging_groups`
    /// isn't empty.
    pub fn may_message(&self, a: String, b: String) -> bool {
        self.lock().may_message(&a, &b)
    }

    /// An address for a group named `name` that no live group of this
    /// list has (`group_address_from_name` against this list).
    pub fn group_address(&self, name: String) -> String {
        self.lock().group_address(&name)
    }

    /// `host_id`'s encryption keys for its current trust generation (II.4.1),
    /// as its `host_enc_key` entries set them; `None` for a host that isn't
    /// current, or has no entry for its newest `add_host` (a re-verification
    /// and a removal void the keys).
    pub fn host_enc_key(&self, host_id: String) -> Option<HostEncKeysInfo> {
        self.lock().host_enc_key(&host_id).map(enc_keys_info)
    }
}
