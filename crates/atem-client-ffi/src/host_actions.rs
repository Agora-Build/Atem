//! Projects (designs/projects.md §2, §6) and a host's encryption key
//! (delegated host-work II.4.1) in the device list, through the bindings:
//!
//! - **Builders** (`project_set_action`, `project_remove_action`,
//!   `host_enc_key_action`) return the action JSON `MembershipLog::
//!   check_change` and `draft_entry` take, already checked by the
//!   verifier's own structural parse (as `service_add_action` does): a shape
//!   the verifier refuses on its own is its refusal here (`Membership`
//!   `bad_project`, `malformed`, `wrong_alg`). Whether the entry is valid
//!   on a chain (a project's id not removed, its hosts current, its address
//!   free, a host's key binding) is the verifier's, after signing;
//!   `check_change` says first when the list already holds 64 projects.
//! - **`project_address_from_name`** and `MembershipLog::project_address`:
//!   the one way an app makes a project's address from its name.
//! - **`verify_host_enc_sig`**: a host's `enc_sig` over its `enc_key`,
//!   checked with its `host_key` as the manager receives the pair from the
//!   host, before it signs `host_enc_key_action`.
//! - **Queries** on the verified log: the live projects, a host's projects,
//!   under which projects two hosts may message each other, a host's
//!   membership epoch and its encryption keys.
//!
//! The host signs its own `enc_sig` in Rust (it has no binding label); a
//! manager's signature over the entry asks its key store under the
//! purposes `Project` and `HostEncKey` (a fresh confirmation of the exact
//! body, R9.6 rule 4). Atem itself never signs these entries; an app signs
//! a project entry only once every verifier of the account passed the
//! device check (designs/projects.md §9, `membership_required_version`).
use atem_client::encoding::b64u_decode;
use atem_client::membership::{self, HostEncKeys, Project, verify_host_enc_sig as verify};

use crate::encoding::{hash_of, safe_int};
use crate::error::{AtemError, Result};
use crate::log::MembershipLog;
use crate::service::action_json;
use crate::types::{
    HostEncKeyInfo, HostEncKeysInfo, PreviousHostEncKeyInfo, ProjectInfo, PublicKeyData,
};

/// The core's project of `info`. A `repos_hash` that isn't 64 lowercase
/// hex characters is `Membership` `bad_project`, as the verifier refuses
/// it; every other field goes to the verifier's own parse as given.
pub(crate) fn project_of(info: ProjectInfo) -> Result<Project> {
    let repos_hash = info
        .repos_hash
        .map(|hex| {
            atem_client::encoding::Hash32::from_hex(&hex)
                .map_err(|_| AtemError::membership(&membership::Invalid::BadProject, None))
        })
        .transpose()?;
    Ok(Project {
        id: info.id,
        name: info.name,
        address: info.address,
        hosts: info.hosts,
        messaging: info.messaging,
        repos_hash,
    })
}

pub(crate) fn project_info(project: &Project) -> ProjectInfo {
    ProjectInfo {
        id: project.id.clone(),
        name: project.name.clone(),
        address: project.address.clone(),
        hosts: project.hosts.clone(),
        messaging: project.messaging,
        repos_hash: project.repos_hash.as_ref().map(|hash| hash.to_hex()),
    }
}

/// A `project_set` of `project`: its whole new state, replacing any
/// earlier state of that id (designs/projects.md §2). `hosts` in any
/// order, duplicates dropped; an empty `hosts` is a project no host is in.
/// Returns the action JSON `{"action":"project_set","project":{…}}`; a
/// shape the verifier refuses is `Membership` `bad_project`. That the id
/// wasn't removed (`project_removed`), each host is current
/// (`not_a_host`), the address is free (`address_taken`) and the list has
/// room (`too_many_projects`) is checked against the chain.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn project_set_action(project: ProjectInfo, signed_at: u64) -> Result<String> {
    let action = membership::project_set(project_of(project)?, safe_int(signed_at, "signed_at")?)?;
    action_json(&action)
}

/// A `project_remove` of the project `project_id` (it must be live: the
/// verifier refuses another with `not_a_project`). The id never returns.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn project_remove_action(project_id: String, signed_at: u64) -> Result<String> {
    action_json(&membership::project_remove(
        &project_id,
        safe_int(signed_at, "signed_at")?,
    )?)
}

/// The address an app gives a project named `name`: its ASCII letters and
/// digits kept as written, every other run of characters one `-`, none at
/// either end, cut to 32 characters, `project` when nothing is left; when
/// that is one of `taken` (compared ignoring ASCII case) or is `astation`,
/// the first free of `<address>-2`, `<address>-3`, …, the address cut so
/// each stays within 32 characters. `taken` is the addresses of the list's
/// live projects (`MembershipLog::project_address` passes them itself).
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn project_address_from_name(name: String, taken: Vec<String>) -> String {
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

    /// The live projects (set and not removed), by id, each as it stands:
    /// its newest `project_set`'s state, without the hosts a `remove_host`
    /// took out since.
    pub fn projects(&self) -> Vec<ProjectInfo> {
        self.lock().projects().map(project_info).collect()
    }

    /// The live project `project_id`.
    pub fn project(&self, project_id: String) -> Option<ProjectInfo> {
        self.lock().project(&project_id).map(project_info)
    }

    /// The live project with `address`, ignoring ASCII case.
    pub fn project_by_address(&self, address: String) -> Option<ProjectInfo> {
        self.lock().project_by_address(&address).map(project_info)
    }

    /// Whether a `project_remove` ended `project_id` (its id is never set
    /// again).
    pub fn project_removed(&self, project_id: String) -> bool {
        self.lock().project_removed(&project_id)
    }

    /// The live projects `host_id` is in, by id.
    pub fn host_projects(&self, host_id: String) -> Vec<ProjectInfo> {
        self.lock()
            .host_projects(&host_id)
            .into_iter()
            .map(project_info)
            .collect()
    }

    /// The projects under which `a` and `b` may send each other messages
    /// and tasks (designs/projects.md §6): the live ones whose `messaging`
    /// is true and that hold both, by id. Empty when they may not, and
    /// when `a` is `b`.
    pub fn messaging_projects(&self, a: String, b: String) -> Vec<ProjectInfo> {
        self.lock()
            .messaging_projects(&a, &b)
            .into_iter()
            .map(project_info)
            .collect()
    }

    /// Whether `a` and `b` may message each other: `messaging_projects`
    /// isn't empty.
    pub fn may_message(&self, a: String, b: String) -> bool {
        self.lock().may_message(&a, &b)
    }

    /// An address for a project named `name` that no live project of this
    /// list has (`project_address_from_name` against this list).
    pub fn project_address(&self, name: String) -> String {
        self.lock().project_address(&name)
    }

    /// `host_id`'s encryption keys for its current trust generation (II.4.1),
    /// as its `host_enc_key` entries set them; `None` for a host that isn't
    /// current, or has no entry for its newest `add_host` (a re-verification
    /// and a removal void the keys).
    pub fn host_enc_key(&self, host_id: String) -> Option<HostEncKeysInfo> {
        self.lock().host_enc_key(&host_id).map(enc_keys_info)
    }
}
