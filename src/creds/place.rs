//! Where a credential is looked up from, and the scopes that gives
//! (designs/credentials.md "Lookup"): the one function every read uses
//! ([`Place::order`]), for `atem cred` ([`of_command`]) and for the
//! `credentials` launch mode (`HostBridge::credential_place`).
//!
//! The runtime says which session a command is in, by the caller's verified
//! process ancestry, and that session's place ([`Caller`]). Outside one it
//! is the current folder's, judged by the same rule
//! (`runtime::session_group`) on the pinned device list and the repos
//! documents the runtime keeps. A place that can't be told yet is refused
//! ([`UNTOLD`]), never guessed; so is every place when the runtime can't
//! say whether the command is in a session.
use std::collections::BTreeMap;
use std::path::Path;

use atem_client::credentials::Scope;
use atem_client::membership::Membership;

use super::cmd::Local;
use super::read::Failure;
use crate::runtime::client::RuntimeClient;
use crate::runtime::session_group::{Caller, Groups, Place};

/// `Failure.code`: which session, repo or group a lookup is from can't be
/// told yet (exit 1).
pub const UNTOLD: &str = "place_untold";

impl Place {
    /// The scopes of a lookup from here on host `host_id`, in order: the
    /// repo's, the group's, this host's, then `global`.
    pub fn order(&self, host_id: &str) -> Result<Vec<Scope>, Failure> {
        Scope::read_order(self.repo.as_deref(), self.group.as_deref(), Some(host_id))
            .map_err(Failure::refusal)
    }
}

/// The scopes a command outside any session is told to look in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// `--repo <remote>`: in place of the current folder's repo.
    pub repo: Option<String>,
    /// `--group <address>`: in place of the folder's group.
    pub group: Option<String>,
    /// `--global`: `global` only.
    pub global: bool,
}

/// A command's place and its scopes in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    pub place: Place,
    pub order: Vec<Scope>,
}

impl Lookup {
    /// From `place`, on the host of `local`.
    pub fn from(place: Place, local: &Local) -> Result<Self, Failure> {
        let order = place.order(&local.device.device_id)?;
        Ok(Self { place, order })
    }
}

fn usage(detail: impl Into<String>) -> Failure {
    Failure::new(1, "usage", detail)
}

fn untold(why: String) -> Failure {
    Failure::new(1, UNTOLD, why)
}

/// Which session this command is in, asked of `runtime`
/// (`RuntimeClient::reconnect`: an agent's command never replaces the
/// runtime it runs in). One that can't be asked is never "in no session".
pub async fn of_session(runtime: anyhow::Result<RuntimeClient>) -> Result<Caller, Failure> {
    let failed = |e: anyhow::Error| untold(format!("{e:#}"));
    let mut runtime = runtime.map_err(failed)?;
    crate::runtime::commands::caller(&mut runtime)
        .await
        .map_err(failed)
}

/// The lookup of a command told `told`: its session's when `caller` is in
/// one, else the folder `cwd`'s. `state` is the runtime's state
/// directory, where the repos documents are kept. Blocking.
pub fn of_command(
    caller: Caller,
    told: &Told,
    local: &Local,
    state: &Path,
    cwd: Option<&Path>,
) -> Result<Lookup, Failure> {
    if let Some(place) = caller.place {
        if *told != Told::default() {
            return Err(usage(
                "--repo, --group and --global are for a terminal outside any session; a session looks in its own scopes",
            ));
        }
        return match caller.untold {
            Some(why) => Err(untold(why)),
            None => Lookup::from(place, local),
        };
    }
    if told.global {
        return Ok(Lookup {
            place: Place::default(),
            order: vec![Scope::Global],
        });
    }
    let host_id = &local.device.device_id;
    let repo = match &told.repo {
        Some(raw) => crate::memory::repo::repo_key_of(raw)
            .ok_or_else(|| usage(format!("--repo {raw:?} isn't a remote or a repo key")))?,
        None => cwd
            .map(crate::memory::repo::detect_repo)
            .transpose()
            // Not [`UNTOLD`]: an unlock wouldn't tell it, so nothing asks again.
            .map_err(|why| Failure::unavailable(format!("{why:#}")))?
            .flatten()
            .map(|repo| repo.key)
            .unwrap_or_default(),
    };
    let documents = crate::runtime::group_documents::kept_documents(state, &local.list, host_id);
    let groups = Groups {
        list: Some(&local.list),
        repos: &documents,
        host_id,
    };
    let named = match &told.group {
        Some(address) => Some(groups.named(address).map(|p| p.id.clone()).ok_or_else(|| {
            Failure::new(3, "no_group", format!("this host is in no group {address}"))
        })?),
        None => None,
    };
    let mut place = groups.place(&repo, None).map_err(untold)?;
    if named.is_some() {
        place.group = named;
    }
    Lookup::from(place, local)
}

/// How the scopes of a lookup are written for its reader.
pub struct Words<'a> {
    pub list: &'a Membership,
    pub host_id: &'a str,
    pub place: &'a Place,
    /// How this host shows repos, by their keys.
    pub labels: BTreeMap<String, String>,
}

impl Words<'_> {
    pub fn scope(&self, scope: &Scope) -> String {
        match scope {
            Scope::Global => "every host".into(),
            Scope::Host(id) if id == self.host_id => "this host".into(),
            Scope::Host(id) => format!("host {id}"),
            Scope::Group(id) => self.group(id),
            Scope::Repo(key) if self.place.repo.as_ref() == Some(key) => "this repo".into(),
            Scope::Repo(key) => format!("repo {}", self.labels.get(key).unwrap_or(key)),
        }
    }

    /// Group `id` by its address (its id when it isn't live).
    pub fn group(&self, id: &str) -> String {
        let address = self.list.group(id).map(|p| p.address.as_str());
        format!("group {}", address.unwrap_or(id))
    }

    pub fn scopes(&self, scopes: &[Scope]) -> String {
        match scopes {
            [] => "no host yet".into(),
            scopes => {
                let words: Vec<String> = scopes.iter().map(|s| self.scope(s)).collect();
                words.join(", ")
            }
        }
    }
}
