//! Where a credential is looked up from, and the scopes that gives
//! (designs/credentials.md "Lookup"): the one function every read uses
//! ([`Place::order`]), for `atem cred` ([`of_command`]) and for the
//! `credentials` launch mode (`HostBridge::credential_place`).
//!
//! The runtime says which session a command is in, by the caller's verified
//! process ancestry, and that session's place ([`Caller`]). Outside one it
//! is the current folder's, judged by the same rule
//! (`runtime::session_project`) on the pinned device list and the repos
//! documents the runtime keeps. A place that can't be told yet is refused
//! ([`UNTOLD`]), never guessed; so is every place when the runtime can't
//! say whether the command is in a session.
use std::path::Path;

use atem_client::credentials::Scope;
use atem_client::membership::Membership;
use atem_client::repo::repo_key_of_remote;
use serde::{Deserialize, Serialize};

use super::cmd::Local;
use super::read::Failure;
use crate::runtime::client::RuntimeClient;
use crate::runtime::session_project::Projects;

/// `Failure.code`: which session, repo or project a lookup is from can't be
/// told yet (exit 1).
pub const UNTOLD: &str = "place_untold";

/// Where a lookup is made from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// The session it is for; none outside any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The repo key, when this host is in a live project that holds the
    /// repo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// The project's id, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
}

impl Place {
    /// The scopes of a lookup from here on host `host_id`, in order: the
    /// repo's, the project's, this host's, then `global`.
    pub fn order(&self, host_id: &str) -> Result<Vec<Scope>, Failure> {
        Scope::read_order(self.repo.as_deref(), self.project.as_deref(), Some(host_id))
            .map_err(Failure::refusal)
    }
}

/// Which session a command is in, as the runtime says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    /// Its session's place; none in no session. With `untold`, the session
    /// alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<Place>,
    /// Why the session's repo and project can't be told yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untold: Option<String>,
}

impl Caller {
    /// In session `sid`, whose place is `place`, or why that can't be told.
    pub fn in_session(sid: &str, place: Result<Place, String>) -> Self {
        let (place, untold) = match place {
            Ok(place) => (place, None),
            Err(why) => (Place::default(), Some(why)),
        };
        Self {
            place: Some(Place {
                session: Some(sid.into()),
                ..place
            }),
            untold,
        }
    }
}

/// The scopes a command outside any session is told to look in.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Told {
    /// `--repo <remote>`: in place of the current folder's repo.
    pub repo: Option<String>,
    /// `--project <address>`: in place of the folder's project.
    pub project: Option<String>,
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
                "--repo, --project and --global are for a terminal outside any session; a session looks in its own scopes",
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
        Some(raw) => repo_key(raw)
            .ok_or_else(|| usage(format!("--repo {raw:?} isn't a remote or a repo key")))?,
        None => cwd
            .and_then(crate::memory::project::detect_repo)
            .map(|repo| repo.key)
            .unwrap_or_default(),
    };
    let named = match &told.project {
        Some(address) => Some(
            local
                .list
                .project_by_address(address)
                .filter(|p| p.hosts.iter().any(|h| h == host_id))
                .map(|p| p.id.clone())
                .ok_or_else(|| {
                    Failure::new(
                        3,
                        "no_project",
                        format!("this host is in no project {address}"),
                    )
                })?,
        ),
        None => None,
    };
    let documents = crate::runtime::project_documents::kept_documents(state, &local.list, host_id);
    let projects = Projects {
        list: Some(&local.list),
        repos: &documents,
        host_id,
    };
    let mut place = projects.place(&repo, None).map_err(untold)?;
    if named.is_some() {
        place.project = named;
    }
    Lookup::from(place, local)
}

/// The repo key a remote or a repo key names.
fn repo_key(raw: &str) -> Option<String> {
    repo_key_of_remote(raw).or_else(|| repo_key_of_remote(&format!("https://{raw}")))
}

/// How the scopes of a lookup are written for its reader.
pub struct Words<'a> {
    pub list: &'a Membership,
    pub host_id: &'a str,
    pub place: &'a Place,
}

impl Words<'_> {
    pub fn scope(&self, scope: &Scope) -> String {
        match scope {
            Scope::Global => "every host".into(),
            Scope::Host(id) if id == self.host_id => "this host".into(),
            Scope::Host(id) => format!("host {id}"),
            Scope::Project(id) => self.project(id),
            Scope::Repo(key) if self.place.repo.as_ref() == Some(key) => "this repo".into(),
            Scope::Repo(key) => format!("repo {key}"),
        }
    }

    /// Project `id` by its address (its id when it isn't live).
    pub fn project(&self, id: &str) -> String {
        let address = self.list.project(id).map(|p| p.address.as_str());
        format!("project {}", address.unwrap_or(id))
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
