//! Which project a session belongs to (designs/projects.md §4), and what
//! each session's launch recorded for it: its workspace's repo key and the
//! project it named.
use std::collections::BTreeMap;
use std::sync::Arc;

use atem_client::membership::Membership;
use atem_client::membership::projects::Project;
use atem_client::repo::is_repo_key;
use atem_client::session_project::{
    ProjectRepos, launch_project, matching_projects, session_project,
};

use serde::{Deserialize, Serialize};

/// Where a command or a session is: what its credentials
/// (designs/credentials.md "Lookup") and what it saves
/// (memory-and-vault-scopes.md "Adding") get their scopes from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// Its session; none outside any.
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
    /// What the owner denied the session (designs/credentials.md
    /// "Requests"): a lookup of it is refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied: Vec<String>,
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
            denied: Vec::new(),
        }
    }
}

/// What the host judges a project by: its committed device list (none: no
/// project) and the repos documents it accepted. The shared core's rule
/// (`atem_client::session_project`), judged at each use.
#[derive(Clone, Copy)]
pub struct Projects<'a> {
    pub list: Option<&'a Membership>,
    pub repos: &'a ProjectRepos,
    pub host_id: &'a str,
}

impl<'a> Projects<'a> {
    /// The live projects a session in a workspace with `repo_key` (`""`:
    /// none) matches.
    pub fn matching(&self, repo_key: &str) -> Vec<&'a Project> {
        let live = self.list.into_iter().flat_map(Membership::projects);
        matching_projects(
            live,
            self.repos,
            self.host_id,
            Some(repo_key).filter(|key| !key.is_empty()),
        )
    }

    /// The live project of this host with `address`.
    pub fn named(&self, address: &str) -> Option<&'a Project> {
        self.list?
            .project_by_address(address)
            .filter(|project| project.hosts.iter().any(|host| host == self.host_id))
    }

    /// The id of the project a session there belongs to, its launch having
    /// named `named`.
    pub fn of(&self, repo_key: &str, named: Option<&str>) -> Option<String> {
        session_project(&self.matching(repo_key), named).map(|project| project.id.clone())
    }

    /// A project `in_scope` a session there may belong to once a document
    /// this host lacks is read: a live project of this host whose entry
    /// names a document that isn't held, which would be the session's if it
    /// had `repo_key` (nothing matches now, or the launch named it). Its
    /// project can't be told yet, so work it decides waits
    /// (designs/projects.md §4) and isn't out of scope, and a credential
    /// lookup is refused ([`Projects::place`]). None for what no document
    /// holds: no repo key, or a folder's.
    pub fn untold(
        &self,
        repo_key: &str,
        named: Option<&str>,
        in_scope: impl Fn(&str) -> bool,
    ) -> Option<&'a Project> {
        if !is_repo_key(repo_key) {
            return None;
        }
        let matched = !self.matching(repo_key).is_empty();
        self.list
            .into_iter()
            .flat_map(|list| list.host_projects(self.host_id))
            .find(|project| {
                project.repos_hash.is_some()
                    && self.repos.of(project).is_none()
                    && (!matched || named == Some(project.id.as_str()))
                    && in_scope(&project.id)
            })
    }

    /// Where a command or a session there is: the repo, when a live project
    /// of this host holds it, and the project. Refused while the project is [`Projects::untold`].
    pub fn place(&self, repo_key: &str, named: Option<&str>) -> Result<Place, String> {
        if let Some(project) = self.untold(repo_key, named, |_| true) {
            return Err(format!(
                "the repos of project {} aren't read on this host yet, so the project here can't be told; `atem status` says why",
                project.address
            ));
        }
        let matches = self.matching(repo_key);
        Ok(Place {
            session: None,
            repo: (!matches.is_empty()).then(|| repo_key.to_string()),
            project: session_project(&matches, named).map(|p| p.id.clone()),
        })
    }
}

/// The projects as they stand when a terminal's launch comes in, for its
/// check off the runtime's pass.
#[derive(Clone, Default)]
pub struct LocalProjects {
    pub list: Option<Membership>,
    pub repos: Arc<ProjectRepos>,
    pub host_id: String,
}

impl LocalProjects {
    /// The id of the project a terminal's launch names by `address` (ASCII
    /// case ignored), its workspace's repo key read with `repo_key`; or why
    /// it is refused, with the addresses to choose from.
    pub fn launch(
        &self,
        repo_key: impl FnOnce() -> Option<String>,
        address: Option<&str>,
    ) -> Result<Option<String>, String> {
        let named = match address {
            Some(address) => Some(
                self.list
                    .as_ref()
                    .and_then(|list| list.project_by_address(address))
                    .map(|project| project.id.clone())
                    .ok_or_else(|| format!("no project {address} in the device list"))?,
            ),
            None => None,
        };
        let Some(repo_key) = repo_key() else {
            return match named {
                Some(_) => Err("the workspace's repo couldn't be read; try again".into()),
                None => Ok(None),
            };
        };
        let projects = Projects {
            list: self.list.as_ref(),
            repos: &self.repos,
            host_id: &self.host_id,
        };
        let matches = projects.matching(&repo_key);
        match launch_project(&matches, named.as_deref()) {
            Ok(_) => Ok(named),
            Err(refused) if matches.is_empty() => Err(refused.into()),
            Err(refused) => {
                let addresses: Vec<String> = matches.iter().map(|p| p.address.clone()).collect();
                Err(format!(
                    "{refused} (atem agent launch --project <address>): {}",
                    addresses.join(", ")
                ))
            }
        }
    }
}

/// What a session's worker record says for its project.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Recorded {
    /// Its workspace's repo key (`WorkerRecord::project_key`); none when it
    /// couldn't be read (ruling R10).
    repo: Option<String>,
    /// The project its launch named (`WorkerRecord::project_id`).
    named: Option<String>,
}

/// The sessions' repo keys and named projects, as their worker records say.
#[derive(Default)]
pub struct SessionRepos {
    sessions: BTreeMap<String, Recorded>,
}

impl SessionRepos {
    pub fn key_of(&self, sid: &str) -> Option<&str> {
        self.sessions.get(sid)?.repo.as_deref()
    }

    /// A session's repo key as its record says: `Some(Some(key))`;
    /// `Some(None)` for one recorded with none; `None` while it isn't
    /// known (its record not read yet).
    pub fn repo_of(&self, sid: &str) -> Option<Option<&str>> {
        self.sessions.get(sid).map(|r| r.repo.as_deref())
    }

    /// The project session `sid`'s launch named.
    pub fn named_of(&self, sid: &str) -> Option<&str> {
        self.sessions.get(sid)?.named.as_deref()
    }

    /// A session, its recorded repo key and the project its launch named.
    pub fn session(&mut self, sid: &str, repo: Option<String>, named: Option<String>) {
        self.sessions
            .insert(sid.to_string(), Recorded { repo, named });
    }

    pub fn forget(&mut self, sid: &str) {
        self.sessions.remove(sid);
    }
}
