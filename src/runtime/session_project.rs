//! Which project a session belongs to (designs/projects.md §4), and what
//! each session's launch recorded for it: its workspace's repo key and the
//! project it named.
use std::collections::BTreeMap;
use std::sync::Arc;

use atem_client::membership::Membership;
use atem_client::membership::projects::Project;
use atem_client::session_project::{
    ProjectRepos, launch_project, matching_projects, session_project,
};

use crate::creds::place::Place;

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

    /// The id of the project a session there belongs to, its launch having
    /// named `named`.
    pub fn of(&self, repo_key: &str, named: Option<&str>) -> Option<String> {
        session_project(&self.matching(repo_key), named).map(|project| project.id.clone())
    }

    /// Whether a session there may belong to a project `in_scope` once a
    /// document this host lacks is read: a live project of this host whose
    /// entry names a document that isn't held, which would be the session's
    /// if it had `repo_key` (nothing matches now, or the launch named it).
    /// Its project can't be told yet, so work it decides waits
    /// (designs/projects.md §4) and isn't out of scope.
    pub fn untold(
        &self,
        repo_key: &str,
        named: Option<&str>,
        in_scope: impl Fn(&str) -> bool,
    ) -> bool {
        if repo_key.is_empty() {
            return false;
        }
        let matched = !self.matching(repo_key).is_empty();
        self.list
            .into_iter()
            .flat_map(|list| list.host_projects(self.host_id))
            .any(|project| {
                project.repos_hash.is_some()
                    && self.repos.of(project).is_none()
                    && (!matched || named == Some(project.id.as_str()))
                    && in_scope(&project.id)
            })
    }

    /// Where a credential is looked up from there (designs/credentials.md
    /// "Lookup"): the repo, when a live project of this host holds it, and
    /// the project. Refused while a live project of this host names a
    /// document that isn't held and that could change either: a lookup
    /// never uses a scope that may not be the session's.
    pub fn place(&self, repo_key: &str, named: Option<&str>) -> Result<Place, String> {
        if !atem_client::repo::is_repo_key(repo_key) {
            return Ok(Place::default());
        }
        let matches = self.matching(repo_key);
        let named_here = matches.iter().any(|p| Some(p.id.as_str()) == named);
        let unread = self
            .list
            .into_iter()
            .flat_map(|list| list.host_projects(self.host_id))
            .filter(|p| p.repos_hash.is_some() && self.repos.of(p).is_none())
            .find(|p| matches.len() < 2 || named == Some(p.id.as_str()));
        if !named_here && let Some(project) = unread {
            return Err(format!(
                "the repos of project {} aren't read on this host yet, so the project here can't be told; `atem status` says why",
                project.address
            ));
        }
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
