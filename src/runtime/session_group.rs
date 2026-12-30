//! Which group a session belongs to (designs/groups.md §4), and what
//! each session's launch recorded for it: its workspace's repo key and the
//! group it named.
use std::collections::BTreeMap;
use std::sync::Arc;

use atem_client::membership::Membership;
use atem_client::membership::groups::Group;
use atem_client::repo::is_repo_key;
use atem_client::session_group::{GroupRepos, launch_group, matching_groups, session_group};

use serde::{Deserialize, Serialize};

/// Where a command or a session is: what its credentials
/// (designs/credentials.md "Lookup") and what it saves
/// (memory-and-vault-scopes.md "Adding") get their scopes from.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Place {
    /// Its session; none outside any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// The repo key, when this host is in a live group that holds the
    /// repo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    /// The group's id, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
}

/// Which session a command is in, as the runtime says.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Caller {
    /// Its session's place; none in no session. With `untold`, the session
    /// alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<Place>,
    /// Why the session's repo and group can't be told yet.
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

/// What the host judges a group by: its committed device list (none: no
/// group) and the repos documents it accepted. The shared core's rule
/// (`atem_client::session_group`), judged at each use.
#[derive(Clone, Copy)]
pub struct Groups<'a> {
    pub list: Option<&'a Membership>,
    pub repos: &'a GroupRepos,
    pub host_id: &'a str,
}

impl<'a> Groups<'a> {
    /// The live groups a session in a workspace with `repo_key` (`""`:
    /// none) matches.
    pub fn matching(&self, repo_key: &str) -> Vec<&'a Group> {
        let live = self.list.into_iter().flat_map(Membership::groups);
        matching_groups(
            live,
            self.repos,
            self.host_id,
            Some(repo_key).filter(|key| !key.is_empty()),
        )
    }

    /// The live group of this host with `address`.
    pub fn named(&self, address: &str) -> Option<&'a Group> {
        self.list?
            .group_by_address(address)
            .filter(|group| group.hosts.iter().any(|host| host == self.host_id))
    }

    /// The id of the group a session there belongs to, its launch having
    /// named `named`.
    pub fn of(&self, repo_key: &str, named: Option<&str>) -> Option<String> {
        session_group(&self.matching(repo_key), named).map(|group| group.id.clone())
    }

    /// A group `in_scope` a session there may belong to once a document
    /// this host lacks is read: a live group of this host whose entry
    /// names a document that isn't held, which would be the session's if it
    /// had `repo_key` (nothing matches now, or the launch named it). Its
    /// group can't be told yet, so work it decides waits
    /// (designs/groups.md §4) and isn't out of scope, and a credential
    /// lookup is refused ([`Groups::place`]). None for what no document
    /// holds: no repo key, or a folder's.
    pub fn untold(
        &self,
        repo_key: &str,
        named: Option<&str>,
        in_scope: impl Fn(&str) -> bool,
    ) -> Option<&'a Group> {
        if !is_repo_key(repo_key) {
            return None;
        }
        let matched = !self.matching(repo_key).is_empty();
        self.list
            .into_iter()
            .flat_map(|list| list.host_groups(self.host_id))
            .find(|group| {
                group.repos_hash.is_some()
                    && self.repos.of(group).is_none()
                    && (!matched || named == Some(group.id.as_str()))
                    && in_scope(&group.id)
            })
    }

    /// Where a command or a session there is: the repo, when a live group
    /// of this host holds it, and the group. Refused while the group is [`Groups::untold`].
    pub fn place(&self, repo_key: &str, named: Option<&str>) -> Result<Place, String> {
        if let Some(group) = self.untold(repo_key, named, |_| true) {
            return Err(format!(
                "the repos of group {} aren't read on this host yet, so the group here can't be told; `atem status` says why",
                group.address
            ));
        }
        let matches = self.matching(repo_key);
        Ok(Place {
            session: None,
            repo: (!matches.is_empty()).then(|| repo_key.to_string()),
            group: session_group(&matches, named).map(|p| p.id.clone()),
        })
    }

    /// [`Groups::place`] of session `sid` whose workspace has `repo_key`
    /// (none: it couldn't be read).
    pub fn place_of(
        &self,
        sid: &str,
        repo_key: Option<&str>,
        named: Option<&str>,
    ) -> Result<Place, String> {
        let repo_key = repo_key.ok_or("the repo of the session's workspace couldn't be read")?;
        Ok(Place {
            session: Some(sid.into()),
            ..self.place(repo_key, named)?
        })
    }
}

/// The groups as they stand when a terminal's launch comes in, for its
/// check off the runtime's pass.
#[derive(Clone, Default)]
pub struct LocalGroups {
    pub list: Option<Membership>,
    pub repos: Arc<GroupRepos>,
    pub host_id: String,
}

impl LocalGroups {
    pub fn groups(&self) -> Groups<'_> {
        Groups {
            list: self.list.as_ref(),
            repos: &self.repos,
            host_id: &self.host_id,
        }
    }

    /// The id of the group a terminal's launch names by `address` (ASCII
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
                    .and_then(|list| list.group_by_address(address))
                    .map(|group| group.id.clone())
                    .ok_or_else(|| format!("no group {address} in the device list"))?,
            ),
            None => None,
        };
        let Some(repo_key) = repo_key() else {
            return match named {
                Some(_) => Err("the workspace's repo couldn't be read; try again".into()),
                None => Ok(None),
            };
        };
        let matches = self.groups().matching(&repo_key);
        match launch_group(&matches, named.as_deref()) {
            Ok(_) => Ok(named),
            Err(refused) if matches.is_empty() => Err(refused.into()),
            Err(refused) => {
                let addresses: Vec<String> = matches.iter().map(|p| p.address.clone()).collect();
                Err(format!(
                    "{refused} (atem agent launch --group <address>): {}",
                    addresses.join(", ")
                ))
            }
        }
    }
}

/// What a session's worker record says for its group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Recorded {
    /// Its workspace's repo key (`WorkerRecord::repo_key`); none when it
    /// couldn't be read (ruling R10).
    repo: Option<String>,
    /// The group its launch named (`WorkerRecord::group_id`).
    named: Option<String>,
}

/// The sessions' repo keys and named groups, as their worker records say.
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

    /// The group session `sid`'s launch named.
    pub fn named_of(&self, sid: &str) -> Option<&str> {
        self.sessions.get(sid)?.named.as_deref()
    }

    /// A session, its recorded repo key and the group its launch named.
    pub fn session(&mut self, sid: &str, repo: Option<String>, named: Option<String>) {
        self.sessions
            .insert(sid.to_string(), Recorded { repo, named });
    }

    pub fn forget(&mut self, sid: &str) {
        self.sessions.remove(sid);
    }
}
