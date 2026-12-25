//! Who holds which key (credentials.md "Scopes and keys"): two pure
//! functions over what a manager verified.
//!
//! | Scope | Its key is granted to |
//! |---|---|
//! | `global` | every current host |
//! | `host` | that host |
//! | `project` | the project's hosts |
//! | `repo` | the hosts of every live project that holds the repo |
//!
//! Every current host also holds the index grant. [`keys_called_for`]
//! gives, host by host, the scopes whose key a list calls for;
//! [`change_calls_for`] what one entry of the list calls for (it is called
//! once per entry, with the list before and after it): the scopes that get
//! a new key because a host that held it no longer does (it left a
//! project, the project or the repo left it, or it left the list), the
//! scopes deleted (a removed project's, a removed host's) and whether the
//! index key is rotated (a host left the list).
//!
//! The list's part both read is a [`ListView`]: its current hosts and its
//! live projects, each with its hosts and the repo keys it holds. The
//! caller fills it from the device list it verified and each live
//! project's repos document.
use super::index::Scope;
use super::statements::id_ok;
use super::{CredResult, Refusal};
use crate::membership::Membership;
use std::collections::{BTreeMap, BTreeSet};

/// A live project, as far as its credentials' keys go.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProject {
    /// The project's id (a lowercase UUID v4).
    pub project_id: String,
    /// Its hosts: current hosts of the list.
    pub hosts: Vec<String>,
    /// The repo keys it holds (`crate::repo::is_repo_key`).
    pub repos: Vec<String>,
}

/// The current hosts and the live projects of a verified device list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListView {
    hosts: BTreeSet<String>,
    /// By project id: its hosts and its repo scopes.
    projects: BTreeMap<String, (BTreeSet<String>, BTreeSet<Scope>)>,
}

impl ListView {
    /// Refused (`malformed`): a host id outside the device list's id rule
    /// or there twice; a project id that isn't a lowercase UUID v4 or
    /// there twice; a project's host that isn't a current host or there
    /// twice; a repo key outside its rule or there twice in its project.
    pub fn new(hosts: &[String], projects: &[LiveProject]) -> CredResult<ListView> {
        let mut view = ListView {
            hosts: BTreeSet::new(),
            projects: BTreeMap::new(),
        };
        for host in hosts {
            if !id_ok(host) || !view.hosts.insert(host.clone()) {
                return Err(Refusal::malformed(
                    "a current host's id is by the id rule, there once",
                ));
            }
        }
        for project in projects {
            let mut members = BTreeSet::new();
            for host in &project.hosts {
                if !view.hosts.contains(host) || !members.insert(host.clone()) {
                    return Err(Refusal::malformed(
                        "a project's hosts are current hosts, each once",
                    ));
                }
            }
            let mut repos = BTreeSet::new();
            for repo in &project.repos {
                let scope = Scope::repo(repo).ok();
                if !scope.is_some_and(|scope| repos.insert(scope)) {
                    return Err(Refusal::malformed(
                        "a project's repos are repo keys, each once",
                    ));
                }
            }
            if Scope::project(&project.project_id).is_err()
                || view
                    .projects
                    .insert(project.project_id.clone(), (members, repos))
                    .is_some()
            {
                return Err(Refusal::malformed(
                    "a live project's id is a lowercase UUID v4, there once",
                ));
            }
        }
        Ok(view)
    }

    /// The scopes whose key `host` is granted; none for a host that isn't
    /// current.
    fn reach(&self, host: &str) -> BTreeSet<Scope> {
        let mut scopes = BTreeSet::new();
        if !self.hosts.contains(host) {
            return scopes;
        }
        scopes.insert(Scope::Global);
        scopes.insert(Scope::Host(host.to_owned()));
        for (project_id, (hosts, repos)) in &self.projects {
            if hosts.contains(host) {
                scopes.insert(Scope::Project(project_id.clone()));
                scopes.extend(repos.iter().cloned());
            }
        }
        scopes
    }
}

/// The current hosts of `list` a key may go to (none: the index key), as a
/// commit's size counts its grants: a `host` scope's, that host; a
/// project's, the hosts its entry in the list names; the index key and
/// `global`'s, every current host. A repo's too: the list doesn't say
/// which projects hold a repo.
pub(super) fn may_be_granted<'a>(list: &'a Membership, scope: Option<&Scope>) -> Vec<&'a str> {
    match scope {
        Some(Scope::Host(host_id)) => {
            let host = list.host(host_id);
            host.iter().map(|host| host.host_id.as_str()).collect()
        }
        Some(Scope::Project(project_id)) => {
            let hosts = list.project(project_id).map(|project| &project.hosts);
            hosts.into_iter().flatten().map(String::as_str).collect()
        }
        None | Some(Scope::Global | Scope::Repo(_)) => {
            list.hosts().map(|host| host.host_id.as_str()).collect()
        }
    }
}

/// The keys one host holds: the index key, and these scopes' keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostKeys {
    pub host_id: String,
    pub scopes: Vec<Scope>,
}

/// The grants a list calls for: every current host, by id, with the
/// scopes among `scopes` (those the directory holds) whose key it is
/// granted, in order. Each of them also holds the index grant.
pub fn keys_called_for(view: &ListView, scopes: &[Scope]) -> Vec<HostKeys> {
    let held: BTreeSet<&Scope> = scopes.iter().collect();
    view.hosts
        .iter()
        .map(|host| HostKeys {
            host_id: host.clone(),
            scopes: view
                .reach(host)
                .into_iter()
                .filter(|scope| held.contains(scope))
                .collect(),
        })
        .collect()
}

/// What a change of the list calls for, among the scopes the directory
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyChanges {
    /// A host left the list: the index key is rotated
    /// ([`super::commit::Change::NewIndexKey`]).
    pub index_key: bool,
    /// The scopes that get a new key, in order: a host that held the key
    /// no longer does.
    pub new_keys: Vec<Scope>,
    /// The scopes deleted with their rows, in order: a removed project's
    /// and a removed host's own.
    pub deleted: Vec<Scope>,
}

/// What one entry of the device list calls for, among `scopes` (those the
/// directory holds): `before` is the list before that entry, `after` the
/// list after it.
///
/// **Called once per device-list entry.** A view carries host ids only,
/// so across several entries a host removed and added again (a revoked
/// host paired anew: the same id, new device keys) is in both views, and
/// what its `remove_host` calls for (its scope deleted, the index key and
/// every key it held rotated) would be missed.
///
/// The answer is the entry's, not a record of what was done: asked again
/// with the scopes the directory holds after a commit that only deleted
/// the removed host's, it still names every rotation.
pub fn change_calls_for(before: &ListView, after: &ListView, scopes: &[Scope]) -> KeyChanges {
    let held: BTreeSet<&Scope> = scopes.iter().collect();
    let deleted: BTreeSet<&Scope> = held
        .iter()
        .copied()
        .filter(|scope| match scope {
            Scope::Host(host) => before.hosts.contains(host) && !after.hosts.contains(host),
            Scope::Project(project) => {
                before.projects.contains_key(project) && !after.projects.contains_key(project)
            }
            _ => false,
        })
        .collect();
    let mut lost = BTreeSet::new();
    for host in &before.hosts {
        let still = after.reach(host);
        lost.extend(
            before
                .reach(host)
                .into_iter()
                .filter(|scope| !still.contains(scope)),
        );
    }
    KeyChanges {
        index_key: before.hosts.iter().any(|host| !after.hosts.contains(host)),
        new_keys: held
            .iter()
            .copied()
            .filter(|scope| lost.contains(scope) && !deleted.contains(scope))
            .cloned()
            .collect(),
        deleted: deleted.into_iter().cloned().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const P1: &str = "3f0c9a52-7d1e-4b8a-9c46-2e5d8f71a0b3";
    const P2: &str = "9b2e4c10-5a6f-4d3e-8c7b-1f0a2b3c4d5e";
    const REPO: &str = "github.com/agora-build/dialf";
    const OTHER: &str = "github.com/agora-build/atem";

    fn strings(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    fn project(id: &str, hosts: &[&str], repos: &[&str]) -> LiveProject {
        LiveProject {
            project_id: id.to_owned(),
            hosts: strings(hosts),
            repos: strings(repos),
        }
    }

    fn view(hosts: &[&str], projects: &[LiveProject]) -> ListView {
        ListView::new(&strings(hosts), projects).unwrap()
    }

    fn all_scopes() -> Vec<Scope> {
        vec![
            Scope::Global,
            Scope::host("host-a").unwrap(),
            Scope::host("host-b").unwrap(),
            Scope::project(P1).unwrap(),
            Scope::project(P2).unwrap(),
            Scope::repo(REPO).unwrap(),
            Scope::repo(OTHER).unwrap(),
        ]
    }

    /// A removal in two commits (the removed host's scope deleted with its
    /// entries of the list of names, then the rotation), stopped between
    /// them: asked again over the scopes that are left, the same entry
    /// still calls for the rotation.
    #[test]
    fn a_removal_stopped_after_its_first_commit_still_calls_for_the_rotation() {
        let before = view(
            &["host-a", "host-b"],
            &[project(P1, &["host-a", "host-b"], &[REPO])],
        );
        let after = view(&["host-a"], &[project(P1, &["host-a"], &[REPO])]);
        let first = change_calls_for(&before, &after, &all_scopes());
        let gone = Scope::host("host-b").unwrap();
        assert_eq!(first.deleted, vec![gone.clone()]);
        let left: Vec<Scope> = all_scopes().into_iter().filter(|s| *s != gone).collect();
        assert_eq!(
            change_calls_for(&before, &after, &left),
            KeyChanges {
                index_key: true,
                new_keys: vec![
                    Scope::Global,
                    Scope::project(P1).unwrap(),
                    Scope::repo(REPO).unwrap(),
                ],
                deleted: vec![],
            }
        );
        assert_eq!(first.new_keys.len(), 3);
    }

    #[test]
    fn a_host_holds_the_scopes_that_cover_it() {
        let v = view(
            &["host-a", "host-b", "host-c"],
            &[
                project(P1, &["host-a", "host-b"], &[REPO]),
                project(P2, &["host-b"], &[REPO, OTHER]),
            ],
        );
        let keys = keys_called_for(&v, &all_scopes());
        assert_eq!(
            keys[0].scopes,
            vec![
                Scope::Global,
                Scope::host("host-a").unwrap(),
                Scope::project(P1).unwrap(),
                Scope::repo(REPO).unwrap(),
            ]
        );
        assert_eq!(keys[1].scopes.len(), 6);
        // A host with no scope of its own in the directory holds none.
        assert_eq!(keys[2].scopes, vec![Scope::Global]);
    }

    #[test]
    fn a_change_gives_new_keys_where_a_host_lost_one() {
        let before = view(
            &["host-a", "host-b"],
            &[
                project(P1, &["host-a", "host-b"], &[REPO]),
                project(P2, &["host-b"], &[REPO, OTHER]),
            ],
        );
        // host-b leaves P1: it still reaches the repo through P2.
        let after = view(
            &["host-a", "host-b"],
            &[
                project(P1, &["host-a"], &[REPO]),
                project(P2, &["host-b"], &[REPO, OTHER]),
            ],
        );
        let calls = change_calls_for(&before, &after, &all_scopes());
        assert!(!calls.index_key);
        assert_eq!(calls.new_keys, vec![Scope::project(P1).unwrap()]);
        assert!(calls.deleted.is_empty());
        // host-b leaves the list.
        let after = view(
            &["host-a"],
            &[
                project(P1, &["host-a"], &[REPO]),
                project(P2, &[], &[REPO, OTHER]),
            ],
        );
        let calls = change_calls_for(&before, &after, &all_scopes());
        assert!(calls.index_key);
        assert_eq!(
            calls.new_keys,
            vec![
                Scope::Global,
                Scope::project(P1).unwrap(),
                Scope::project(P2).unwrap(),
                Scope::repo(OTHER).unwrap(),
                Scope::repo(REPO).unwrap(),
            ]
        );
        assert_eq!(calls.deleted, vec![Scope::host("host-b").unwrap()]);
        // P2 is removed: its scope goes, and the repo only it held gets a
        // new key.
        let after = view(
            &["host-a", "host-b"],
            &[project(P1, &["host-a", "host-b"], &[REPO])],
        );
        let calls = change_calls_for(&before, &after, &all_scopes());
        assert!(!calls.index_key);
        assert_eq!(calls.new_keys, vec![Scope::repo(OTHER).unwrap()]);
        assert_eq!(calls.deleted, vec![Scope::project(P2).unwrap()]);
    }

    #[test]
    fn a_removed_host_rotates_what_it_held_one_entry_at_a_time() {
        let with_b = view(
            &["host-a", "host-b"],
            &[
                project(P1, &["host-a", "host-b"], &[REPO]),
                project(P2, &["host-a"], &[OTHER]),
            ],
        );
        // One entry, `remove_host(host-b)`: its scope is deleted, the index
        // key is rotated and so is every key it held (global, P1's and the
        // repo P1 holds), not the ones it never held.
        let without_b = view(
            &["host-a"],
            &[
                project(P1, &["host-a"], &[REPO]),
                project(P2, &["host-a"], &[OTHER]),
            ],
        );
        let removed = change_calls_for(&with_b, &without_b, &all_scopes());
        assert!(removed.index_key);
        assert_eq!(
            removed.new_keys,
            vec![
                Scope::Global,
                Scope::project(P1).unwrap(),
                Scope::repo(REPO).unwrap(),
            ]
        );
        assert_eq!(removed.deleted, vec![Scope::host("host-b").unwrap()]);
        // The next entry, `add_host(host-b)` (the host paired again, in no
        // project yet), calls for no rotation.
        let again = view(
            &["host-a", "host-b"],
            &[
                project(P1, &["host-a"], &[REPO]),
                project(P2, &["host-a"], &[OTHER]),
            ],
        );
        let added = change_calls_for(&without_b, &again, &all_scopes());
        assert_eq!(
            added,
            KeyChanges {
                index_key: false,
                new_keys: vec![],
                deleted: vec![],
            }
        );
        // Why it is called once per entry: across both entries the host is
        // in both views, and the removal's rotation of the index key and of
        // global is not seen.
        let across = change_calls_for(&with_b, &again, &all_scopes());
        assert!(!across.index_key);
        assert!(!across.new_keys.contains(&Scope::Global));
        assert!(across.deleted.is_empty());
    }

    #[test]
    fn a_view_is_read_strictly() {
        let refused = |hosts: &[&str], projects: &[LiveProject]| {
            ListView::new(&strings(hosts), projects).unwrap_err().reason
        };
        assert_eq!(
            refused(&["host-a", "host-a"], &[]),
            "a current host's id is by the id rule, there once"
        );
        assert_eq!(
            refused(&["host a"], &[]),
            "a current host's id is by the id rule, there once"
        );
        assert_eq!(
            refused(&["host-a"], &[project(P1, &["host-b"], &[])]),
            "a project's hosts are current hosts, each once"
        );
        assert_eq!(
            refused(&["host-a"], &[project(P1, &[], &["GitHub.com/A/B"])]),
            "a project's repos are repo keys, each once"
        );
        assert_eq!(
            refused(&["host-a"], &[project("p1", &[], &[])]),
            "a live project's id is a lowercase UUID v4, there once"
        );
        assert_eq!(
            refused(&["host-a"], &[project(P1, &[], &[]), project(P1, &[], &[])]),
            "a live project's id is a lowercase UUID v4, there once"
        );
    }
}
