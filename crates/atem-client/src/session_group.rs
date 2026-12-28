//! Which group a session belongs to (designs/groups.md §4): one, or
//! none. One definition for the host, which decides, and for an app, which
//! shows the choices.
//!
//! - [`GroupRepos`]: the repos documents accepted
//!   ([`crate::group_repos::accept`]), by the digest a signed entry names;
//! - [`matching_groups`]: the live groups that match a session (this
//!   host in `hosts`, the repo key of its workspace in the repos);
//! - [`session_group`]: the session's group from those and the group
//!   its launch named;
//! - [`launch_group`]: the same for a launch, with its two refusals.
//!
//! Pure functions over the list's group state and the documents held:
//! nothing is fetched or kept, so a caller judges again at each use.
use std::collections::BTreeMap;

use crate::group_repos::ReposDocument;
use crate::membership::groups::Group;
use crate::session::host_work::{NAME_A_GROUP, NOT_IN_THAT_GROUP};

/// The accepted repos documents, by digest (the entries' `repos_hash`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupRepos {
    by_digest: BTreeMap<[u8; 32], ReposDocument>,
}

impl GroupRepos {
    /// Holds an accepted document.
    pub fn insert(&mut self, document: ReposDocument) {
        self.by_digest.insert(document.repos_hash().0, document);
    }

    /// `group`'s document: the one its entry's `repos_hash` names, if it
    /// is held and is that group's.
    pub fn of(&self, group: &Group) -> Option<&ReposDocument> {
        self.by_digest
            .get(&group.repos_hash?.0)
            .filter(|document| document.group_id() == group.id)
    }
}

impl FromIterator<ReposDocument> for GroupRepos {
    fn from_iter<T: IntoIterator<Item = ReposDocument>>(documents: T) -> Self {
        let mut held = Self::default();
        for document in documents {
            held.insert(document);
        }
        held
    }
}

/// The groups among `groups` (a list's live ones) that match a session
/// on `host_id` whose workspace has `repo_key`: the host in `hosts` and the
/// key in the group's repos. None without a repo key.
pub fn matching_groups<'a>(
    groups: impl IntoIterator<Item = &'a Group>,
    repos: &GroupRepos,
    host_id: &str,
    repo_key: Option<&str>,
) -> Vec<&'a Group> {
    let Some(repo_key) = repo_key else {
        return Vec::new();
    };
    groups
        .into_iter()
        .filter(|group| {
            group.hosts.iter().any(|h| h == host_id)
                && repos
                    .of(group)
                    // A document's repos are sorted by bytes.
                    .is_some_and(|d| {
                        d.repos()
                            .binary_search_by(|r| r.as_str().cmp(repo_key))
                            .is_ok()
                    })
        })
        .collect()
}

/// The session's group: the one match; among several, the one its launch
/// `named` while it still matches; else none.
pub fn session_group<'a>(matches: &[&'a Group], named: Option<&str>) -> Option<&'a Group> {
    match matches {
        [one] => Some(one),
        _ => matches
            .iter()
            .find(|group| Some(group.id.as_str()) == named)
            .copied(),
    }
}

/// The group a launch naming `named` (a group's id) would give its
/// session, or why it is refused (`forbidden`): [`NOT_IN_THAT_GROUP`] when
/// the named one doesn't match, [`NAME_A_GROUP`] when several match and
/// none is named.
pub fn launch_group<'a>(
    matches: &[&'a Group],
    named: Option<&str>,
) -> Result<Option<&'a Group>, &'static str> {
    match named {
        Some(id) if !matches.iter().any(|group| group.id == id) => Err(NOT_IN_THAT_GROUP),
        None if matches.len() > 1 => Err(NAME_A_GROUP),
        _ => Ok(session_group(matches, named)),
    }
}
