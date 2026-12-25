//! Which project a session belongs to (designs/projects.md §4): one, or
//! none. One definition for the host, which decides, and for an app, which
//! shows the choices.
//!
//! - [`ProjectRepos`]: the repos documents accepted
//!   ([`crate::project_repos::accept`]), by the digest a signed entry names;
//! - [`matching_projects`]: the live projects that match a session (this
//!   host in `hosts`, the repo key of its workspace in the repos);
//! - [`session_project`]: the session's project from those and the project
//!   its launch named;
//! - [`launch_project`]: the same for a launch, with its two refusals.
//!
//! Pure functions over the list's project state and the documents held:
//! nothing is fetched or kept, so a caller judges again at each use.
use std::collections::BTreeMap;

use crate::membership::projects::Project;
use crate::project_repos::ReposDocument;
use crate::session::host_work::{NAME_A_PROJECT, NOT_IN_THAT_PROJECT};

/// The accepted repos documents, by digest (the entries' `repos_hash`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProjectRepos {
    by_digest: BTreeMap<[u8; 32], ReposDocument>,
}

impl ProjectRepos {
    /// Holds an accepted document.
    pub fn insert(&mut self, document: ReposDocument) {
        self.by_digest.insert(document.repos_hash().0, document);
    }

    /// Keeps only the documents `projects` name.
    pub fn retain_named<'a>(&mut self, projects: impl IntoIterator<Item = &'a Project>) {
        let named: Vec<[u8; 32]> = projects
            .into_iter()
            .filter_map(|p| p.repos_hash.map(|h| h.0))
            .collect();
        self.by_digest.retain(|digest, _| named.contains(digest));
    }

    /// `project`'s document: the one its entry's `repos_hash` names, if it
    /// is held and is that project's.
    pub fn of(&self, project: &Project) -> Option<&ReposDocument> {
        self.by_digest
            .get(&project.repos_hash?.0)
            .filter(|document| document.project_id() == project.id)
    }
}

impl FromIterator<ReposDocument> for ProjectRepos {
    fn from_iter<T: IntoIterator<Item = ReposDocument>>(documents: T) -> Self {
        let mut held = Self::default();
        for document in documents {
            held.insert(document);
        }
        held
    }
}

/// The projects among `projects` (a list's live ones) that match a session
/// on `host_id` whose workspace has `repo_key`: the host in `hosts` and the
/// key in the project's repos. None without a repo key.
pub fn matching_projects<'a>(
    projects: impl IntoIterator<Item = &'a Project>,
    repos: &ProjectRepos,
    host_id: &str,
    repo_key: Option<&str>,
) -> Vec<&'a Project> {
    let Some(repo_key) = repo_key else {
        return Vec::new();
    };
    projects
        .into_iter()
        .filter(|project| {
            project.hosts.iter().any(|h| h == host_id)
                && repos
                    .of(project)
                    // A document's repos are sorted by bytes.
                    .is_some_and(|d| {
                        d.repos()
                            .binary_search_by(|r| r.as_str().cmp(repo_key))
                            .is_ok()
                    })
        })
        .collect()
}

/// The session's project: the one match; among several, the one its launch
/// `named` while it still matches; else none.
pub fn session_project<'a>(matches: &[&'a Project], named: Option<&str>) -> Option<&'a Project> {
    match matches {
        [one] => Some(one),
        _ => matches
            .iter()
            .find(|project| Some(project.id.as_str()) == named)
            .copied(),
    }
}

/// The project a launch naming `named` (a project's id) would give its
/// session, or why it is refused (`forbidden`): [`NOT_IN_THAT_PROJECT`] when
/// the named one doesn't match, [`NAME_A_PROJECT`] when several match and
/// none is named.
pub fn launch_project<'a>(
    matches: &[&'a Project],
    named: Option<&str>,
) -> Result<Option<&'a Project>, &'static str> {
    match named {
        Some(id) if !matches.iter().any(|project| project.id == id) => Err(NOT_IN_THAT_PROJECT),
        None if matches.len() > 1 => Err(NAME_A_PROJECT),
        _ => Ok(session_project(matches, named)),
    }
}
