//! Which project a session belongs to (`atem_client::session_project`;
//! designs/projects.md §4), as an app shows it before a launch: the same
//! functions the host judges with. Nothing is fetched: the caller passes the
//! list's live projects and the repos documents it accepted.
use atem_client::project_repos::ReposDocument;
use atem_client::session_project as core;

use crate::error::Result;
use crate::host_actions::{project_info, project_of};
use crate::types::ProjectInfo;

/// The projects among `projects` (`MembershipLog::projects`) that match a
/// session on `host_id` whose workspace has `repo_key` (a workspace's
/// `project`): the host in `hosts` and the key in the project's repos, by
/// the accepted `documents` (their exact bytes, any order; a project whose
/// document isn't among them has no repos). None without a repo key.
/// Several: a launch there names one (`host_launch`'s `project_id`).
///
/// A document that doesn't read is `Repos`; a `repos_hash` that isn't 64
/// lowercase hex `Membership` `bad_project`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn matching_projects(
    projects: Vec<ProjectInfo>,
    documents: Vec<Vec<u8>>,
    host_id: String,
    repo_key: Option<String>,
) -> Result<Vec<ProjectInfo>> {
    let projects = projects
        .into_iter()
        .map(project_of)
        .collect::<Result<Vec<_>>>()?;
    let repos = documents
        .iter()
        .map(|bytes| Ok(ReposDocument::read(bytes)?))
        .collect::<Result<core::ProjectRepos>>()?;
    Ok(
        core::matching_projects(&projects, &repos, &host_id, repo_key.as_deref())
            .into_iter()
            .map(project_info)
            .collect(),
    )
}

/// The session's project among its `matches` (`matching_projects`): the one
/// match; among several, the one its launch `named` (a project's id) while
/// it is among them; else none.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn session_project(
    matches: Vec<ProjectInfo>,
    named: Option<String>,
) -> Result<Option<ProjectInfo>> {
    let matches = matches
        .into_iter()
        .map(project_of)
        .collect::<Result<Vec<_>>>()?;
    let matches: Vec<_> = matches.iter().collect();
    Ok(core::session_project(&matches, named.as_deref()).map(project_info))
}
