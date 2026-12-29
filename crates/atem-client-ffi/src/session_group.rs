//! Which group a session belongs to (`atem_client::session_group`;
//! designs/groups.md §4), as an app shows it before a launch: the same
//! functions the host judges with. Nothing is fetched: the caller passes the
//! list's live groups and the repos documents it accepted.
use atem_client::group_repos::ReposDocument;
use atem_client::session_group as core;

use crate::error::Result;
use crate::host_actions::{group_info, group_of};
use crate::types::GroupInfo;

/// The groups among `groups` (`MembershipLog::groups`) that match a
/// session on `host_id` whose workspace has `repo_key` (the key of its
/// `repo`, `repo_key_of_remote("https://" + repo)`): the host in `hosts` and the key in the group's repos, by
/// the accepted `documents` (their exact bytes, any order; a group whose
/// document isn't among them has no repos). None without a repo key.
/// Several: a launch there names one (`host_launch`'s `group_id`).
///
/// A document that doesn't read is `Repos`; a `repos_hash` that isn't 64
/// lowercase hex `Membership` `bad_group`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn matching_groups(
    groups: Vec<GroupInfo>,
    documents: Vec<Vec<u8>>,
    host_id: String,
    repo_key: Option<String>,
) -> Result<Vec<GroupInfo>> {
    let groups = groups
        .into_iter()
        .map(group_of)
        .collect::<Result<Vec<_>>>()?;
    let repos = documents
        .iter()
        .map(|bytes| Ok(ReposDocument::read(bytes)?))
        .collect::<Result<core::GroupRepos>>()?;
    Ok(
        core::matching_groups(&groups, &repos, &host_id, repo_key.as_deref())
            .into_iter()
            .map(group_info)
            .collect(),
    )
}

/// The session's group among its `matches` (`matching_groups`): the one
/// match; among several, the one its launch `named` (a group's id) while
/// it is among them; else none.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn session_group(matches: Vec<GroupInfo>, named: Option<String>) -> Result<Option<GroupInfo>> {
    let matches = matches
        .into_iter()
        .map(group_of)
        .collect::<Result<Vec<_>>>()?;
    let matches: Vec<_> = matches.iter().collect();
    Ok(core::session_group(&matches, named.as_deref()).map(group_info))
}
