//! `workspace_browse` (designs/agent-workspaces.md §3, "Finding
//! workspaces"): one directory's subdirectories under a root, read when
//! asked, like a file picker's.
use super::{PathRefusal, Roots, project_key};
use atem_client::session::workspace::{
    BrowseEntry, MAX_BROWSE, RootPath, browse_name_ok, is_project_key, is_workspace_id,
};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// The subdirectories of `{root, path}` (checked as [`Roots::existing`]
/// checks it), the first [`MAX_BROWSE`] by name (by bytes), and whether
/// any were left out at that bound. Left out, whatever their place:
/// anything that isn't a directory, a symlink, a directory another user
/// owns, and one whose name a request couldn't name
/// ([`browse_name_ok`]: hidden, a control character, not UTF-8). Each
/// says whether it is a Git checkout (a `.git` directory or file in it)
/// with its project key ([`project_key`]: Git runs once per checkout
/// listed, so off the async pass), the workspace it is (`known`: a
/// directory → its workspace id) and whether an agent runs there (`live`:
/// the directories sessions run in).
pub fn browse(
    roots: &Roots,
    rp: &RootPath,
    known: &HashMap<PathBuf, String>,
    live: &HashSet<PathBuf>,
) -> Result<(Vec<BrowseEntry>, bool), PathRefusal> {
    let dir = roots.existing(rp)?;
    let read = std::fs::read_dir(&dir).map_err(|_| PathRefusal::NotFound)?;
    let mut names: Vec<String> = read
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            // `DirEntry::metadata` doesn't follow a symlink.
            let meta = entry.metadata().ok()?;
            (browse_name_ok(&name) && meta.file_type().is_dir() && roots.owner_ok(&meta))
                .then_some(name)
        })
        .collect();
    names.sort_unstable();
    let mut entries = Vec::with_capacity(names.len().min(MAX_BROWSE));
    let mut names = names.into_iter();
    for name in names.by_ref() {
        let child = dir.join(&name);
        let git = is_checkout(&child);
        let project = git.then(|| project_key(&child));
        // A key a reader would refuse (an `origin` of no form): left out.
        if project.as_deref().is_some_and(|p| !is_project_key(p)) {
            continue;
        }
        entries.push(BrowseEntry {
            workspace_id: known.get(&child).filter(|id| is_workspace_id(id)).cloned(),
            in_use: live.contains(&child),
            name,
            git,
            project,
        });
        if entries.len() == MAX_BROWSE {
            break;
        }
    }
    let more = names.next().is_some();
    Ok((entries, more))
}

/// A Git checkout: `.git` in it, a directory (a clone) or a file (a
/// worktree's), not a symlink.
fn is_checkout(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(".git"))
        .is_ok_and(|meta| meta.file_type().is_dir() || meta.file_type().is_file())
}
