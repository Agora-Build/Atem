//! `workspace_browse` (designs/agent-workspaces.md §3, "Finding
//! workspaces"): one directory's subdirectories under a root, read when
//! asked, like a file picker's ([`scan`]). Blocking (the disk, and Git once
//! per checkout listed, bounded): callers run it off the async pass, in
//! `spawn_blocking`. Git is bounded, the disk isn't: a directory on a hung
//! mount (NFS, FUSE) can block a browse in `readdir` or `lstat`, so the
//! caller bounds how many browses run at once and gives up on one past its
//! deadline, answering `busy` (`workspace_requests.rs`, the job budget of
//! `workspace_launch.rs`).
use super::{DirId, Own, PathRefusal, Roots, io_refusal, project_key_until};
#[cfg(test)]
use atem_client::session::workspace::{BrowseEntry, MAX_BROWSE, is_workspace_id};
use atem_client::session::workspace::{RootPath, browse_name_ok};
use std::cmp::Ordering as Order;
use std::collections::BinaryHeap;
use std::collections::HashMap;
#[cfg(test)]
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How a browse bounds its Git: each call, the whole browse's (after which
/// the checkouts left get their folder name's key), and how many run at
/// once.
#[derive(Clone, Copy, Debug)]
pub(super) struct Limits {
    pub per_call: Duration,
    pub overall: Duration,
    pub workers: usize,
}

pub(super) const LIMITS: Limits = Limits {
    per_call: Duration::from_secs(2),
    overall: Duration::from_secs(10),
    workers: 8,
};

/// One subdirectory a [`scan`] found: its name, its identity, its project
/// key when it is a Git checkout (what a browse shows), and the project key
/// a launch there takes (`key`: a checkout's own; else the browsed
/// directory's when that is in a Git work tree; else `local:<name>`), what
/// a scoped caller's scope is compared with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subdir {
    pub name: String,
    pub id: DirId,
    pub project: Option<String>,
    pub key: String,
}

/// A directory's subdirectories as [`scan`] read them: the directory's own
/// identity, the first subdirectories by name, and whether there are more.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    pub id: DirId,
    pub subdirs: Vec<Subdir>,
    pub more: bool,
}

/// The subdirectories of `{root, path}` (checked as [`Roots::existing`]
/// checks it), the first `limit` by name (by bytes), and whether there are
/// more. Left out, wherever they'd sort: anything that isn't a directory,
/// a symlink, a directory a request there would be refused (another
/// user's, or writable by others and not sticky), and one whose name a
/// request couldn't name ([`browse_name_ok`]: hidden, a control character,
/// not UTF-8). Each Git checkout (a `.git` directory or file in it) with
/// its project key (Git bounded: 2 s a call, 8 at once, 10 s in all, then
/// the folder name's key); every subdirectory with the key a launch there
/// takes ([`Subdir::key`]). `workspace_browse` marks the workspaces and the
/// directories agents run in from the identities, when it answers.
pub fn scan(roots: &Roots, rp: &RootPath, limit: usize) -> Result<Scan, PathRefusal> {
    scan_limited(roots, rp, limit, LIMITS)
}

/// [`scan`] as a browse answers it (tests): the first [`MAX_BROWSE`],
/// each marked as the workspace it is (`known`, by directory identity) and
/// whether an agent runs there (`live`, the identities of the directories
/// sessions run in).
#[cfg(test)]
pub fn browse(
    roots: &Roots,
    rp: &RootPath,
    known: &HashMap<DirId, String>,
    live: &HashSet<DirId>,
) -> Result<(Vec<BrowseEntry>, bool), PathRefusal> {
    browse_limited(roots, rp, known, live, LIMITS)
}

#[cfg(test)]
pub(super) fn browse_limited(
    roots: &Roots,
    rp: &RootPath,
    known: &HashMap<DirId, String>,
    live: &HashSet<DirId>,
    limits: Limits,
) -> Result<(Vec<BrowseEntry>, bool), PathRefusal> {
    let scan = scan_limited(roots, rp, MAX_BROWSE, limits)?;
    let entries = scan
        .subdirs
        .into_iter()
        .map(
            |Subdir {
                 name, id, project, ..
             }| BrowseEntry {
                git: project.is_some(),
                project,
                workspace_id: known.get(&id).filter(|ws| is_workspace_id(ws)).cloned(),
                in_use: live.contains(&id),
                name,
            },
        )
        .collect();
    Ok((entries, scan.more))
}

pub(super) fn scan_limited(
    roots: &Roots,
    rp: &RootPath,
    limit: usize,
    limits: Limits,
) -> Result<Scan, PathRefusal> {
    let at = roots.existing(rp)?;
    let dir = at.dir();
    let read = std::fs::read_dir(dir).map_err(|e| io_refusal(&e))?;
    // The `limit` + 1 smallest names listable, kept while reading (a
    // directory of any size costs no more): the largest on top.
    let mut smallest: BinaryHeap<ByName> = BinaryHeap::with_capacity(limit + 2);
    for entry in read {
        let Ok(entry) = entry else { continue };
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if !browse_name_ok(&name) {
            continue;
        }
        if smallest.len() > limit && smallest.peek().is_some_and(|top| name >= top.0) {
            continue;
        }
        // `DirEntry::metadata` doesn't follow a symlink.
        let Ok(meta) = entry.metadata() else { continue };
        let child = dir.join(&name);
        if roots.checker.judge(&child, &meta, Own::User).is_err() {
            continue;
        }
        let id = roots.checker.id_of(&child, &meta);
        smallest.push(ByName(name, id));
        if smallest.len() > limit + 1 {
            smallest.pop();
        }
    }
    let mut eligible: Vec<(String, DirId)> = smallest
        .into_sorted_vec()
        .into_iter()
        .map(|ByName(name, id)| (name, id))
        .collect();
    let more = eligible.len() > limit;
    eligible.truncate(limit);
    let deadline = Instant::now() + limits.overall;
    // A subdirectory that isn't a checkout is in the browsed directory's
    // repository, if that is in one (as a launch there reads its key).
    let enclosing = enclosing_key(dir, limits, deadline);
    let checkouts: Vec<PathBuf> = eligible
        .iter()
        .map(|(name, _)| dir.join(name))
        .filter(|dir| is_checkout(dir))
        .collect();
    let mut keys: HashMap<PathBuf, String> = checkouts
        .iter()
        .cloned()
        .zip(project_keys(&checkouts, limits, deadline))
        .collect();
    let subdirs = eligible
        .into_iter()
        .map(|(name, id)| {
            let project = keys.remove(&dir.join(&name));
            let key = project.clone().unwrap_or_else(|| {
                enclosing
                    .clone()
                    .unwrap_or_else(|| atem_client::project::local_project_key(&name))
            });
            Subdir {
                project,
                key,
                id,
                name,
            }
        })
        .collect();
    Ok(Scan {
        id: at.id(),
        subdirs,
        more,
    })
}

/// A listable subdirectory, ordered by its name alone (one directory's
/// names are distinct).
struct ByName(String, DirId);

impl PartialEq for ByName {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl Eq for ByName {}

impl PartialOrd for ByName {
    fn partial_cmp(&self, other: &Self) -> Option<Order> {
        Some(self.cmp(other))
    }
}

impl Ord for ByName {
    fn cmp(&self, other: &Self) -> Order {
        self.0.cmp(&other.0)
    }
}

/// A Git checkout: `.git` in it, a directory (a clone) or a file (a
/// worktree's), not a symlink.
fn is_checkout(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(".git"))
        .is_ok_and(|meta| meta.file_type().is_dir() || meta.file_type().is_file())
}

/// `dir`'s project key when it is in a Git work tree (Git within
/// `limits.per_call` and `deadline`); none outside one, or when Git can't
/// tell in time.
fn enclosing_key(dir: &Path, limits: Limits, deadline: Instant) -> Option<String> {
    let left = limits
        .per_call
        .min(deadline.saturating_duration_since(Instant::now()));
    let inside = super::git::run(dir, &["rev-parse", "--is-inside-work-tree"], left).ok()?;
    (inside.trim() == "true").then(|| project_key_until(dir, limits.per_call, Some(deadline)))
}

/// Each of `dirs`' project key, in order, computed `limits.workers` at a
/// time, each Git call within `limits.per_call` and none past `deadline`
/// (the rest: their folder name's key).
fn project_keys(dirs: &[PathBuf], limits: Limits, deadline: Instant) -> Vec<String> {
    let next = AtomicUsize::new(0);
    let keys: Vec<Mutex<Option<String>>> = dirs.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..limits.workers.clamp(1, dirs.len().max(1)) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(dir) = dirs.get(i) else { break };
                    let key = project_key_until(dir, limits.per_call, Some(deadline));
                    *keys[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(key);
                }
            });
        }
    });
    keys.into_iter()
        .zip(dirs)
        .map(|(key, dir)| {
            key.into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .unwrap_or_else(|| {
                    atem_client::project::local_project_key(&super::git::folder_name(dir))
                })
        })
        .collect()
}
