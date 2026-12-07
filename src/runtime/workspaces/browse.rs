//! `workspace_browse` (designs/agent-workspaces.md §3, "Finding
//! workspaces"): one directory's subdirectories under a root, read when
//! asked, like a file picker's. Blocking (the disk, and Git once per
//! checkout listed, bounded): callers run it off the async pass, in
//! `spawn_blocking`.
use super::{DirId, Own, PathRefusal, Roots, io_refusal, project_key_until};
use atem_client::session::workspace::{
    BrowseEntry, MAX_BROWSE, RootPath, browse_name_ok, is_workspace_id,
};
use std::collections::{HashMap, HashSet};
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

/// The subdirectories of `{root, path}` (checked as [`Roots::existing`]
/// checks it), the first [`MAX_BROWSE`] by name (by bytes), and whether
/// there are more. Left out, wherever they'd sort: anything that isn't a
/// directory, a symlink, a directory a request there would be refused
/// (another user's, or writable by others and not sticky), and one whose
/// name a request couldn't name ([`browse_name_ok`]: hidden, a control
/// character, not UTF-8). Each says whether it is a Git checkout (a `.git`
/// directory or file in it) with its project key (Git bounded: 2 s a call,
/// 8 at once, 10 s in all, then the folder name's key), the workspace it is
/// (`known`, by directory identity) and whether an agent runs there
/// (`live`, the identities of the directories sessions run in).
pub fn browse(
    roots: &Roots,
    rp: &RootPath,
    known: &HashMap<DirId, String>,
    live: &HashSet<DirId>,
) -> Result<(Vec<BrowseEntry>, bool), PathRefusal> {
    browse_limited(roots, rp, known, live, LIMITS)
}

pub(super) fn browse_limited(
    roots: &Roots,
    rp: &RootPath,
    known: &HashMap<DirId, String>,
    live: &HashSet<DirId>,
    limits: Limits,
) -> Result<(Vec<BrowseEntry>, bool), PathRefusal> {
    let at = roots.existing(rp)?;
    let read = std::fs::read_dir(&at.dir).map_err(|e| io_refusal(&e))?;
    let mut eligible: Vec<(String, DirId)> = read
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().ok()?;
            if !browse_name_ok(&name) {
                return None;
            }
            // `DirEntry::metadata` doesn't follow a symlink.
            let meta = entry.metadata().ok()?;
            roots
                .owner
                .judge(&at.dir.join(&name), &meta, Own::User)
                .ok()?;
            Some((name, DirId::of(&meta)))
        })
        .collect();
    eligible.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    let more = eligible.len() > MAX_BROWSE;
    eligible.truncate(MAX_BROWSE);
    let checkouts: Vec<PathBuf> = eligible
        .iter()
        .map(|(name, _)| at.dir.join(name))
        .filter(|dir| is_checkout(dir))
        .collect();
    let mut keys: HashMap<PathBuf, String> = checkouts
        .iter()
        .cloned()
        .zip(project_keys(&checkouts, limits))
        .collect();
    let entries = eligible
        .into_iter()
        .map(|(name, id)| {
            let project = keys.remove(&at.dir.join(&name));
            BrowseEntry {
                git: project.is_some(),
                project,
                workspace_id: known.get(&id).filter(|ws| is_workspace_id(ws)).cloned(),
                in_use: live.contains(&id),
                name,
            }
        })
        .collect();
    Ok((entries, more))
}

/// A Git checkout: `.git` in it, a directory (a clone) or a file (a
/// worktree's), not a symlink.
fn is_checkout(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(".git"))
        .is_ok_and(|meta| meta.file_type().is_dir() || meta.file_type().is_file())
}

/// Each of `dirs`' project key, in order, computed `limits.workers` at a
/// time, each Git call within `limits.per_call` and none past
/// `limits.overall` from now (the rest: their folder name's key).
fn project_keys(dirs: &[PathBuf], limits: Limits) -> Vec<String> {
    let deadline = Instant::now() + limits.overall;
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
