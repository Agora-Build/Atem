//! Created workspaces' lifecycle (designs/agent-workspaces.md §3,
//! "Lifecycle"; §4, `workspace_delete`): an explicit delete, the daily
//! expiry of idle Git workspaces, the pruning of a bare clone no worktree
//! uses, and the tombstones a stopped removal left. Blocking, all of it:
//! jobs off the async pass ([`Lifecycle`]).
//!
//! A removal goes in this order, each step only once the one before held
//! ([`check`], [`safety`], [`remove`]):
//!
//! 1. a created workspace, by its record and its content together: the
//!    record `created` and `ready`, under a root configured now, its
//!    directory of its identity (`WorkspaceStore::validated`), and its
//!    content proving Atem made it: a worktree of Atem's clone of its repo
//!    whose names are the record's and which the clone's registry lists at
//!    this path, or the record's marker with no `.git` from it up to its
//!    root ([`NOT_CREATED`] else: an existing directory, a record whose
//!    content no longer proves it);
//! 2. no session in it, nor in a directory under it ([`SESSION_RUNS`]);
//! 3. safe to remove ([`Safety`]): a Git workspace, after a fetch of its
//!    ref, with nothing uncommitted (tracked changes, or untracked files Git
//!    doesn't ignore) and every commit its checkout reaches on a remote
//!    branch (`GitWork::listed`); a plain one empty but for its marker. Not
//!    safe, it goes only with `discard: true`, once what it discards is
//!    listed (never when Git couldn't tell);
//! 4. its identity checked again, then removed: a worktree unlocked and
//!    removed by Git (`--force` only for a discard of uncommitted work), its
//!    branch deleted when the create named one, its tip still the
//!    workspace's commit and no other worktree on it; a plain directory
//!    renamed first to a hidden tombstone beside it
//!    (`.atem-removing-<ws-id>`), so a removal stopped half way never reads
//!    as a workspace, then removed, its marker last;
//! 5. its record `deleted` ([`DELETED`], [`DISCARDED`] or [`EXPIRED`]),
//!    with the request that asked for it, in one IMMEDIATE transaction after
//!    the disk's work (`WorkspaceStore::mark_deleted`), and one
//!    `runtime.log` line naming the workspace, its place, repo, ref and who
//!    (a discard's files and commits after it, [`MAX_LISTED`] each).
//!
//! Git on one of Atem's clones runs for one job at a time ([`hold`]): a
//! preparation's, a removal's, the pruning of the clone. Nothing here
//! removes anything because a record was retired: a directory the owner
//! removed leaves its worktree's metadata in the clone, locked (an
//! unmounted disk keeps its link to the clone's objects), and that entry
//! keeps the clone (a deliberate leak).
use super::git::{Git, GitError, Groups, Held, Worktree, hold};
use super::store::{DELETED, DISCARDED, DeleteRequest, EXPIRED};
use super::{
    MARKER, Resolved, Roots, Validity, WorkspaceDb, WorkspaceRow, atem_clone_of, bare_name,
    git_entry, git_on_the_way, marker_id, one_line, repos_dir,
};
use crate::runtime::workspace_launch::{GitWork, Job, JobBudget, MAX_LISTED, Polled, WorkList};
use atem_client::session::workspace::{RefName, WorkspaceKind, WorkspaceState};
use std::borrow::Cow;
use std::collections::HashMap;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A workspace id no live record has (or whose directory is gone).
pub const NO_SUCH_WORKSPACE: &str = "no such workspace";
/// A workspace Atem didn't create, or whose record and content no longer
/// prove it did.
pub const NOT_CREATED: &str = "not a workspace Atem created";
/// A session runs in the workspace, or in a directory under it.
pub const SESSION_RUNS: &str = "a session runs in it";
/// A created workspace still being prepared.
pub const PREPARING: &str = "the workspace is being prepared";
/// Its directory can't be checked on disk now.
pub const UNCHECKED: &str = "the workspace can't be checked now";
/// The workspace records can't be read or written.
const RECORDS_FAILED: &str = super::prepare::RECORDS_FAILED;
/// Git couldn't tell what a workspace holds.
pub const GIT_UNREAD: &str = "its Git state couldn't be read";
/// Its ref couldn't be fetched, so what is on its remote isn't known now.
const NOT_FETCHED: &str = "its ref couldn't be fetched to check its work";
/// A plain workspace's content couldn't be read.
const CONTENT_UNREAD: &str = "its content couldn't be read";
/// The workspace changed between its checks and its removal.
const CHANGED: &str = "the workspace changed while it was checked";
/// Its removal failed (why in `runtime.log`).
const NOT_REMOVED: &str = "it couldn't be removed";

/// A day, in ms.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// The most entries of a plain workspace read ([`PlainList`]).
const MAX_WALK: usize = 100_000;
/// A tombstone's name's prefix: hidden, so no browse lists it.
const TOMBSTONE: &str = ".atem-removing-";

/// Why a workspace isn't removed: `forbidden` (a fixed detail), or `busy`
/// (a fixed detail, or its work counted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    Forbidden(&'static str),
    Busy(Cow<'static, str>),
}

/// A session as a removal sees it (one running or starting, or one whose
/// worker can't be trusted: its agent may still run): the workspace it is
/// recorded in, and its directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveSession {
    pub workspace_id: Option<String>,
    pub cwd: PathBuf,
}

/// Whether a session of `sessions` runs in workspace `row` at `at`: one
/// recorded there, or whose directory is `at`'s or under it, by path or by
/// identity (a directory on its way up is `at`'s, whatever spells it, a
/// symlink followed). Blocking (the disk).
pub fn holds_session(row: &WorkspaceRow, at: &Resolved, sessions: &[LiveSession]) -> bool {
    sessions.iter().any(|s| {
        s.workspace_id.as_deref() == Some(row.id.as_str())
            || s.cwd.starts_with(at.dir())
            || s.cwd.ancestors().any(|dir| {
                std::fs::metadata(dir).is_ok_and(|meta| super::DirId::of(&meta).same(&at.id()))
            })
    })
}

/// A plain workspace's content, its marker apart ([`plain_content`]): every
/// entry but a directory holding something (a file, a symlink, an empty
/// directory as `name/`), the first [`MAX_LISTED`] by name, and how many
/// (`cut`: more than [`MAX_WALK`] were read, so the count is a lower bound).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlainList {
    pub entries: Vec<String>,
    pub count: usize,
    pub cut: bool,
}

/// `dir`'s content ([`PlainList`]), depth first by name, never following a
/// symlink. Blocking.
pub fn plain_content(dir: &Path) -> std::io::Result<PlainList> {
    let mut list = PlainList::default();
    let mut visited = 0;
    // Each entry still to look at: its path, its name under `dir`, and
    // whether it is a directory to read (in reverse order: popped by name).
    let mut stack = children(dir, "", true)?;
    while let Some((path, rel, is_dir)) = stack.pop() {
        visited += 1;
        if visited > MAX_WALK {
            list.cut = true;
            break;
        }
        if !is_dir {
            list.note(rel);
            continue;
        }
        let inside = children(&path, &rel, false)?;
        if inside.is_empty() {
            list.note(format!("{rel}/"));
        }
        stack.extend(inside);
    }
    Ok(list)
}

/// What `dir` (named `rel` under the workspace) holds, in reverse name
/// order, each with whether it is a directory (`lstat`); `top`: the
/// workspace itself, its marker left out.
fn children(dir: &Path, rel: &str, top: bool) -> std::io::Result<Vec<(PathBuf, String, bool)>> {
    let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(dir)?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<Result<_, _>>()?;
    names.retain(|name| !(top && name == MARKER));
    names.sort();
    names
        .into_iter()
        .rev()
        .map(|name| {
            let path = dir.join(&name);
            let is_dir = std::fs::symlink_metadata(&path)?.is_dir();
            let text = name.to_string_lossy();
            let rel = match rel {
                "" => text.into_owned(),
                rel => format!("{rel}/{text}"),
            };
            Ok((path, rel, is_dir))
        })
        .collect()
}

impl PlainList {
    fn note(&mut self, entry: String) {
        self.count += 1;
        if self.entries.len() < MAX_LISTED {
            self.entries.push(entry);
        }
    }

    /// What a removal would lose, counted ("3 files in it"); none when
    /// nothing.
    pub fn reason(&self) -> Option<String> {
        let more = if self.cut { "+" } else { "" };
        match self.count {
            0 if !self.cut => None,
            1 if !self.cut => Some("1 file in it".into()),
            n => Some(format!("{n}{more} files in it")),
        }
    }
}

/// What removing a created workspace would lose, read now ([`safety`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Safety {
    /// A Git workspace's work as `GitWork::listed` read it after a fetch
    /// of its ref (`fetched`: false when that fetch failed, the remote's
    /// view then the one last fetched).
    Git {
        work: GitWork,
        list: WorkList,
        fetched: bool,
    },
    /// A plain workspace's content, its marker apart.
    Plain(PlainList),
    /// It couldn't be read: why.
    Unknown(&'static str),
}

impl Safety {
    /// Why it isn't safe to remove (its work counted), none when it is:
    /// safe is a Git workspace fetched, with nothing uncommitted or
    /// unpushed and Git able to tell, or a plain one empty.
    pub fn reason(&self) -> Option<Cow<'static, str>> {
        match self {
            Self::Git { work, .. } if work.unknown => Some(GIT_UNREAD.into()),
            Self::Git { list, fetched, .. } => match list.reason() {
                Some(reason) => Some(reason.into()),
                None if !fetched => Some(NOT_FETCHED.into()),
                None => None,
            },
            Self::Plain(list) => list.reason().map(Cow::Owned),
            Self::Unknown(why) => Some(Cow::Borrowed(why)),
        }
    }

    /// Whether a discard may remove it: what it discards was listed (never
    /// when Git or the disk couldn't tell).
    pub fn listed(&self) -> bool {
        match self {
            Self::Git { work, .. } => !work.unknown,
            Self::Plain(_) => true,
            Self::Unknown(_) => false,
        }
    }

    /// Whether removing it loses work: something uncommitted, unpushed, or
    /// in a plain workspace.
    pub fn holds_work(&self) -> bool {
        match self {
            Self::Git { work, .. } => work.dirty || work.unpushed,
            Self::Plain(list) => list.count > 0 || list.cut,
            Self::Unknown(_) => true,
        }
    }

    /// Uncommitted work Git's removal would refuse (its `--force` needed).
    fn dirty(&self) -> bool {
        matches!(self, Self::Git { work, .. } if work.dirty)
    }
}

/// A created workspace checked for its removal ([`check`]): its record as
/// it is now, its directory, and for a Git one its clone (held: no other
/// job's Git runs on it meanwhile) with its entry in the clone's registry.
pub struct Checked {
    pub row: WorkspaceRow,
    pub at: Resolved,
    clone: Option<CheckedClone>,
}

struct CheckedClone {
    bare: PathBuf,
    bare_name: String,
    worktree_name: String,
    entry: Worktree,
    _held: Held,
}

/// Steps 1 and 2 of a removal (the module's order) for `row` (as last
/// read): a created workspace under a root configured now (a record whose
/// root isn't is never followed to another for a removal), its directory
/// checked on disk (`WorkspaceStore::validated`: a gone one retired), its
/// content proving it, and no session of `sessions` in it. A Git
/// workspace's clone stays held while the result lives. Blocking.
pub fn check(
    db: &WorkspaceDb,
    roots: &Roots,
    git: &Git,
    row: &WorkspaceRow,
    sessions: &[LiveSession],
) -> Result<Checked, Refusal> {
    if row.kind != WorkspaceKind::Created
        || row.path.is_empty()
        || !roots.configured().contains(&row.root)
    {
        return Err(Refusal::Forbidden(NOT_CREATED));
    }
    let (row, at) = match db.store().validated(roots, row) {
        Ok(Validity::Current { row, at }) => (row, at),
        Ok(Validity::Gone) => return Err(Refusal::Forbidden(NO_SUCH_WORKSPACE)),
        Ok(Validity::Unusable(_)) => return Err(Refusal::Busy(UNCHECKED.into())),
        Err(_) => return Err(Refusal::Busy(RECORDS_FAILED.into())),
    };
    match row.state {
        WorkspaceState::Ready => {}
        WorkspaceState::Preparing => return Err(Refusal::Busy(PREPARING.into())),
        WorkspaceState::Failed => return Err(Refusal::Forbidden(NOT_CREATED)),
        WorkspaceState::Deleted => return Err(Refusal::Forbidden(NO_SUCH_WORKSPACE)),
    }
    let repos = db.repos();
    let clone = match &row.repo {
        Some(repo) => {
            let info = atem_clone_of(at.dir(), repos)
                .filter(|info| {
                    info.bare_name == bare_name(repo)
                        && row.clone.as_ref().is_some_and(|c| {
                            c.bare == info.bare_name && c.worktree == info.worktree_name
                        })
                })
                .ok_or(Refusal::Forbidden(NOT_CREATED))?;
            let held = hold(&info.bare);
            let entry = match git.worktrees(&info.bare) {
                Ok(list) => list
                    .into_iter()
                    .find(|w| w.is_at(at.dir()))
                    .ok_or(Refusal::Forbidden(NOT_CREATED))?,
                // A clone Git refuses to read: not Atem's to judge.
                Err(GitError::Failed { .. } | GitError::Refused(_)) => {
                    return Err(Refusal::Forbidden(NOT_CREATED));
                }
                Err(_) => return Err(Refusal::Busy(GIT_UNREAD.into())),
            };
            Some(CheckedClone {
                bare: info.bare,
                bare_name: info.bare_name,
                worktree_name: info.worktree_name,
                entry,
                _held: held,
            })
        }
        None => {
            if marker_id(at.dir()).as_deref() != Some(row.id.as_str()) || git_on_the_way(&at) {
                return Err(Refusal::Forbidden(NOT_CREATED));
            }
            None
        }
    };
    if holds_session(&row, &at, sessions) {
        return Err(Refusal::Busy(SESSION_RUNS.into()));
    }
    Ok(Checked { row, at, clone })
}

/// Step 3: what removing `checked` would lose ([`Safety`]), a Git
/// workspace's judged after a fetch of its ref (its remote's view current).
/// Blocking (Git, the disk).
pub fn safety(git: &Git, checked: &Checked) -> Safety {
    match (&checked.clone, &checked.row.git_ref) {
        (Some(clone), Some(r)) => {
            let fetched = match git.fetch_ref(&clone.bare, r) {
                Ok(()) => true,
                Err(error) => {
                    eprintln!(
                        "atem runtime: workspace {}: its ref couldn't be fetched ({})",
                        checked.row.id,
                        one_line(&error.to_string())
                    );
                    false
                }
            };
            let (work, list) = GitWork::listed(&checked.at, git.other, Instant::now() + git.fetch);
            Safety::Git {
                work,
                list,
                fetched,
            }
        }
        (Some(_), None) => Safety::Unknown(GIT_UNREAD),
        (None, _) => match plain_content(checked.at.dir()) {
            Ok(list) => Safety::Plain(list),
            Err(_) => Safety::Unknown(CONTENT_UNREAD),
        },
    }
}

/// Step 4: `checked` removed, its identity and content checked again just
/// before (a Git worktree unlocked and removed by Git, `--force` only when
/// `discard` and it holds uncommitted work; its branch deleted when the
/// create named one, its tip still the workspace's commit and no other
/// worktree on it; a plain directory through its tombstone). Its record is
/// the caller's. Blocking.
pub fn remove(
    git: &Git,
    roots: &Roots,
    checked: &Checked,
    safety: &Safety,
    discard: bool,
) -> Result<(), Refusal> {
    let (row, at) = (&checked.row, &checked.at);
    let repos = repos_dir_of(checked);
    let still = roots
        .recorded(&row.root, &row.path)
        .is_ok_and(|now| now.id().same(&at.id()))
        && match &checked.clone {
            Some(clone) => atem_clone_of(at.dir(), &repos).is_some_and(|info| {
                info.bare_name == clone.bare_name && info.worktree_name == clone.worktree_name
            }),
            None => marker_id(at.dir()).as_deref() == Some(row.id.as_str()),
        };
    if !still {
        return Err(Refusal::Busy(CHANGED.into()));
    }
    match &checked.clone {
        Some(clone) => {
            let removed = if discard && safety.dirty() {
                git.worktree_remove_discarding(&clone.bare, at.dir())
            } else {
                git.worktree_remove(&clone.bare, at.dir())
            };
            if let Err(error) = removed {
                eprintln!(
                    "atem runtime: workspace {}: its worktree couldn't be removed ({})",
                    row.id,
                    one_line(&error.to_string())
                );
                return Err(Refusal::Busy(NOT_REMOVED.into()));
            }
            if let (Some(branch), Some(head)) = (&row.branch, &clone.entry.head) {
                let tip = git.branch_tip(&clone.bare, branch).ok().flatten();
                if tip.as_ref() == Some(head)
                    && matches!(git.branch_checked_out(&clone.bare, branch), Ok(false))
                    && let Err(error) = git.branch_delete(&clone.bare, branch)
                {
                    eprintln!(
                        "atem runtime: workspace {}: its branch couldn't be deleted ({})",
                        row.id,
                        one_line(&error.to_string())
                    );
                }
            }
            Ok(())
        }
        None => remove_plain(roots, row, at),
    }
}

/// Atem's clones' directory for `checked` (its clone's parent).
fn repos_dir_of(checked: &Checked) -> PathBuf {
    checked
        .clone
        .as_ref()
        .and_then(|c| c.bare.parent())
        .map(Path::to_path_buf)
        .unwrap_or_default()
}

/// A plain workspace removed through its tombstone: renamed beside its
/// place (`.atem-removing-<ws-id>`; one left by a stopped removal swept
/// first), found there as the same directory, then removed, its marker
/// last. A removal that fails part way leaves the tombstone (the next
/// start's sweep goes on); the workspace is gone from its place all the
/// same.
fn remove_plain(roots: &Roots, row: &WorkspaceRow, at: &Resolved) -> Result<(), Refusal> {
    let (parent, tomb) = tombstone_of(roots, row).ok_or(Refusal::Busy(CHANGED.into()))?;
    if std::fs::symlink_metadata(&tomb).is_ok() && !sweep_one(&parent, &tomb, &row.id) {
        return Err(Refusal::Busy(CHANGED.into()));
    }
    if let Err(error) = std::fs::rename(at.dir(), &tomb) {
        eprintln!(
            "atem runtime: workspace {}: its directory couldn't be set aside ({error})",
            row.id
        );
        return Err(Refusal::Busy(NOT_REMOVED.into()));
    }
    let same = std::fs::symlink_metadata(&tomb)
        .is_ok_and(|meta| meta.is_dir() && super::DirId::of(&meta).same(&at.id()));
    if !same {
        // Another directory came between: put back where it was.
        let _ = std::fs::rename(&tomb, at.dir());
        return Err(Refusal::Busy(CHANGED.into()));
    }
    if let Err(error) = remove_marked(&tomb) {
        eprintln!(
            "atem runtime: workspace {}: its tombstone couldn't be removed ({error}); the next start tries again",
            row.id
        );
    }
    Ok(())
}

/// Where `row`'s tombstone goes: beside its place, in its parent (as
/// checked under its root, and returned).
fn tombstone_of(roots: &Roots, row: &WorkspaceRow) -> Option<(Resolved, PathBuf)> {
    let (parent, _) = row.path.rsplit_once('/').unwrap_or(("", &row.path));
    let parent = roots.recorded(&row.root, parent).ok()?;
    let tomb = parent.dir().join(format!("{TOMBSTONE}{}", row.id));
    Some((parent, tomb))
}

/// A tombstone (`dir`) removed: everything in it but its marker first (no
/// directory on another filesystem entered: what's mounted there stays, an
/// error), then its marker, then `dir`. One stopped half way still holds
/// its marker, so the next start proves it Atem's and goes on.
fn remove_marked(dir: &Path) -> std::io::Result<()> {
    let dev = std::fs::symlink_metadata(dir)?.dev();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_name() != MARKER {
            remove_tree(&entry.path(), dev)?;
        }
    }
    match std::fs::remove_file(dir.join(MARKER)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    std::fs::remove_dir(dir)
}

/// `path` removed, never following a symlink nor entering a directory on
/// another device than `dev` (an error: what's mounted there stays).
fn remove_tree(path: &Path, dev: u64) -> std::io::Result<()> {
    let meta = std::fs::symlink_metadata(path)?;
    if !meta.is_dir() {
        return std::fs::remove_file(path);
    }
    if meta.dev() != dev {
        return Err(std::io::Error::other("a filesystem is mounted in it"));
    }
    for entry in std::fs::read_dir(path)? {
        remove_tree(&entry?.path(), dev)?;
    }
    std::fs::remove_dir(path)
}

/// Tombstone `tomb` of workspace `id` (in `parent`) removed when its
/// content proves Atem made it (a directory of this user's, its marker
/// naming `id`, no `.git` in it nor from `parent` up to its root): whether
/// it is gone.
fn sweep_one(parent: &Resolved, tomb: &Path, id: &str) -> bool {
    let proven = std::fs::symlink_metadata(tomb).is_ok_and(|meta| {
        meta.is_dir() && !meta.file_type().is_symlink() && meta.uid() == unsafe { libc::getuid() }
    }) && marker_id(tomb).as_deref() == Some(id)
        && git_entry(tomb) == Some(false)
        && !git_on_the_way(parent);
    proven && remove_marked(tomb).is_ok()
}

/// At a start (`prepare::settle`), what stopped removals left: a pruned
/// clone's tombstone in Atem's store, removed; a plain workspace's beside
/// its place, removed when its content proves Atem made it (its marker
/// naming that record, no `.git` in it or on its way up to its root),
/// else kept. One `runtime.log` line each. Blocking.
pub fn sweep(state: &Path, roots: &Roots, db: &WorkspaceDb) {
    let repos = repos_dir(state);
    if let Ok(entries) = std::fs::read_dir(&repos) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let tomb = name.as_encoded_bytes().starts_with(TOMBSTONE.as_bytes())
                && entry.file_type().is_ok_and(|t| t.is_dir());
            if tomb {
                let removed = std::fs::symlink_metadata(entry.path())
                    .and_then(|meta| remove_tree(&entry.path(), meta.dev()));
                if removed.is_ok() {
                    eprintln!(
                        "atem runtime: workspaces: a clone the last run was pruning removed ({})",
                        name.to_string_lossy()
                    );
                }
            }
        }
    }
    let Ok(rows) = db.store().created_plain() else {
        return;
    };
    for row in rows {
        let Some((parent, tomb)) = tombstone_of(roots, &row) else {
            continue;
        };
        if std::fs::symlink_metadata(&tomb).is_err() {
            continue;
        }
        if sweep_one(&parent, &tomb, &row.id) {
            eprintln!(
                "atem runtime: workspace {}: what its removal left removed",
                row.id
            );
        } else {
            eprintln!(
                "atem runtime: workspace {}: a tombstone beside its place kept (its content doesn't prove Atem made it)",
                row.id
            );
        }
    }
}

/// `row` for `runtime.log` ([`describe`]).
pub fn described(row: &WorkspaceRow) -> String {
    describe(
        &row.id,
        &row.root,
        &row.path,
        row.repo.as_deref(),
        row.git_ref.as_ref(),
        row.branch.as_deref(),
    )
}

/// A workspace for `runtime.log` (designs/agent-workspaces.md §7, "Who did
/// what"): its id, its place (its root as configured and its path), and
/// its repo and ref (and the branch the create named), or none.
pub fn describe(
    id: &str,
    root: &str,
    path: &str,
    repo: Option<&str>,
    git_ref: Option<&RefName>,
    branch: Option<&str>,
) -> String {
    let what = match (repo, git_ref) {
        (Some(repo), Some(r)) => {
            let r = match r {
                RefName::Branch(name) => format!("branch {name}"),
                RefName::Tag(name) => format!("tag {name}"),
            };
            match branch {
                Some(branch) => format!("repo {repo}, ref {r}, on branch {branch}"),
                None => format!("repo {repo}, ref {r}"),
            }
        }
        _ => "no repo".to_string(),
    };
    one_line(&format!(
        "{id} at {}/{path} ({what})",
        root.trim_end_matches('/')
    ))
}

/// What a discard of `safety` lost, for `runtime.log` (each line after
/// `atem runtime: workspace <id> discarded: `): the uncommitted entries and
/// the unpushed commits (a plain workspace's files), [`MAX_LISTED`] of each
/// and how many more.
pub fn discard_lines(safety: &Safety) -> Vec<String> {
    let mut lines = Vec::new();
    let mut list = |kind: &str, items: &[String], count: usize, cut: bool, more: &str| {
        for item in items {
            lines.push(format!("{kind}: {}", one_line(item)));
        }
        if count > items.len() || cut {
            let plus = if cut { "+" } else { "" };
            lines.push(format!("and {}{plus} more {more}", count - items.len()));
        }
    };
    match safety {
        Safety::Git { list: l, .. } => {
            list(
                "uncommitted",
                &l.files,
                l.file_count,
                l.files_cut,
                "uncommitted files",
            );
            list(
                "unpushed",
                &l.commits,
                l.commit_count,
                false,
                "unpushed commits",
            );
        }
        Safety::Plain(l) => list("file", &l.entries, l.count, l.cut, "files"),
        Safety::Unknown(_) => {}
    }
    lines
}

/// One explicit delete (`workspace_delete`), as the bridge checked it on
/// the pass ([`delete`]).
#[derive(Clone)]
pub struct DeletePlan {
    /// The runtime's state directory (the records, the clones).
    pub state: PathBuf,
    pub roots: Roots,
    pub git: Git,
    /// The record as the pass read it.
    pub row: WorkspaceRow,
    pub discard: bool,
    pub request_id: String,
    /// Who asked.
    pub principal: String,
    /// The sessions when it was asked, and the launches under way.
    pub sessions: Vec<LiveSession>,
    /// Unix ms on the host's wall clock.
    pub now: u64,
}

/// `plan`'s workspace removed (the module's order): refused at the first
/// step that doesn't hold; a workspace not safe to remove only with
/// `discard`, once what it discards was listed. Its record `deleted`
/// ([`DELETED`], or [`DISCARDED`] when work went) with the request, and
/// `runtime.log` lines. Blocking.
pub fn delete(plan: &DeletePlan) -> Result<(), Refusal> {
    let db = WorkspaceDb::open(&plan.state).map_err(|_| Refusal::Busy(RECORDS_FAILED.into()))?;
    let checked = check(&db, &plan.roots, &plan.git, &plan.row, &plan.sessions)?;
    let safety = safety(&plan.git, &checked);
    if let Some(reason) = safety.reason()
        && (!plan.discard || !safety.listed())
    {
        return Err(Refusal::Busy(reason));
    }
    remove(&plan.git, &plan.roots, &checked, &safety, plan.discard)?;
    let discarded = plan.discard && safety.holds_work();
    let request = DeleteRequest {
        request_id: plan.request_id.clone(),
        workspace_id: checked.row.id.clone(),
        discard: plan.discard,
        principal: plan.principal.clone(),
        at: plan.now,
    };
    let reason = if discarded { DISCARDED } else { DELETED };
    if let Err(error) = db
        .store()
        .mark_deleted(&checked.row.id, reason, Some(&request))
    {
        eprintln!(
            "atem runtime: workspace {} removed, but its record couldn't be marked deleted ({error})",
            checked.row.id
        );
        return Err(Refusal::Busy(RECORDS_FAILED.into()));
    }
    let creator = checked.row.created_by.as_deref().unwrap_or("unknown");
    let how = if discarded {
        "deleted, its work discarded,"
    } else {
        "deleted"
    };
    eprintln!(
        "atem runtime: workspace {} {how} by {}; created by {creator}",
        described(&checked.row),
        one_line(&plan.principal)
    );
    if discarded {
        for line in discard_lines(&safety) {
            eprintln!(
                "atem runtime: workspace {} discarded: {line}",
                checked.row.id
            );
        }
    }
    Ok(())
}

/// Whether created workspace `row` is due for expiry at `now` (Unix ms on
/// the host's wall clock): a Git one, `ready`, idle since its last use for
/// `idle_days` days (any session's start or end restarts the count); never
/// with `idle_days` 0, nor a plain one (Atem can't tell whether its
/// content exists anywhere else).
pub fn expiry_due(row: &WorkspaceRow, now: u64, idle_days: u32) -> bool {
    idle_days > 0
        && row.kind == WorkspaceKind::Created
        && row.repo.is_some()
        && row.state == WorkspaceState::Ready
        && now.saturating_sub(row.last_used) >= u64::from(idle_days) * DAY_MS
}

/// One daily expiry ([`expire`]): the workspaces due as the pass chose
/// them ([`expiry_due`], none with a session in it then), and what the
/// clones' pruning needs.
#[derive(Clone)]
pub struct ExpiryPlan {
    pub state: PathBuf,
    pub roots: Roots,
    pub git: Git,
    pub due: Vec<WorkspaceRow>,
    pub sessions: Vec<LiveSession>,
    pub now: u64,
    pub idle_days: u32,
}

/// What became of a workspace the expiry looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expired {
    /// Removed, its record `deleted` ([`EXPIRED`]).
    Removed,
    /// Not safe to remove: kept, its record's reason set to this.
    Kept(String),
    /// Not looked at further (not proven Atem's, a session in it, a check
    /// that can't be made now): why.
    Skipped(Cow<'static, str>),
}

/// What one daily expiry did: each workspace's outcome, and the clones it
/// pruned.
#[derive(Debug, Default)]
pub struct ExpiryReport {
    pub outcomes: Vec<(String, Expired)>,
    pub pruned: Vec<PathBuf>,
}

/// The daily expiry (designs/agent-workspaces.md §3, "Expiry"): each
/// workspace due checked as a delete without `discard` is, then removed
/// when safe (its record `deleted` as [`EXPIRED`], a `runtime.log` line
/// naming it, its place, repo, ref and the principal that created it), or
/// kept with its reason set (checked again the next day); then the bare
/// clones no worktree has used for `idle_days` pruned ([`prune_bare`]).
/// Blocking.
pub fn expire(plan: &ExpiryPlan) -> ExpiryReport {
    let mut report = ExpiryReport::default();
    let db = match WorkspaceDb::open(&plan.state) {
        Ok(db) => db,
        Err(error) => {
            eprintln!("atem runtime: workspaces' expiry: the records can't be opened ({error:#})");
            return report;
        }
    };
    for row in &plan.due {
        let outcome = expire_one(&db, plan, row);
        if let Expired::Skipped(why) = &outcome {
            eprintln!("atem runtime: workspace {} not expired: {why}", row.id);
        }
        report.outcomes.push((row.id.clone(), outcome));
    }
    report.pruned = prune_bare(
        &plan.git,
        &repos_dir(&plan.state),
        &db,
        plan.now,
        plan.idle_days,
    );
    report
}

fn expire_one(db: &WorkspaceDb, plan: &ExpiryPlan, row: &WorkspaceRow) -> Expired {
    let checked = match check(db, &plan.roots, &plan.git, row, &plan.sessions) {
        Ok(checked) => checked,
        Err(Refusal::Forbidden(why)) => return Expired::Skipped(why.into()),
        Err(Refusal::Busy(why)) => return Expired::Skipped(why),
    };
    // Its record as checked now: still due (a session may have ended and
    // touched it meanwhile).
    if !expiry_due(&checked.row, plan.now, plan.idle_days) {
        return Expired::Skipped("it was used meanwhile".into());
    }
    let safety = safety(&plan.git, &checked);
    if let Some(reason) = safety.reason() {
        let _ = db.store().set_reason(&checked.row.id, Some(&reason));
        return Expired::Kept(reason.into_owned());
    }
    match remove(&plan.git, &plan.roots, &checked, &safety, false) {
        Ok(()) => {}
        Err(Refusal::Busy(why)) => return Expired::Skipped(why),
        Err(Refusal::Forbidden(why)) => return Expired::Skipped(why.into()),
    }
    match db.store().mark_deleted(&checked.row.id, EXPIRED, None) {
        Ok(_) => {
            let creator = checked.row.created_by.as_deref().unwrap_or("unknown");
            eprintln!(
                "atem runtime: workspace {} expired after {} idle days; created by {creator}",
                described(&checked.row),
                plan.idle_days
            );
            Expired::Removed
        }
        Err(error) => {
            eprintln!(
                "atem runtime: workspace {} removed, but its record couldn't be marked expired ({error})",
                checked.row.id
            );
            Expired::Removed
        }
    }
}

/// Atem's bare clones in `repos` that no worktree has used for `idle_days`
/// (none with `idle_days` 0): each one's registry read (a vanished,
/// locked worktree's entry keeps its clone), when it was first found empty
/// recorded (`bare_clones`), and one empty that long, which no live record
/// names, renamed to a tombstone in the store and removed. The next create
/// of its repo clones again. Each clone held while it is looked at, so no
/// preparation uses it meanwhile. The clones pruned. Blocking.
pub fn prune_bare(
    git: &Git,
    repos: &Path,
    db: &WorkspaceDb,
    now: u64,
    idle_days: u32,
) -> Vec<PathBuf> {
    let mut pruned = Vec::new();
    if idle_days == 0 {
        return pruned;
    }
    let Ok(entries) = std::fs::read_dir(repos) else {
        return pruned;
    };
    let store = db.store();
    let mut clones: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            (name.ends_with(".git") && !name.starts_with('.')).then(|| (name, e.path()))
        })
        .collect();
    clones.sort();
    for (name, bare) in clones {
        let _held = hold(&bare);
        if !git.is_bare(&bare).unwrap_or(false) {
            continue;
        }
        let Ok(worktrees) = git.worktrees(&bare) else {
            continue;
        };
        if !worktrees.is_empty() || store.clone_named(&name).unwrap_or(true) {
            let _ = store.clone_not_empty(&name);
            continue;
        }
        let Ok(since) = store.clone_empty_since(&name, now) else {
            continue;
        };
        if now.saturating_sub(since) < u64::from(idle_days) * DAY_MS {
            continue;
        }
        let tomb = repos.join(format!("{TOMBSTONE}{name}"));
        if let Ok(meta) = std::fs::symlink_metadata(&tomb)
            && remove_tree(&tomb, meta.dev()).is_err()
        {
            continue;
        }
        if let Err(error) = std::fs::rename(&bare, &tomb) {
            eprintln!("atem runtime: workspaces: bare clone {name} couldn't be pruned ({error})");
            continue;
        }
        let _ = store.clone_not_empty(&name);
        let removed = std::fs::symlink_metadata(&tomb).and_then(|m| remove_tree(&tomb, m.dev()));
        match removed {
            Ok(()) => eprintln!(
                "atem runtime: workspaces: bare clone {name} pruned (no worktree for {idle_days} days)"
            ),
            Err(error) => eprintln!(
                "atem runtime: workspaces: bare clone {name} set aside, not all removed ({error}); the next start tries again"
            ),
        }
        pruned.push(bare);
    }
    pruned
}

/// How long a delete or an expiry may run before the pass gives it up:
/// past every Git call's own timeout (a fetch's 2 minutes, the checks' 30
/// seconds each), a clone held by a preparation (its clone's 10 minutes)
/// included. Its workspace stays held until its thread ends.
pub const LIFECYCLE_DEADLINE: Duration = Duration::from_secs(30 * 60);
/// The first expiry after a start, then one a day.
pub const EXPIRY_FIRST: Duration = Duration::from_secs(5 * 60);
pub const EXPIRY_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// A delete's answer, once given, is kept this long for the caller's
/// retries; one never asked for again is dropped after `DELETE_UNASKED`.
const DELETE_KEPT: Duration = Duration::from_secs(10);
const DELETE_UNASKED: Duration = Duration::from_secs(300);
/// The most deletes kept at once (running, or their answers).
pub const MAX_DELETES: usize = 16;
/// A delete given up past [`LIFECYCLE_DEADLINE`].
pub const NOT_ENDED: &str = "its delete didn't end";

/// Who holds a workspace: a delete (its request) or the expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Holder {
    Delete(String),
    Expiry,
}

/// A delete as kept ([`Lifecycle`]): what it asks, and its job or its
/// answer.
pub struct DeleteRun {
    pub workspace_id: String,
    pub discard: bool,
    pub principal: String,
    stage: DeleteStage,
}

enum DeleteStage {
    Running(Job<Result<(), Refusal>>),
    /// Its answer: when it came, and when it was first given.
    Done {
        answer: Result<(), Refusal>,
        at: Instant,
        given: Option<Instant>,
    },
}

impl DeleteRun {
    /// Its answer once it ended (first given now), none while it runs.
    pub fn answer(&mut self) -> Option<Result<(), Refusal>> {
        match &mut self.stage {
            DeleteStage::Running(_) => None,
            DeleteStage::Done { answer, given, .. } => {
                given.get_or_insert_with(Instant::now);
                Some(answer.clone())
            }
        }
    }

    fn kept(&self) -> bool {
        match &self.stage {
            DeleteStage::Running(_) => true,
            DeleteStage::Done { given, at, .. } => match given {
                Some(given) => given.elapsed() < DELETE_KEPT,
                None => at.elapsed() < DELETE_UNASKED,
            },
        }
    }
}

/// The created workspaces' removals, each a job off the pass: the deletes
/// by request (their answers kept for the callers' retries), the daily
/// expiry, and the workspaces they hold (no launch goes into one). Also
/// what each Git workspace was last read as (safe to remove or not: the
/// expiry's and the lists' reads), for `atem status`.
pub struct Lifecycle {
    budget: JobBudget,
    groups: Groups,
    deletes: HashMap<String, DeleteRun>,
    /// Deletes given up while their threads still run (their workspaces
    /// stay held until then).
    abandoned: Vec<(String, Job<Result<(), Refusal>>)>,
    expiry: Option<Job<ExpiryReport>>,
    /// The expiry running was given up past its deadline (its thread still
    /// runs).
    expiry_given_up: bool,
    next_expiry: Instant,
    held: HashMap<String, Holder>,
    /// By workspace id: whether it was last read as not safe to remove.
    safety: HashMap<String, bool>,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            budget: JobBudget::lasting(LIFECYCLE_DEADLINE),
            groups: Groups::default(),
            deletes: HashMap::new(),
            abandoned: Vec::new(),
            expiry: None,
            expiry_given_up: false,
            next_expiry: Instant::now() + EXPIRY_FIRST,
            held: HashMap::new(),
            safety: HashMap::new(),
        }
    }
}

/// What ended in a [`Lifecycle::pass`]: whether anything changed the
/// records, and an expiry's report.
#[derive(Default)]
pub struct Ended {
    pub changed: bool,
    pub expiry: Option<ExpiryReport>,
}

impl Lifecycle {
    /// Whether workspace `id` is held by a delete or the expiry.
    pub fn held(&self, id: &str) -> bool {
        self.held.contains_key(id)
    }

    /// Delete `request_id`, if it is kept.
    pub fn delete_run(&mut self, request_id: &str) -> Option<&mut DeleteRun> {
        self.deletes.get_mut(request_id)
    }

    /// Whether another delete may be kept (the oldest answer dropped for
    /// room, if one must be).
    pub fn room(&mut self) -> bool {
        if self.deletes.len() < MAX_DELETES {
            return true;
        }
        let oldest = self
            .deletes
            .iter()
            .filter_map(|(r, run)| match run.stage {
                DeleteStage::Done { at, .. } => Some((at, r.clone())),
                DeleteStage::Running(_) => None,
            })
            .min();
        match oldest {
            Some((_, request)) => {
                self.deletes.remove(&request);
                true
            }
            None => false,
        }
    }

    /// `plan` started off the pass, its workspace held: none when no job
    /// can start now (too many given up still run).
    pub fn start_delete(&mut self, mut plan: DeletePlan) -> bool {
        plan.git.groups = Some(self.groups.clone());
        let (request, id) = (plan.request_id.clone(), plan.row.id.clone());
        let (discard, principal) = (plan.discard, plan.principal.clone());
        let Some(job) = self.budget.spawn(move || delete(&plan)) else {
            return false;
        };
        self.held
            .insert(id.clone(), Holder::Delete(request.clone()));
        let run = DeleteRun {
            workspace_id: id,
            discard,
            principal,
            stage: DeleteStage::Running(job),
        };
        self.deletes.insert(request, run);
        true
    }

    /// Whether the daily expiry is due now (none runs).
    pub fn expiry_due(&self) -> bool {
        self.expiry.is_none() && Instant::now() >= self.next_expiry
    }

    /// The daily expiry made due now (tests).
    #[cfg(test)]
    pub fn expire_now(&mut self) {
        self.next_expiry = Instant::now();
    }

    /// `plan` started off the pass, its workspaces held; the next one a
    /// day later.
    pub fn start_expiry(&mut self, mut plan: ExpiryPlan) {
        plan.git.groups = Some(self.groups.clone());
        let ids: Vec<String> = plan.due.iter().map(|r| r.id.clone()).collect();
        match self.budget.spawn(move || expire(&plan)) {
            Some(job) => {
                for id in ids {
                    self.held.entry(id).or_insert(Holder::Expiry);
                }
                self.expiry = Some(job);
                self.expiry_given_up = false;
                self.next_expiry = Instant::now() + EXPIRY_EVERY;
            }
            // Too many given up still run: tried again later.
            None => self.next_expiry = Instant::now() + EXPIRY_FIRST,
        }
    }

    /// What ended since the last pass: a delete's answer kept (one given up
    /// past [`LIFECYCLE_DEADLINE`] answered [`NOT_ENDED`], its workspace
    /// held until its thread ends), the expiry's report, the workspaces
    /// they held let go; answers no longer kept dropped.
    pub fn pass(&mut self) -> Ended {
        let mut ended = Ended::default();
        let mut release = Vec::new();
        for (request, run) in &mut self.deletes {
            let DeleteStage::Running(job) = &mut run.stage else {
                continue;
            };
            let answer = match job.poll() {
                Polled::Running => continue,
                Polled::Ready(answer) => {
                    release.push(request.clone());
                    answer
                }
                Polled::Gone => {
                    let DeleteStage::Running(job) = std::mem::replace(
                        &mut run.stage,
                        DeleteStage::Done {
                            answer: Ok(()),
                            at: Instant::now(),
                            given: None,
                        },
                    ) else {
                        unreachable!("running")
                    };
                    self.abandoned.push((request.clone(), job));
                    Err(Refusal::Busy(NOT_ENDED.into()))
                }
            };
            ended.changed |= answer.is_ok();
            run.stage = DeleteStage::Done {
                answer,
                at: Instant::now(),
                given: None,
            };
        }
        self.abandoned
            .retain_mut(|(request, job)| match job.poll() {
                Polled::Running => true,
                _ => {
                    release.push(request.clone());
                    ended.changed = true;
                    false
                }
            });
        for request in release {
            self.held
                .retain(|_, holder| *holder != Holder::Delete(request.clone()));
        }
        self.deletes.retain(|_, run| run.kept());
        if let Some(job) = &mut self.expiry {
            let report = match job.poll() {
                Polled::Running => None,
                Polled::Ready(report) => Some(report),
                // Given up past its deadline: its workspaces held until its
                // thread ends (its report then); gone again, it ended with
                // none.
                Polled::Gone if !self.expiry_given_up => {
                    self.expiry_given_up = true;
                    None
                }
                Polled::Gone => Some(ExpiryReport::default()),
            };
            if let Some(report) = report {
                self.expiry = None;
                self.held.retain(|_, holder| *holder != Holder::Expiry);
                for (id, outcome) in &report.outcomes {
                    match outcome {
                        Expired::Removed => {
                            self.safety.remove(id);
                        }
                        Expired::Kept(_) => {
                            self.safety.insert(id.clone(), true);
                        }
                        Expired::Skipped(_) => {}
                    }
                }
                ended.changed = true;
                ended.expiry = Some(report);
            }
        }
        ended
    }

    /// Workspace `id` read as not safe to remove (`unsafe_now`) or safe, by
    /// a list's read of its Git work.
    pub fn note_safety(&mut self, id: &str, unsafe_now: bool) {
        self.safety.insert(id.to_string(), unsafe_now);
    }

    /// Whether workspace `id` was last read as not safe to remove: none
    /// when it wasn't read.
    pub fn last_read_unsafe(&self, id: &str) -> Option<bool> {
        self.safety.get(id).copied()
    }

    /// Whether a delete's or the expiry's job runs (a runtime asked to
    /// restart waits for it, as for a workspace being prepared).
    pub fn busy(&self) -> bool {
        self.expiry.is_some()
            || !self.abandoned.is_empty()
            || self
                .deletes
                .values()
                .any(|run| matches!(run.stage, DeleteStage::Running(_)))
    }

    /// Every Git call of theirs still running killed (an orderly stop).
    pub fn kill_running(&self) {
        self.groups.kill();
    }
}
