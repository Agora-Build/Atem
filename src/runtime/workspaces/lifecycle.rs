//! Created workspaces' lifecycle (designs/agent-workspaces.md §3,
//! "Lifecycle"; §4, `workspace_delete`): an explicit delete, the daily
//! expiry of idle Git workspaces, the pruning of a bare clone no worktree
//! uses, and the tombstones a stopped removal left. Blocking, all of it:
//! jobs off the async pass ([`Lifecycle`]).
//!
//! A removal goes in this order, each step only once the one before held
//! ([`check`], [`safety`], [`remove`]):
//!
//! 0. its workspace held ([`Holds`], shared with the runtime's launches):
//!    no launch goes in from then on, and the sessions and launches in
//!    flight then are those step 2 looks at;
//! 1. a created workspace, by its record and its content together: the
//!    record `created` and `ready`, under a root configured now, its
//!    directory of its identity (`WorkspaceStore::validated`; a scoped
//!    caller's project read again), and its content proving Atem made it: a
//!    worktree of Atem's clone of its repo whose names are the record's and
//!    which the clone's registry lists at this path (read after step 2,
//!    under the clone's hold), or the record's marker with no `.git` from
//!    it up to its root ([`NOT_CREATED`] else: an existing directory, a
//!    record whose content no longer proves it);
//! 2. no session in it, nor in a directory under it ([`SESSION_RUNS`]),
//!    checked before its clone's hold is waited for;
//! 3. safe to remove ([`Safety`]): a Git workspace, after every branch of
//!    its remote was fetched (gone ones pruned), with nothing uncommitted
//!    (tracked changes, or untracked files Git doesn't ignore) and every
//!    commit its checkout reaches on a remote branch, or, made from a tag,
//!    reached from the commit that tag still names (`GitWork::listed`,
//!    [`TagStart`]); a plain one empty but for
//!    its marker. Not safe, it goes only with `discard: true`, once what it
//!    discards is listed (in `runtime.log`, before anything goes; never
//!    when Git couldn't tell, nor when the listing was cut at its bound:
//!    [`TOO_MUCH`]);
//! 4. its identity checked again, no filesystem mounted at or under it,
//!    its content checked again (a plain directory's once set aside, a
//!    discarded Git workspace's status and `HEAD`: [`CONTENT_CHANGED`] when
//!    it changed), then removed: a worktree unlocked and removed by Git
//!    (`--force` only for a discard of uncommitted work), its branch
//!    deleted when the create named one, its tip still the workspace's
//!    commit (compare and delete) and no other worktree on it; a plain
//!    directory renamed first to a hidden tombstone beside it
//!    (`.atem-removing-<ws-id>`), so a removal stopped half way never reads
//!    as a workspace, then removed, its marker last ([`Removed::Partly`]
//!    when it can't be whole);
//! 5. its record `deleted` ([`DELETED`], [`DISCARDED`], [`EXPIRED`] or
//!    [`PARTLY_REMOVED`]), with the request that asked for it, in one
//!    IMMEDIATE transaction after the disk's work
//!    (`WorkspaceStore::mark_deleted`), and one `runtime.log` line naming
//!    the workspace, its place, repo, ref and who.
//!
//! Git on one of Atem's clones runs for one job at a time ([`hold`]): a
//! preparation's, a removal's, the pruning of the clone (never of one that
//! holds a local branch with commits on no remote, or a stash). Nothing
//! here removes anything because a record was retired: a directory the
//! owner removed leaves its worktree's metadata in the clone, locked (an
//! unmounted disk keeps its link to the clone's objects), and that entry
//! keeps the clone (a deliberate leak).
use super::git::{Git, GitError, Groups, Held, Worktree, hold};
use super::store::{DELETED, DISCARDED, DeleteRequest, EXPIRED, PARTLY_REMOVED};
use super::{
    DirId, KeyRead, MARKER, Resolved, Roots, Validity, WorkspaceDb, WorkspaceRow, atem_clone_of,
    bare_name, git_entry, git_on_the_way, marker_id, one_line, project_key, repos_dir,
};
use crate::runtime::workspace_launch::{
    GitWork, Job, JobBudget, MAX_LISTED, Polled, TagStart, WorkList,
};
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
/// Its remote couldn't be fetched, so what is on it isn't known now.
pub const NOT_FETCHED: &str = "its remote couldn't be fetched to check its work";
/// A plain workspace's content couldn't be read.
const CONTENT_UNREAD: &str = "its content couldn't be read";
/// The workspace changed between its checks and its removal.
const CHANGED: &str = "the workspace changed while it was checked";
/// Its removal failed (why in `runtime.log`).
const NOT_REMOVED: &str = "it couldn't be removed";
/// Its content (a plain workspace's files, a Git workspace's status or
/// `HEAD`) changed between its listing and its removal.
pub const CONTENT_CHANGED: &str = "it changed while being checked";
/// A filesystem is mounted at or under it (or the mounts can't be read).
const MOUNTED: &str = "a filesystem is mounted in it";
/// The project key a scoped caller's scope was compared with is no longer
/// its directory's (or can't be read).
pub const PROJECT_CHANGED: &str = "its project changed";
/// A workspace held for removal takes no launch.
pub const BEING_DELETED: &str = "the workspace is being deleted";
/// A listing cut at its bound (a Git workspace's uncommitted entries past
/// Git's output bound, a plain one's entries past [`MAX_WALK`]): what it
/// holds can't all be listed, nor compared just before a removal, so it is
/// never removed, `discard` or not.
pub const TOO_MUCH: &str = "too much uncommitted work to list; delete with the owner at the host";

/// A day, in ms.
const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// The most entries of a plain workspace read ([`PlainList`]).
const MAX_WALK: usize = 100_000;
/// A tombstone's name's prefix: hidden, so no browse lists it.
const TOMBSTONE: &str = ".atem-removing-";
/// What a removal couldn't put back is renamed to (hidden; no sweep
/// removes it): `.atem-kept-<ws-id>`.
const KEPT: &str = ".atem-kept-";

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

/// Whether a session of `sessions` runs in workspace `row` at `at`
/// ([`contains`]). Blocking (the disk).
pub fn holds_session(row: &WorkspaceRow, at: &Resolved, sessions: &[LiveSession]) -> bool {
    sessions
        .iter()
        .any(|s| contains(&row.id, at.dir(), &at.id(), s))
}

/// Whether `session` runs in workspace `id` at `dir` (identity `dir_id`):
/// recorded there, or its directory `dir` or under it, by path or by
/// identity (a directory on its way up is `dir`'s, whatever spells it, a
/// symlink followed). Blocking (the disk).
fn contains(id: &str, dir: &Path, dir_id: &DirId, session: &LiveSession) -> bool {
    session.workspace_id.as_deref() == Some(id)
        || session.cwd.starts_with(dir)
        || session
            .cwd
            .ancestors()
            .any(|at| std::fs::metadata(at).is_ok_and(|meta| DirId::of(&meta).same(dir_id)))
}

/// What the lifecycle's jobs and the runtime's launches share (designs/
/// agent-workspaces.md §3, "Lifecycle": never a session in a workspace
/// being removed): the workspaces held for removal (their directory as
/// recorded), the launches in flight (a local one resolving its directory
/// off the runtime's task, a remote one between its hand-off and its
/// session), and the sessions and launches the bridge last saw. A removal
/// takes its hold and reads the launches and sessions in one step; a
/// launch registers itself before its spawn task runs and checks the holds
/// just before its spawn, both on the runtime's task: so either the
/// removal sees the launch, or the launch sees the hold.
#[derive(Clone, Default)]
pub struct Holds(std::sync::Arc<std::sync::Mutex<HoldState>>);

#[derive(Default)]
struct HoldState {
    held: HashMap<String, HeldDir>,
    launching: HashMap<u64, LiveSession>,
    next: u64,
    live: Vec<LiveSession>,
}

/// A launch in flight with [`Holds`] ([`Holds::launch_started`]), ended
/// when dropped: after its session was added (`launched()`), or as it
/// fails. Not while its spawn had begun and not returned (`spawning`): a
/// task that panicked or was dropped there may have started an agent, so
/// the entry stays and a removal of its workspace keeps refusing (fail
/// closed).
pub struct InFlight {
    pub holds: Holds,
    pub token: u64,
    pub spawning: bool,
}

impl InFlight {
    /// A launch into `launch`'s directory in flight from now.
    pub fn start(holds: Holds, launch: LiveSession) -> Self {
        let token = holds.launch_started(launch);
        Self {
            holds,
            token,
            spawning: false,
        }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        if !self.spawning {
            self.holds.launch_ended(self.token);
        }
    }
}

/// A workspace held for removal: its directory and identity as recorded,
/// and who holds it.
#[derive(Clone, Debug)]
struct HeldDir {
    dir: PathBuf,
    dir_id: DirId,
    holder: Holder,
}

impl Holds {
    fn lock(&self) -> std::sync::MutexGuard<'_, HoldState> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether workspace `id` is held for removal.
    pub fn held(&self, id: &str) -> bool {
        self.lock().held.contains_key(id)
    }

    /// Workspace `id` (at `dir`, identity `dir_id`) held by `holder`, and
    /// in the same step the sessions and the launches in flight it must
    /// not run under; none when it is held already.
    pub(super) fn hold(
        &self,
        id: &str,
        dir: PathBuf,
        dir_id: DirId,
        holder: Holder,
    ) -> Option<Vec<LiveSession>> {
        let mut state = self.lock();
        if state.held.contains_key(id) {
            return None;
        }
        state.held.insert(
            id.to_string(),
            HeldDir {
                dir,
                dir_id,
                holder,
            },
        );
        let mut live = state.live.clone();
        live.extend(state.launching.values().cloned());
        Some(live)
    }

    /// Workspace `id` no longer held by `holder`.
    pub(super) fn release(&self, id: &str, holder: &Holder) {
        let mut state = self.lock();
        if state.held.get(id).is_some_and(|h| h.holder == *holder) {
            state.held.remove(id);
        }
    }

    /// Every hold of `holder` let go.
    fn release_all(&self, holder: &Holder) {
        self.lock().held.retain(|_, h| h.holder != *holder);
    }

    /// A launch into `launch`'s directory in flight: its token
    /// ([`Holds::launch_ended`]).
    pub fn launch_started(&self, launch: LiveSession) -> u64 {
        let mut state = self.lock();
        state.next += 1;
        let token = state.next;
        state.launching.insert(token, launch);
        token
    }

    /// Launch `token` no longer in flight (its session, if it started, is
    /// one of the sessions by now: [`Holds::add_live`]).
    pub fn launch_ended(&self, token: u64) {
        self.lock().launching.remove(&token);
    }

    /// A session (or launch) the bridge just learned of.
    pub fn add_live(&self, session: LiveSession) {
        self.lock().live.push(session);
    }

    /// The sessions and launches as the bridge sees them now (each pass).
    pub fn set_live(&self, live: Vec<LiveSession>) {
        self.lock().live = live;
    }

    /// The sessions and launches as the bridge last saw them, with the
    /// launches in flight now (what the start's settling must not run
    /// under, `prepare::settle`).
    pub fn live_now(&self) -> Vec<LiveSession> {
        let state = self.lock();
        let mut live = state.live.clone();
        live.extend(state.launching.values().cloned());
        live
    }

    /// Workspace `id` at `dir` (made yet or not) held as by a delete
    /// (tests).
    #[cfg(test)]
    pub fn hold_for_test(&self, id: &str, dir: &Path) {
        let dir_id = std::fs::symlink_metadata(dir)
            .map(|m| DirId::of(&m))
            .unwrap_or(DirId {
                dev: 0,
                ino: 0,
                born: None,
            });
        self.hold(id, dir.to_path_buf(), dir_id, Holder::Delete("test".into()));
    }

    /// Workspace `id`'s test hold let go (tests).
    #[cfg(test)]
    pub fn release_for_test(&self, id: &str) {
        self.release(id, &Holder::Delete("test".into()));
    }

    /// Whether a launch registered with `token` is still in flight (tests).
    #[cfg(test)]
    pub fn in_flight(&self, token: u64) -> bool {
        self.lock().launching.contains_key(&token)
    }

    /// Whether `launch` would run in a workspace held for removal
    /// ([`contains`]). Blocking (the disk, outside the lock).
    pub fn holding(&self, launch: &LiveSession) -> bool {
        let held: Vec<(String, HeldDir)> = self
            .lock()
            .held
            .iter()
            .map(|(id, h)| (id.clone(), h.clone()))
            .collect();
        held.iter()
            .any(|(id, h)| contains(id, &h.dir, &h.dir_id, launch))
    }
}

/// A plain workspace's content, its marker apart ([`plain_content`]): every
/// entry but a directory holding something (a file, a symlink, an empty
/// directory as `name/`), the first [`MAX_LISTED`] by name, and how many
/// (`cut`: more than [`MAX_WALK`] were read, so the count is a lower bound);
/// `digest` covers every entry read, its name, size, inode and its
/// modification and change times (what a removal compares just before,
/// [`remove`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PlainList {
    pub entries: Vec<String>,
    pub count: usize,
    pub cut: bool,
    pub digest: [u8; 32],
}

/// `dir`'s content ([`PlainList`]), depth first by name, never following a
/// symlink. Blocking.
pub fn plain_content(dir: &Path) -> std::io::Result<PlainList> {
    use sha2::{Digest, Sha256};
    let mut list = PlainList::default();
    let mut digest = Sha256::new();
    let mut visited = 0;
    // Each entry still to look at: its path, its name under `dir`, and its
    // `lstat` (in reverse order: popped by name).
    let mut stack = children(dir, "", true)?;
    while let Some((path, rel, meta)) = stack.pop() {
        visited += 1;
        if visited > MAX_WALK {
            list.cut = true;
            break;
        }
        digest.update(rel.as_bytes());
        digest.update([0, u8::from(meta.is_dir())]);
        digest.update(meta.len().to_le_bytes());
        digest.update(meta.mtime().to_le_bytes());
        digest.update(meta.mtime_nsec().to_le_bytes());
        digest.update(meta.ctime().to_le_bytes());
        digest.update(meta.ctime_nsec().to_le_bytes());
        digest.update(meta.ino().to_le_bytes());
        if !meta.is_dir() {
            list.note(rel);
            continue;
        }
        let inside = children(&path, &rel, false)?;
        if inside.is_empty() {
            list.note(format!("{rel}/"));
        }
        stack.extend(inside);
    }
    list.digest = digest.finalize().into();
    Ok(list)
}

/// What `dir` (named `rel` under the workspace) holds, in reverse name
/// order, each with its `lstat`; `top`: the workspace itself, its marker
/// left out.
fn children(
    dir: &Path,
    rel: &str,
    top: bool,
) -> std::io::Result<Vec<(PathBuf, String, std::fs::Metadata)>> {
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
            let meta = std::fs::symlink_metadata(&path)?;
            let text = name.to_string_lossy();
            let rel = match rel {
                "" => text.into_owned(),
                rel => format!("{rel}/{text}"),
            };
            Ok((path, rel, meta))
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
    /// unpushed and Git able to tell, or a plain one empty. A listing cut at
    /// its bound is [`TOO_MUCH`].
    pub fn reason(&self) -> Option<Cow<'static, str>> {
        match self {
            Self::Git { work, .. } if work.unknown => Some(GIT_UNREAD.into()),
            Self::Git { list, .. } if list.files_cut => Some(TOO_MUCH.into()),
            Self::Git { list, fetched, .. } => match list.reason() {
                Some(reason) => Some(reason.into()),
                None if !fetched => Some(NOT_FETCHED.into()),
                None => None,
            },
            Self::Plain(list) if list.cut => Some(TOO_MUCH.into()),
            Self::Plain(list) => list.reason().map(Cow::Owned),
            Self::Unknown(why) => Some(Cow::Borrowed(why)),
        }
    }

    /// Whether a discard may remove it: what it discards was listed whole
    /// (never when Git or the disk couldn't tell, nor a listing cut at its
    /// bound).
    pub fn listed(&self) -> bool {
        match self {
            Self::Git { work, list, .. } => !work.unknown && !list.files_cut,
            Self::Plain(list) => !list.cut,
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

impl Checked {
    /// Its bare clone's name in Atem's store, for a Git workspace.
    pub fn clone_name(&self) -> Option<&str> {
        self.clone.as_ref().map(|c| c.bare_name.as_str())
    }
}

/// Steps 1 and 2 of a removal (the module's order) for `row` (as last
/// read): a created workspace under a root configured now (a record whose
/// root isn't is never followed to another for a removal), its directory
/// checked on disk (`WorkspaceStore::validated`: a gone one retired), with
/// `scope_key` the project key a scoped caller's scope was compared with
/// still its directory's (read again, ruling R10: [`PROJECT_CHANGED`] when
/// it differs or can't be read), its content proving it, no session of
/// `sessions` in it (checked before its clone's hold is waited for), and,
/// under that hold, the clone's registry listing it. A Git workspace's
/// clone stays held while the result lives. Blocking.
pub fn check(
    db: &WorkspaceDb,
    roots: &Roots,
    git: &Git,
    row: &WorkspaceRow,
    scope_key: Option<&str>,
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
    if let Some(key) = scope_key {
        match project_key(&at) {
            KeyRead::Read(now) | KeyRead::NoGit(now) if now == key => {}
            _ => return Err(Refusal::Busy(PROJECT_CHANGED.into())),
        }
    }
    match row.state {
        WorkspaceState::Ready => {}
        WorkspaceState::Preparing => return Err(Refusal::Busy(PREPARING.into())),
        WorkspaceState::Failed => return Err(Refusal::Forbidden(NOT_CREATED)),
        WorkspaceState::Deleted => return Err(Refusal::Forbidden(NO_SUCH_WORKSPACE)),
    }
    let repos = db.repos();
    // Its content: one of Atem's clones of its repo by the record's names,
    // or its marker with no `.git` on the way (the clone's registry is read
    // below, under its hold).
    let info = match &row.repo {
        Some(repo) => Some(
            atem_clone_of(at.dir(), repos)
                .filter(|info| {
                    info.bare_name == bare_name(repo)
                        && row.clone.as_ref().is_some_and(|c| {
                            c.bare == info.bare_name && c.worktree == info.worktree_name
                        })
                })
                .ok_or(Refusal::Forbidden(NOT_CREATED))?,
        ),
        None => {
            if marker_id(at.dir()).as_deref() != Some(row.id.as_str()) || git_on_the_way(&at) {
                return Err(Refusal::Forbidden(NOT_CREATED));
            }
            None
        }
    };
    // A session in it: refused before waiting for its clone (a preparation
    // may hold it), so a delete that will refuse holds no launch meanwhile.
    if holds_session(&row, &at, sessions) {
        return Err(Refusal::Busy(SESSION_RUNS.into()));
    }
    let clone = match info {
        Some(info) => {
            let held = hold(&info.bare);
            let entry = match git.worktrees(&info.bare) {
                Ok(list) => list
                    .into_iter()
                    .find(|w| w.is_at(at.dir()))
                    .ok_or(Refusal::Forbidden(NOT_CREATED))?,
                // A clone Git refuses to read: not Atem's to judge.
                Err(GitError::Failed { .. }) => return Err(Refusal::Forbidden(NOT_CREATED)),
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
        None => None,
    };
    Ok(Checked { row, at, clone })
}

/// Step 3: what removing `checked` would lose ([`Safety`]), a Git
/// workspace's judged after every branch of its remote was fetched, those
/// gone pruned (its view of "on some remote branch" current: no stale
/// remote-tracking ref vouches for a commit), and, for one made from a tag,
/// that tag fetched again (what the commit it started from reaches counts
/// as pushed only while the tag still names it: [`TagStart`]; a tag that
/// can't be fetched, gone upstream included, leaves it out), its clone
/// held. Blocking (Git, the disk).
pub fn safety(git: &Git, checked: &Checked) -> Safety {
    match &checked.clone {
        Some(clone) => {
            let fetched = match git.fetch_branches(&clone.bare) {
                Ok(()) => true,
                Err(error) => {
                    eprintln!(
                        "atem runtime: workspace {}: its remote couldn't be fetched ({})",
                        checked.row.id,
                        one_line(&error.to_string())
                    );
                    false
                }
            };
            let start = TagStart::of(&checked.row).filter(|start| {
                match git.fetch_ref(&clone.bare, &RefName::Tag(start.tag.to_string())) {
                    Ok(()) => true,
                    Err(error) => {
                        eprintln!(
                            "atem runtime: workspace {}: its tag couldn't be fetched; judged without its start ({})",
                            checked.row.id,
                            one_line(&error.to_string())
                        );
                        false
                    }
                }
            });
            let (work, list) = GitWork::listed(
                &checked.at,
                git.other,
                Instant::now() + git.fetch,
                git.groups.as_ref(),
                start,
            );
            Safety::Git {
                work,
                list,
                fetched,
            }
        }
        None => match plain_content(checked.at.dir()) {
            Ok(list) => Safety::Plain(list),
            Err(_) => Safety::Unknown(CONTENT_UNREAD),
        },
    }
}

/// How a removal ended ([`remove`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Removed {
    /// Nothing of it left.
    Whole,
    /// Gone from its place, but its tombstone couldn't be removed whole:
    /// what remains (where, and why).
    Partly(String),
}

/// Step 4: `checked` removed, just before which its identity and content
/// are checked again (a plain directory's content listed again once set
/// aside, a Git workspace's `git status` and `HEAD` read again, each the
/// same as `safety` judged, else [`CONTENT_CHANGED`] and nothing
/// removed), and no filesystem is mounted
/// at or under it. A Git worktree is unlocked and removed by Git
/// (`--force` only when `discard` and it holds uncommitted work); its
/// branch deleted when the create named one, its tip still the
/// workspace's commit (`update-ref -d`, compare and delete) and no other
/// worktree on it. A plain directory goes through its tombstone. Its record
/// is the caller's. Blocking.
pub fn remove(
    git: &Git,
    roots: &Roots,
    checked: &Checked,
    safety: &Safety,
    discard: bool,
) -> Result<Removed, Refusal> {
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
    match mounted_under(at.dir()) {
        Ok(None) => {}
        Ok(Some(mount)) => {
            eprintln!(
                "atem runtime: workspace {} not removed: a filesystem is mounted at {}",
                row.id,
                one_line(&mount.to_string_lossy())
            );
            return Err(Refusal::Busy(MOUNTED.into()));
        }
        Err(error) => {
            eprintln!(
                "atem runtime: workspace {} not removed: the mounts couldn't be read ({error})",
                row.id
            );
            return Err(Refusal::Busy(MOUNTED.into()));
        }
    }
    // What can't be listed whole can't be compared either.
    if safety.reason().as_deref() == Some(TOO_MUCH) {
        return Err(Refusal::Busy(TOO_MUCH.into()));
    }
    match &checked.clone {
        Some(clone) => {
            // Its status and `HEAD` as judged (a commit made since stops
            // it, discard or not).
            if let Safety::Git { list, .. } = safety
                && !GitWork::still(at, list, git.other, git.groups.as_ref())
            {
                return Err(Refusal::Busy(CONTENT_CHANGED.into()));
            }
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
            if let (Some(branch), Some(head)) = (&row.branch, &clone.entry.head)
                && matches!(git.branch_checked_out(&clone.bare, branch), Ok(false))
                && git.branch_tip(&clone.bare, branch).ok().flatten().as_ref() == Some(head)
                && let Err(error) = git.branch_delete_at(&clone.bare, branch, head)
            {
                eprintln!(
                    "atem runtime: workspace {}: its branch couldn't be deleted ({})",
                    row.id,
                    one_line(&error.to_string())
                );
            }
            Ok(Removed::Whole)
        }
        None => {
            let judged = match safety {
                Safety::Plain(list) => list,
                _ => return Err(Refusal::Busy(CONTENT_UNREAD.into())),
            };
            remove_plain(roots, row, at, judged)
        }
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

/// The first mount point at or under `dir` (Linux: `/proc/self/mountinfo`,
/// a bind mount of the same device included); none elsewhere, where the
/// removal's device check is what stops at a mount ([`remove_tree`]).
pub(super) fn mounted_under(dir: &Path) -> std::io::Result<Option<PathBuf>> {
    #[cfg(target_os = "linux")]
    {
        Ok(mount_under_in(&std::fs::read("/proc/self/mountinfo")?, dir))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        Ok(None)
    }
}

/// The first mount point `mountinfo` (its bytes: a mount point elsewhere on
/// the host needn't be UTF-8) lists at or under `dir`, compared as bytes.
#[cfg(target_os = "linux")]
pub(super) fn mount_under_in(mountinfo: &[u8], dir: &Path) -> Option<PathBuf> {
    mountinfo
        .split(|b| *b == b'\n')
        .filter_map(|line| line.split(|b| *b == b' ').nth(4))
        .map(unescape_mount)
        .find(|mount| mount.starts_with(dir))
}

/// A mount point as `mountinfo` writes it (space, tab, newline and
/// backslash as `\ooo`), as bytes.
#[cfg(target_os = "linux")]
pub(super) fn unescape_mount(bytes: &[u8]) -> PathBuf {
    use std::os::unix::ffi::OsStringExt;
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes
            .get(i + 1..i + 4)
            .filter(|o| bytes[i] == b'\\' && o.iter().all(|b| (b'0'..=b'7').contains(b)));
        match octal {
            Some(o) => {
                out.push(o.iter().fold(0u8, |n, d| n.wrapping_mul(8) + (d - b'0')));
                i += 4;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

/// A plain workspace removed through its tombstone: renamed beside its
/// place (`.atem-removing-<ws-id>`; one left by a stopped removal swept
/// first), found there as the same directory holding what was `judged`
/// (else put back, [`CONTENT_CHANGED`]), then removed, its marker last. A
/// removal that fails part way leaves the tombstone (`Partly`: the next
/// start's sweep goes on); the workspace is gone from its place all the
/// same.
fn remove_plain(
    roots: &Roots,
    row: &WorkspaceRow,
    at: &Resolved,
    judged: &PlainList,
) -> Result<Removed, Refusal> {
    let (parent, tomb) = tombstone_of(roots, row).ok_or(Refusal::Busy(CHANGED.into()))?;
    if std::fs::symlink_metadata(&tomb).is_ok() {
        match sweep_one(&parent, &tomb, &row.id) {
            Swept::Removed => {}
            Swept::NotProven => {
                eprintln!(
                    "atem runtime: workspace {}: not removed: a tombstone of its name that doesn't prove Atem made it is in the way",
                    row.id
                );
                return Err(Refusal::Busy(CHANGED.into()));
            }
            Swept::Failed(error) => {
                eprintln!(
                    "atem runtime: workspace {}: not removed: an earlier tombstone of it couldn't be removed ({error})",
                    row.id
                );
                return Err(Refusal::Busy(NOT_REMOVED.into()));
            }
        }
    }
    if let Err(error) = std::fs::rename(at.dir(), &tomb) {
        eprintln!(
            "atem runtime: workspace {}: its directory couldn't be set aside ({error})",
            row.id
        );
        return Err(Refusal::Busy(NOT_REMOVED.into()));
    }
    let same = std::fs::symlink_metadata(&tomb)
        .is_ok_and(|meta| meta.is_dir() && DirId::of(&meta).same(&at.id()));
    if !same {
        // Another directory came between: put back where it was.
        put_back(&tomb, at.dir(), &row.id);
        return Err(Refusal::Busy(CHANGED.into()));
    }
    if plain_content(&tomb).ok().as_ref() != Some(judged) {
        // Written to since it was judged: back in its place, untouched.
        put_back(&tomb, at.dir(), &row.id);
        return Err(Refusal::Busy(CONTENT_CHANGED.into()));
    }
    match remove_marked(&tomb) {
        Ok(()) => Ok(Removed::Whole),
        Err(error) => Ok(Removed::Partly(format!(
            "{} ({error})",
            one_line(&tomb.to_string_lossy())
        ))),
    }
}

/// A directory set aside as `tomb` put back at `dir`; where that fails,
/// renamed to `.atem-kept-<id>` beside it (a name no sweep removes), so a
/// directory that changed never stays a tombstone; one `runtime.log` line.
pub(super) fn put_back(tomb: &Path, dir: &Path, id: &str) {
    let Err(error) = std::fs::rename(tomb, dir) else {
        return;
    };
    let kept = (0..8).find_map(|n| {
        let name = match n {
            0 => format!("{KEPT}{id}"),
            n => format!("{KEPT}{id}-{n}"),
        };
        let kept = tomb.with_file_name(name);
        std::fs::rename(tomb, &kept).ok().map(|()| kept)
    });
    match kept {
        Some(kept) => eprintln!(
            "atem runtime: workspace {id}: it changed while being removed and couldn't be put back ({error}); kept at {}",
            one_line(&kept.to_string_lossy())
        ),
        None => eprintln!(
            "atem runtime: workspace {id}: it changed while being removed and couldn't be put back or set aside ({error}); left at {}",
            one_line(&tomb.to_string_lossy())
        ),
    }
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

/// What [`sweep_one`] met.
#[derive(Debug)]
enum Swept {
    Removed,
    /// Nothing proves Atem made it: kept.
    NotProven,
    /// Proven, but its removal failed again: kept for the next start.
    Failed(std::io::Error),
}

/// Tombstone `tomb` of workspace `id` (in `parent`) removed when its
/// content proves Atem made it (a directory of this user's, its marker
/// naming `id`, no `.git` in it nor from `parent` up to its root).
fn sweep_one(parent: &Resolved, tomb: &Path, id: &str) -> Swept {
    let proven = std::fs::symlink_metadata(tomb).is_ok_and(|meta| {
        meta.is_dir() && !meta.file_type().is_symlink() && meta.uid() == unsafe { libc::getuid() }
    }) && marker_id(tomb).as_deref() == Some(id)
        && git_entry(tomb) == Some(false)
        && !git_on_the_way(parent);
    if !proven {
        return Swept::NotProven;
    }
    match remove_marked(tomb) {
        Ok(()) => Swept::Removed,
        Err(error) => Swept::Failed(error),
    }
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
        match sweep_one(&parent, &tomb, &row.id) {
            Swept::Removed => eprintln!(
                "atem runtime: workspace {}: what its removal left removed",
                row.id
            ),
            Swept::Failed(error) => eprintln!(
                "atem runtime: workspace {}: what its removal left couldn't be removed again ({error}); kept at {} for the next start",
                row.id,
                one_line(&tomb.to_string_lossy())
            ),
            Swept::NotProven if row.reason.as_deref() == Some(PARTLY_REMOVED) => eprintln!(
                "atem runtime: workspace {}: what its partial removal left is kept at {} (its marker went first; remove it by hand)",
                row.id,
                one_line(&tomb.to_string_lossy())
            ),
            Swept::NotProven => eprintln!(
                "atem runtime: workspace {}: a tombstone beside its place kept (its content doesn't prove Atem made it)",
                row.id
            ),
        }
    }
}

/// At a start (`prepare::settle`): each `ready` created Git workspace's
/// worktree locked again where a removal stopped between its unlock and
/// its removal left it unlocked (so neither Git's prune nor anyone else's
/// drops it); one line each. Each clone held while it is read. Blocking.
pub fn relock(roots: &Roots, git: &Git, db: &WorkspaceDb) {
    let Ok(rows) = db.store().list() else {
        return;
    };
    let mut by_clone: HashMap<String, Vec<(String, PathBuf)>> = HashMap::new();
    for row in rows {
        if row.kind != WorkspaceKind::Created || row.state != WorkspaceState::Ready {
            continue;
        }
        if let (Some(clone), Some(dir)) = (&row.clone, roots.dir_of(&row.root, &row.path)) {
            by_clone
                .entry(clone.bare.clone())
                .or_default()
                .push((row.id, dir));
        }
    }
    for (bare, workspaces) in by_clone {
        let bare = db.repos().join(bare);
        let _held = hold(&bare);
        let Ok(list) = git.worktrees(&bare) else {
            continue;
        };
        for (id, dir) in workspaces {
            if list.iter().any(|w| !w.locked && w.is_at(&dir))
                && git.worktree_lock(&bare, &dir).is_ok()
            {
                eprintln!("atem runtime: workspace {id}: its worktree locked again");
            }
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

/// A workspace for `runtime.log` (designs/agent-workspaces.md §6, "Who did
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

/// What a discard of `safety` loses, for `runtime.log` (each line after
/// `atem runtime: workspace <id> discarding: `): that its remote couldn't
/// be fetched (what was judged rests on the last fetched view), the
/// uncommitted entries and the unpushed commits (a plain workspace's
/// files), [`MAX_LISTED`] of each and how many more.
pub fn discard_lines(safety: &Safety) -> Vec<String> {
    let mut lines = Vec::new();
    let list = |lines: &mut Vec<String>,
                kind: &str,
                items: &[String],
                count: usize,
                cut: bool,
                more: &str| {
        for item in items {
            lines.push(format!("{kind}: {}", one_line(item)));
        }
        if count > items.len() || cut {
            let plus = if cut { "+" } else { "" };
            lines.push(format!("and {}{plus} more {more}", count - items.len()));
        }
    };
    match safety {
        Safety::Git {
            list: l, fetched, ..
        } => {
            if !fetched {
                lines.push("its ref couldn't be fetched; judged on the last fetched view".into());
            }
            let (files, cut) = (&l.files, l.files_cut);
            list(
                &mut lines,
                "uncommitted",
                files,
                l.file_count,
                cut,
                "uncommitted files",
            );
            let commits = &l.commits;
            list(
                &mut lines,
                "unpushed",
                commits,
                l.commit_count,
                false,
                "unpushed commits",
            );
        }
        Safety::Plain(l) => list(&mut lines, "file", &l.entries, l.count, l.cut, "files"),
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
    /// For a caller scoped to `projects`, the project key its scope was
    /// compared with (read again, [`check`]).
    pub project: Option<String>,
    /// The sessions when it was asked, and the launches under way.
    pub sessions: Vec<LiveSession>,
    /// Unix ms on the host's wall clock.
    pub now: u64,
    /// Set once the pass gave it up ([`LIFECYCLE_DEADLINE`]): it then
    /// removes nothing (its answer was [`NOT_ENDED`]).
    pub abandoned: Abandoned,
}

/// Whether the pass gave a job up past [`LIFECYCLE_DEADLINE`] (its thread
/// still running): it then removes nothing more.
#[derive(Clone, Debug, Default)]
pub struct Abandoned(std::sync::Arc<std::sync::atomic::AtomicBool>);

impl Abandoned {
    pub(super) fn set(&self) {
        self.0.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn is_set(&self) -> bool {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Set (tests).
    #[cfg(test)]
    pub fn set_for_test(&self) {
        self.set();
    }
}

/// `plan`'s workspace removed (the module's order): refused at the first
/// step that doesn't hold; a workspace not safe to remove only with
/// `discard`, once what it discards was listed (in `runtime.log`, before
/// anything goes). Its record `deleted` ([`DELETED`], [`DISCARDED`] when
/// work went, [`PARTLY_REMOVED`] when what it set aside couldn't be removed
/// whole) with the request, and `runtime.log` lines. Blocking.
pub fn delete(plan: &DeletePlan) -> Result<(), Refusal> {
    let db = WorkspaceDb::open(&plan.state).map_err(|_| Refusal::Busy(RECORDS_FAILED.into()))?;
    let checked = check(
        &db,
        &plan.roots,
        &plan.git,
        &plan.row,
        plan.project.as_deref(),
        &plan.sessions,
    )?;
    let safety = safety(&plan.git, &checked);
    if let Some(reason) = safety.reason()
        && (!plan.discard || !safety.listed())
    {
        return Err(Refusal::Busy(reason));
    }
    let id = &checked.row.id;
    // Work goes, or what was judged rests on a remote it couldn't fetch.
    let discarding = plan.discard
        && (safety.holds_work() || matches!(safety, Safety::Git { fetched: false, .. }));
    if discarding {
        for line in discard_lines(&safety) {
            eprintln!("atem runtime: workspace {id} discarding: {line}");
        }
    }
    if plan.abandoned.is_set() {
        return Err(Refusal::Busy(NOT_ENDED.into()));
    }
    let removed = match remove(&plan.git, &plan.roots, &checked, &safety, plan.discard) {
        Ok(removed) => removed,
        Err(refusal) => {
            if discarding {
                eprintln!("atem runtime: workspace {id} not removed: nothing was discarded");
            }
            return Err(refusal);
        }
    };
    if let Some(name) = checked.clone_name() {
        let _ = db.store().clone_not_empty(name);
    }
    let request = DeleteRequest {
        request_id: plan.request_id.clone(),
        workspace_id: id.clone(),
        discard: plan.discard,
        principal: plan.principal.clone(),
        at: plan.now,
    };
    let reason = match &removed {
        Removed::Partly(_) => PARTLY_REMOVED,
        Removed::Whole if discarding => DISCARDED,
        Removed::Whole => DELETED,
    };
    if let Err(error) = db.store().mark_deleted(id, reason, Some(&request)) {
        eprintln!(
            "atem runtime: workspace {id} removed, but its record couldn't be marked deleted ({error})"
        );
        return Err(Refusal::Busy(RECORDS_FAILED.into()));
    }
    let creator = checked.row.created_by.as_deref().unwrap_or("unknown");
    let how = if discarding {
        "deleted, its work discarded,"
    } else {
        "deleted"
    };
    eprintln!(
        "atem runtime: workspace {} {how} by {}; created by {creator}",
        described(&checked.row),
        one_line(&plan.principal)
    );
    if let Removed::Partly(what) = &removed {
        eprintln!("atem runtime: workspace {id} partly removed: {what}");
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
/// them ([`expiry_due`], none with a session in it then), the sessions
/// then, the holds it takes each of them under as it handles it, and what
/// the clones' pruning needs.
#[derive(Clone)]
pub struct ExpiryPlan {
    pub state: PathBuf,
    pub roots: Roots,
    pub git: Git,
    pub due: Vec<WorkspaceRow>,
    pub sessions: Vec<LiveSession>,
    pub holds: Holds,
    pub now: u64,
    pub idle_days: u32,
    /// Set once the pass gave it up: it then removes nothing more.
    pub abandoned: Abandoned,
}

/// What became of a workspace the expiry looked at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expired {
    /// Removed, its record `deleted` ([`EXPIRED`], or [`PARTLY_REMOVED`]).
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
/// workspace due held while it is handled (and only then: a launch into
/// another isn't held back meanwhile), checked as a delete without
/// `discard` is, then removed when safe (its record `deleted` as
/// [`EXPIRED`], a `runtime.log` line naming it, its place, repo, ref and
/// the principal that created it), or kept with its reason set (checked
/// again the next day); then the bare clones no worktree has used for
/// `idle_days` pruned ([`prune_bare`]). Blocking.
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
        &plan.abandoned,
    );
    report
}

/// A hold of [`Holds`] let go when dropped.
struct Release<'a> {
    holds: &'a Holds,
    id: &'a str,
    holder: Holder,
}

impl Drop for Release<'_> {
    fn drop(&mut self) {
        self.holds.release(self.id, &self.holder);
    }
}

fn expire_one(db: &WorkspaceDb, plan: &ExpiryPlan, row: &WorkspaceRow) -> Expired {
    let Some(dir) = plan.roots.dir_of(&row.root, &row.path) else {
        return Expired::Skipped(NOT_CREATED.into());
    };
    // Held from here (no launch goes in), with the sessions and launches
    // in flight now.
    let Some(live) = plan.holds.hold(&row.id, dir, row.dir_id, Holder::Expiry) else {
        return Expired::Skipped(BEING_DELETED.into());
    };
    let _release = Release {
        holds: &plan.holds,
        id: &row.id,
        holder: Holder::Expiry,
    };
    let mut sessions = plan.sessions.clone();
    sessions.extend(live);
    let checked = match check(db, &plan.roots, &plan.git, row, None, &sessions) {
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
    if plan.abandoned.is_set() {
        return Expired::Skipped("the expiry was given up".into());
    }
    let removed = match remove(&plan.git, &plan.roots, &checked, &safety, false) {
        Ok(removed) => removed,
        Err(Refusal::Busy(why)) => return Expired::Skipped(why),
        Err(Refusal::Forbidden(why)) => return Expired::Skipped(why.into()),
    };
    if let Some(name) = checked.clone_name() {
        let _ = db.store().clone_not_empty(name);
    }
    let reason = match &removed {
        Removed::Whole => EXPIRED,
        Removed::Partly(_) => PARTLY_REMOVED,
    };
    if let Err(error) = db.store().mark_deleted(&checked.row.id, reason, None) {
        eprintln!(
            "atem runtime: workspace {} removed, but its record couldn't be marked expired ({error})",
            checked.row.id
        );
        return Expired::Removed;
    }
    let creator = checked.row.created_by.as_deref().unwrap_or("unknown");
    eprintln!(
        "atem runtime: workspace {} expired after {} idle days; created by {creator}",
        described(&checked.row),
        plan.idle_days
    );
    if let Removed::Partly(what) = &removed {
        eprintln!(
            "atem runtime: workspace {} partly removed: {what}",
            checked.row.id
        );
    }
    Expired::Removed
}

/// Atem's bare clones in `repos` that no worktree has used for `idle_days`
/// (none with `idle_days` 0): each one's registry read (a vanished,
/// locked worktree's entry keeps its clone), when it was first found empty
/// recorded (`bare_clones`; a clone gone has its row dropped), and one
/// empty that long, which no live record names and which holds no work no
/// remote has (a local branch with commits on no remote branch, a stash:
/// kept, with a `runtime.log` line naming them), renamed to a tombstone in
/// the store and removed. A clone with a local branch is judged after every
/// branch of its remote was fetched, those gone pruned (as a delete's
/// safety is: no stale remote-tracking ref vouches for a branch's commits,
/// one deleted upstream unmerged or force-pushed included); one whose fetch
/// fails is kept, with a `runtime.log` line. So a branch squash-merged and
/// deleted upstream keeps its clone until the owner deletes the branch. One
/// with no local branch is judged with no fetch (a stash is no remote's
/// anyway). The next create of its repo clones again. Each clone held while
/// it is looked at, so no preparation uses it meanwhile. Once `abandoned`
/// is set (the pass gave the expiry up), nothing more is looked at or
/// removed: checked before each clone and again before its rename. The
/// clones pruned. Blocking.
pub fn prune_bare(
    git: &Git,
    repos: &Path,
    db: &WorkspaceDb,
    now: u64,
    idle_days: u32,
    abandoned: &Abandoned,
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
    let names: Vec<String> = clones.iter().map(|(name, _)| name.clone()).collect();
    let _ = store.clone_rows_only(&names);
    for (name, bare) in clones {
        if abandoned.is_set() {
            break;
        }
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
        // A local branch is judged on the remote as it is now.
        match git.has_local_branches(&bare) {
            Ok(false) => {}
            Ok(true) => {
                if let Err(error) = git.fetch_branches(&bare) {
                    eprintln!(
                        "atem runtime: workspaces: bare clone {name} kept: its remote couldn't be fetched to check its branches ({})",
                        one_line(&error.to_string())
                    );
                    continue;
                }
            }
            Err(_) => continue,
        }
        match git.local_work(&bare) {
            Ok(work) if work.is_empty() => {}
            Ok(work) => {
                eprintln!(
                    "atem runtime: workspaces: bare clone {name} kept: it holds {}",
                    one_line(&work.join(", "))
                );
                continue;
            }
            Err(_) => continue,
        }
        // Given up meanwhile (a fetch may have taken long): nothing goes.
        if abandoned.is_set() {
            break;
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

/// How long a delete may run before the pass gives it up (the expiry, all
/// its workspaces together, too), with a real margin over a delete's worst
/// case: waiting for
/// its clone behind a preparation (a clone's 10 minutes, a fetch's and a
/// worktree add's 2 each, their checks), then every branch fetched (10
/// minutes), its work listed (2), its worktree removed (5), the checks
/// between at 30 seconds each, about 35 minutes in all. One given up
/// answers [`NOT_ENDED`], removes nothing afterwards ([`Abandoned`]) and
/// keeps its workspace held until its thread ends.
pub const LIFECYCLE_DEADLINE: Duration = Duration::from_secs(60 * 60);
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
pub(super) enum Holder {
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
    /// Set if the pass gives it up (it then removes nothing).
    abandoned: Abandoned,
}

/// A delete's job ([`delete`]).
type DeleteJob = Job<Result<(), Refusal>>;

enum DeleteStage {
    Running(DeleteJob),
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

/// Why a delete didn't start ([`Lifecycle::start_delete`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotStarted {
    /// Its workspace is held already (another delete, the expiry).
    Held,
    /// No job can start now (too many given up still run).
    NoRoom,
}

/// The created workspaces' removals, each a job off the pass: the deletes
/// by request (their answers kept for the callers' retries), the daily
/// expiry, and the workspaces they hold ([`Holds`], shared with the
/// runtime's launches: no launch goes into one). Also what each Git
/// workspace was last read as (safe to remove or not: the expiry's and the
/// lists' reads), for `atem status`.
pub struct Lifecycle {
    budget: JobBudget,
    groups: Groups,
    deletes: HashMap<String, DeleteRun>,
    /// Deletes given up while their threads still run (their workspaces
    /// stay held until then): their request and workspace.
    given_up: Vec<(String, String, DeleteJob)>,
    expiry: Option<Job<ExpiryReport>>,
    /// The expiry running was given up past its deadline (its thread still
    /// runs, removing nothing more).
    expiry_given_up: Abandoned,
    next_expiry: Instant,
    holds: Holds,
    /// By workspace id: whether it was last read as not safe to remove.
    safety: HashMap<String, bool>,
}

impl Default for Lifecycle {
    fn default() -> Self {
        Self {
            budget: JobBudget::lasting(LIFECYCLE_DEADLINE),
            groups: Groups::default(),
            deletes: HashMap::new(),
            given_up: Vec::new(),
            expiry: None,
            expiry_given_up: Abandoned::default(),
            next_expiry: Instant::now() + EXPIRY_FIRST,
            holds: Holds::default(),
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
        self.holds.held(id)
    }

    /// The holds, shared with the runtime's launches.
    pub fn holds(&self) -> Holds {
        self.holds.clone()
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

    /// `plan` started off the pass, its workspace (at `dir`) held first,
    /// the sessions and launches in flight then added to those it must not
    /// run under; refused when it is held already, or no job can start.
    pub fn start_delete(&mut self, mut plan: DeletePlan, dir: PathBuf) -> Result<(), NotStarted> {
        plan.git.groups = Some(self.groups.clone());
        let (request, id) = (plan.request_id.clone(), plan.row.id.clone());
        let holder = Holder::Delete(request.clone());
        let live = self
            .holds
            .hold(&id, dir, plan.row.dir_id, holder.clone())
            .ok_or(NotStarted::Held)?;
        plan.sessions.extend(live);
        let abandoned = Abandoned::default();
        plan.abandoned = abandoned.clone();
        let (discard, principal) = (plan.discard, plan.principal.clone());
        let Some(job) = self.budget.spawn(move || delete(&plan)) else {
            self.holds.release(&id, &holder);
            return Err(NotStarted::NoRoom);
        };
        let run = DeleteRun {
            workspace_id: id,
            discard,
            principal,
            stage: DeleteStage::Running(job),
            abandoned,
        };
        self.deletes.insert(request, run);
        Ok(())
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

    /// `plan` started off the pass (it holds each workspace as it handles
    /// it); the next one a day later.
    pub fn start_expiry(&mut self, mut plan: ExpiryPlan) {
        plan.git.groups = Some(self.groups.clone());
        plan.holds = self.holds.clone();
        let abandoned = Abandoned::default();
        plan.abandoned = abandoned.clone();
        match self.budget.spawn(move || expire(&plan)) {
            Some(job) => {
                self.expiry = Some(job);
                self.expiry_given_up = abandoned;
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
                    release.push((request.clone(), run.workspace_id.clone()));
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
                    let id = run.workspace_id.clone();
                    run.abandoned.set();
                    self.given_up.push((request.clone(), id, job));
                    Err(Refusal::Busy(NOT_ENDED.into()))
                }
            };
            if answer.is_ok() {
                ended.changed = true;
                self.safety.remove(&run.workspace_id);
            }
            run.stage = DeleteStage::Done {
                answer,
                at: Instant::now(),
                given: None,
            };
        }
        self.given_up
            .retain_mut(|(request, id, job)| match job.poll() {
                Polled::Running => true,
                _ => {
                    release.push((request.clone(), id.clone()));
                    ended.changed = true;
                    false
                }
            });
        for (request, id) in release {
            self.holds.release(&id, &Holder::Delete(request));
        }
        self.deletes.retain(|_, run| run.kept());
        if let Some(job) = &mut self.expiry {
            let report = match job.poll() {
                Polled::Running => None,
                Polled::Ready(report) => Some(report),
                // Given up past its deadline: its holds kept until its
                // thread ends (its report then); gone again, it ended with
                // none.
                Polled::Gone if !self.expiry_given_up.is_set() => {
                    self.expiry_given_up.set();
                    None
                }
                Polled::Gone => Some(ExpiryReport::default()),
            };
            if let Some(report) = report {
                self.expiry = None;
                // Each released as it was handled: none left but one a
                // thread that stopped short held.
                self.holds.release_all(&Holder::Expiry);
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
            || !self.given_up.is_empty()
            || self
                .deletes
                .values()
                .any(|run| matches!(run.stage, DeleteStage::Running(_)))
    }

    /// Every Git call of theirs still running killed (an orderly stop).
    pub fn kill_running(&self) {
        self.groups.kill();
    }

    /// A lifecycle whose jobs start under `budget` (tests: one that starts
    /// none).
    #[cfg(test)]
    pub fn with_budget(budget: JobBudget) -> Self {
        Self {
            budget,
            ..Self::default()
        }
    }
}
