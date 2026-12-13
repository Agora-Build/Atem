//! The workspaces Atem has used or made: `runtime/workspaces.sqlite`.
//!
//! Bookkeeping only. A record is keyed by its directory's identity
//! ([`DirId`]) and spelled as first recorded, and both are checked on disk
//! again at every use ([`WorkspaceStore::validated`]): an identity can
//! change (a remount, a restore) or pass to another directory (a reused
//! inode), so what a directory is (created by Atem or not, its project) is
//! read from the directory ([`super::created`], [`super::project_key`]),
//! never from its record. A created workspace's record keeps what its
//! content proves (a clone's names in Atem's store, or its marker's id,
//! the record's own), and that content leads to its record first
//! ([`WorkspaceStore::enclosing`]), before any identity.
//!
//! A record holding an identity another directory has now gives it up
//! (re-stamped where its own path proves it, else retired, with a
//! `runtime.log` line once the retirement commits:
//! [`WorkspaceStore::displace`]), and a record whose content is found in a
//! directory of another identity never claims it
//! ([`WorkspaceStore::claim`]), so no directory waits on a record that
//! can't be its own (ruling R9). Only a record whose directory can't be
//! told from the one asked about (the same device and inode, no birth time
//! to compare, its own path refused now) makes a lookup wait
//! ([`StoreError::Busy`]). Retiring a record changes nothing on disk: Atem
//! stops managing that directory.
use anyhow::{Result, bail};
use atem_client::session::workspace::{
    RefName, WorkspaceKind, WorkspaceState, is_project_key, is_repo_key, is_workspace_id,
    reason_ok, ref_name_ok, rel_path_ok, root_ok,
};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::created::CloneInfo;
use super::{DirId, PathRefusal, Resolved, Roots, Where, atem_clone_of, git_on_the_way, marker_id};

/// A created Git workspace's clone, as its content names it: the bare
/// clone's name in Atem's store (`<slug>-<8 hex>.git`) and the worktree's
/// name in it ([`super::CloneInfo`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneName {
    pub bare: String,
    pub worktree: String,
}

/// A workspace Atem has used or made, as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceRow {
    pub id: String,
    /// The root as configured, as first recorded (or where its content
    /// was found last).
    pub root: String,
    /// Relative to the root, likewise; `""` for the root itself.
    pub path: String,
    /// The directory's identity when last checked.
    pub dir_id: DirId,
    pub kind: WorkspaceKind,
    /// The project key when recorded (a launch reads the directory's own,
    /// [`super::project_key`]).
    pub project: String,
    pub state: WorkspaceState,
    /// The ref a created Git workspace started from.
    pub git_ref: Option<RefName>,
    /// The branch it was created on, if the request named one.
    pub branch: Option<String>,
    /// The repo a created Git workspace is a worktree of.
    pub repo: Option<String>,
    /// A created Git workspace's clone, once its worktree is made: what
    /// its content proves. (A created non-Git workspace's proof is its
    /// marker, naming this record's id.)
    pub clone: Option<CloneName>,
    /// The principal that created it.
    pub created_by: Option<String>,
    /// Unix ms on the host's wall clock.
    pub created_at: u64,
    /// When a session last ran in it, Unix ms on the host's wall clock.
    pub last_used: u64,
    /// Why it failed, why it was deleted, or why it isn't safe to remove.
    pub reason: Option<String>,
    /// The repo's own agent configuration is loaded: false only for clones
    /// of repos with `agent_config = false`.
    pub agent_config: bool,
    /// The commit a created Git workspace's worktree started from (its ref
    /// as fetched then). For one made from a tag, what it reaches counts as
    /// pushed while that tag still names it (`TagStart`). None for one with
    /// no repo, or recorded before it was kept.
    pub start: Option<String>,
}

/// What a record's directory is now ([`WorkspaceStore::validated`]).
// One answer per use, never held in bulk: the size is no cost.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Validity {
    /// Its path resolves to its directory (the record as it is now, with
    /// the directory as checked).
    Current { row: WorkspaceRow, at: Resolved },
    /// Its directory is gone (the record is `deleted` now).
    Gone,
    /// Its path can't be checked now (at or above its root: an
    /// unconfigured root, a root that's missing or refused; under it: a
    /// directory another user owns or others may write, a permission or
    /// an I/O error): not usable, kept as it is.
    Unusable(PathRefusal),
}

/// Why a record couldn't be taken.
#[derive(Debug)]
pub enum StoreError {
    /// The database failed.
    Db(rusqlite::Error),
    /// A record that decides the answer can't be checked on disk now
    /// ([`Validity::Unusable`]): nothing was recorded; ask again later.
    Busy,
    /// A root itself, which is never a workspace: nothing was recorded.
    Root,
    /// `[workspaces] max` created workspaces exist: nothing was recorded.
    Full,
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError::Db(e)
    }
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Db(e) => write!(f, "workspace records: {e}"),
            Self::Busy => f.write_str("the workspace's record can't be checked"),
            Self::Root => f.write_str("a workspace root itself is no workspace"),
            Self::Full => f.write_str("the most workspaces Atem may create exist"),
        }
    }
}

impl std::error::Error for StoreError {}

/// The workspaces' file in the runtime's state directory.
pub const DB_FILE: &str = "workspaces.sqlite";
/// Atem's bare clones, in the runtime's state directory.
pub const REPOS_DIR: &str = "repos";

/// `<state>/repos`: Atem's bare clones, one per repo.
pub fn repos_dir(state: &Path) -> PathBuf {
    state.join(REPOS_DIR)
}

/// The `workspaces` table: one live record (not `deleted`) per directory
/// (device and inode) and per clone; deleted ones kept, so an id is never
/// reused. `dev`, `ino` and `born` (ns since the epoch) are stored as their
/// 64 bits (SQLite's integers are signed). `workspace_deletes`: each
/// `workspace_delete` that deleted a workspace, by its `request_id` (what
/// a retry is answered from; written with the record's `deleted`).
/// `bare_clones`: when each of Atem's bare clones was first found with no
/// worktree in its registry (`lifecycle::prune_bare`), until it has one
/// again or is pruned. A `workspaces` table made before `start` was kept
/// gains it ([`prepare`]), its rows none.
const TABLES: &str = "
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    root TEXT NOT NULL,
    path TEXT NOT NULL,
    dev INTEGER NOT NULL,
    ino INTEGER NOT NULL,
    born INTEGER,
    kind TEXT NOT NULL CHECK (kind IN ('existing','created')),
    project TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('preparing','ready','failed','deleted')),
    ref_kind TEXT CHECK (ref_kind IN ('branch','tag')),
    ref_name TEXT,
    branch TEXT,
    repo TEXT,
    clone_bare TEXT,
    clone_worktree TEXT,
    created_by TEXT,
    created_at INTEGER NOT NULL,
    last_used INTEGER NOT NULL,
    reason TEXT,
    agent_config INTEGER NOT NULL CHECK (agent_config IN (0,1)),
    start TEXT,
    CHECK ((ref_kind IS NULL) = (ref_name IS NULL)),
    CHECK (branch IS NULL OR ref_kind IS NOT NULL),
    CHECK ((clone_bare IS NULL) = (clone_worktree IS NULL)),
    CHECK (clone_bare IS NULL OR repo IS NOT NULL),
    CHECK (kind = 'created' OR (ref_kind IS NULL AND repo IS NULL
        AND created_by IS NULL AND agent_config = 1))
);
CREATE UNIQUE INDEX IF NOT EXISTS workspaces_live_dir
    ON workspaces(dev, ino) WHERE state != 'deleted';
CREATE UNIQUE INDEX IF NOT EXISTS workspaces_live_clone
    ON workspaces(clone_bare, clone_worktree)
    WHERE state != 'deleted' AND clone_bare IS NOT NULL;
CREATE TABLE IF NOT EXISTS workspace_deletes (
    request_id TEXT PRIMARY KEY,
    workspace_id TEXT NOT NULL,
    discard INTEGER NOT NULL CHECK (discard IN (0,1)),
    principal TEXT NOT NULL,
    at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bare_clones (
    name TEXT PRIMARY KEY,
    empty_since INTEGER NOT NULL
);
";

/// The workspaces table in `db`, made if missing (one made before `start`
/// was kept gains that column), in one IMMEDIATE transaction: two
/// connections opening the file at once never both add it.
pub fn prepare(db: &Connection) -> rusqlite::Result<()> {
    let tx = Transaction::new_unchecked(db, TransactionBehavior::Immediate)?;
    tx.execute_batch(TABLES)?;
    let has_start: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('workspaces') WHERE name='start')",
        [],
        |r| r.get(0),
    )?;
    if !has_start {
        tx.execute_batch("ALTER TABLE workspaces ADD COLUMN start TEXT")?;
    }
    tx.commit()
}

/// `runtime/workspaces.sqlite`: its own file, kept whatever happens to
/// the host-work store (a new host identity retires that one, never this).
pub struct WorkspaceDb {
    db: Connection,
    repos: PathBuf,
}

impl WorkspaceDb {
    /// `<state>/workspaces.sqlite`, made if missing, private as the
    /// host-work store is (the state directory 0700; the file 0600, this
    /// user's, never through a symlink), with its table; its records'
    /// clones in `<state>/repos` ([`repos_dir`]).
    pub fn open(state: &Path) -> Result<WorkspaceDb> {
        crate::runtime::worker::private_dir(state)?;
        let path = state.join(DB_FILE);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        let meta = file.metadata()?;
        if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } || meta.mode() & 0o077 != 0 {
            bail!("workspace database is not private");
        }
        let db = Connection::open(&path)?;
        db.execute_batch("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL;")?;
        db.busy_timeout(Duration::from_secs(5))?;
        prepare(&db)?;
        std::fs::File::open(state)?.sync_all()?;
        Ok(WorkspaceDb {
            db,
            repos: repos_dir(state),
        })
    }

    pub fn store(&self) -> WorkspaceStore<'_> {
        WorkspaceStore::new(&self.db, &self.repos)
    }

    /// Atem's bare clones (`<state>/repos`).
    pub fn repos(&self) -> &Path {
        &self.repos
    }
}

const COLUMNS: &str = "id, root, path, dev, ino, born, kind, project, state, ref_kind,
    ref_name, branch, repo, clone_bare, clone_worktree, created_by, created_at, last_used,
    reason, agent_config, start";
const COLUMN_COUNT: usize = 21;

fn kind_text(kind: WorkspaceKind) -> &'static str {
    match kind {
        WorkspaceKind::Existing => "existing",
        WorkspaceKind::Created => "created",
    }
}

fn state_text(state: WorkspaceState) -> &'static str {
    match state {
        WorkspaceState::Preparing => "preparing",
        WorkspaceState::Ready => "ready",
        WorkspaceState::Failed => "failed",
        WorkspaceState::Deleted => "deleted",
    }
}

/// A row of [`COLUMNS`] as stored, whatever its types.
fn raw_row(r: &rusqlite::Row) -> rusqlite::Result<Vec<Value>> {
    (0..COLUMN_COUNT).map(|i| r.get::<_, Value>(i)).collect()
}

/// A name in Atem's store: one component, no control character.
fn store_name_ok(name: &str) -> bool {
    (1..=255).contains(&name.len())
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.chars().any(char::is_control)
}

/// A stored row read strictly: each field of its form (the wire's
/// validators), the kind's fields consistent; `None` when it isn't.
fn parse_row(v: &[Value]) -> Option<WorkspaceRow> {
    let text = |i: usize| match &v[i] {
        Value::Text(s) => Some(s.clone()),
        _ => None,
    };
    let opt_text = |i: usize| match &v[i] {
        Value::Null => Some(None),
        Value::Text(s) => Some(Some(s.clone())),
        _ => None,
    };
    let int = |i: usize| match v[i] {
        Value::Integer(n) => Some(n),
        _ => None,
    };
    let id = text(0).filter(|id| is_workspace_id(id))?;
    let root = text(1).filter(|root| root_ok(root))?;
    let path = text(2).filter(|path| rel_path_ok(path, true))?;
    let dir_id = DirId {
        dev: int(3)? as u64,
        ino: int(4)? as u64,
        born: match v[5] {
            Value::Null => None,
            Value::Integer(n) => Some(n as u64),
            _ => return None,
        },
    };
    let kind = match text(6)?.as_str() {
        "existing" => WorkspaceKind::Existing,
        "created" => WorkspaceKind::Created,
        _ => return None,
    };
    // Empty: first recorded with its project unread ([`UNREAD_PROJECT`]),
    // never a key a reader could take.
    let project = text(7).filter(|p| p.is_empty() || is_project_key(p))?;
    let state = match text(8)?.as_str() {
        "preparing" => WorkspaceState::Preparing,
        "ready" => WorkspaceState::Ready,
        "failed" => WorkspaceState::Failed,
        "deleted" => WorkspaceState::Deleted,
        _ => return None,
    };
    let git_ref = match (opt_text(9)?, opt_text(10)?) {
        (None, None) => None,
        (Some(kind), Some(name)) => Some(match kind.as_str() {
            "branch" => RefName::Branch(name),
            "tag" => RefName::Tag(name),
            _ => return None,
        }),
        _ => return None,
    };
    let branch = opt_text(11)?;
    let repo = opt_text(12)?;
    let clone = match (opt_text(13)?, opt_text(14)?) {
        (None, None) => None,
        (Some(bare), Some(worktree)) if store_name_ok(&bare) && store_name_ok(&worktree) => {
            Some(CloneName { bare, worktree })
        }
        _ => return None,
    };
    let created_by = opt_text(15)?;
    let created_at = u64::try_from(int(16)?).ok()?;
    let last_used = u64::try_from(int(17)?).ok()?;
    let reason = opt_text(18)?;
    let agent_config = match int(19)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let start = opt_text(20)?;
    let fields_ok = git_ref.as_ref().is_none_or(RefName::valid)
        && branch.as_deref().is_none_or(ref_name_ok)
        && (branch.is_none() || git_ref.is_some())
        && repo.as_deref().is_none_or(is_repo_key)
        && (clone.is_none() || repo.is_some())
        && created_by
            .as_deref()
            .is_none_or(|p| !p.is_empty() && !p.chars().any(char::is_control))
        && reason.as_deref().is_none_or(reason_ok)
        && start
            .as_deref()
            .is_none_or(|c| repo.is_some() && super::git::is_commit_id(c))
        && (kind == WorkspaceKind::Created
            || (git_ref.is_none() && repo.is_none() && created_by.is_none() && agent_config));
    if !fields_ok {
        return None;
    }
    Some(WorkspaceRow {
        id,
        root,
        path,
        dir_id,
        kind,
        project,
        state,
        git_ref,
        branch,
        repo,
        clone,
        created_by,
        created_at,
        last_used,
        reason,
        agent_config,
        start,
    })
}

/// Whether this is the first `runtime.log` line of `kind` about record
/// `id`, in this process.
fn first_line(kind: &'static str, id: &str) -> bool {
    use std::sync::{Mutex, OnceLock};
    type Logged = Mutex<std::collections::HashSet<(&'static str, String)>>;
    static LOGGED: OnceLock<Logged> = OnceLock::new();
    LOGGED
        .get_or_init(Default::default)
        .lock()
        .map(|mut logged| logged.insert((kind, id.to_string())))
        .unwrap_or(false)
}

/// Tests: the records whose retirement `runtime.log` was told of, in order.
#[cfg(test)]
pub(super) static RETIREMENTS_LOGGED: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

/// One `runtime.log` line per unreadable record id, in this process.
fn log_unreadable(id: &str) {
    if first_line("unreadable", id) {
        eprintln!("atem runtime: workspaces: record {id:?} unreadable; left out");
    }
}

/// A raw row's id, for a log line.
fn id_text(raw: &[Value]) -> String {
    match raw.first() {
        Some(Value::Text(id)) => id.clone(),
        other => format!("{other:?}"),
    }
}

/// The project a record gets when it is first made for a directory whose
/// project couldn't be read (ruling R10): bookkeeping only, never shown or
/// compared (a list and a launch read the directory's own key), replaced
/// by the first key read ([`WorkspaceStore::set_project`]).
pub const UNREAD_PROJECT: &str = "";

/// Why a record became `deleted` when its directory was found gone, or
/// when it gave up a directory's identity it could no longer follow (its
/// `runtime.log` line says why).
pub const DIRECTORY_GONE: &str = "directory gone";
/// Why a created workspace's record became `deleted` when Atem removed it:
/// a `workspace_delete` that discarded nothing, one with `discard: true`
/// that discarded work, or the daily expiry (`lifecycle.rs`).
pub const DELETED: &str = "deleted";
pub const DISCARDED: &str = "discarded";
pub const EXPIRED: &str = "expired";
/// Why it became `deleted` when Atem removed it from its place but
/// couldn't remove what it set aside whole (`runtime.log` says what
/// remains; the next start's sweep goes on).
pub const PARTLY_REMOVED: &str = "partly removed";

/// A `workspace_delete` that deleted its workspace, as recorded
/// (`workspace_deletes`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeleteRequest {
    pub request_id: String,
    pub workspace_id: String,
    pub discard: bool,
    /// Its sender.
    pub principal: String,
    /// Unix ms on the host's wall clock.
    pub at: u64,
}

/// Whether `new` is `old`'s directory renumbered by a remount (Linux): the
/// same inode and birth time (both known), only the device changed.
fn remounted(old: &DirId, new: &DirId) -> bool {
    cfg!(target_os = "linux")
        && old.dev != new.dev
        && old.ino == new.ino
        && old.born.is_some()
        && old.born == new.born
}

/// Whether `old` and `new` are one directory by device, inode and a birth
/// time both have (Linux keeps birth times; elsewhere none is proven so).
fn born_proven(old: &DirId, new: &DirId) -> bool {
    cfg!(target_os = "linux") && old.born.is_some() && old.same(new) && old.born == new.born
}

/// The live record holding a directory, checked ([`WorkspaceStore::holder`]).
enum Held {
    No,
    Row(WorkspaceRow),
    /// Its path can't be checked now, and nothing tells its directory
    /// apart from the one asked about (no birth time to compare).
    Unusable(WorkspaceRow),
}

/// The workspace records in a connection ([`WorkspaceDb::store`]), and
/// where Atem's bare clones are (`repos`, to tell its created Git
/// workspaces by their content).
///
/// No write lock is held across a disk check (ruling R10's companion): an
/// operation reads what the disk says first ([`Probed`], before its
/// transaction opens), then opens a short IMMEDIATE transaction that reads
/// the records again and decides from them and from those facts; a fact the
/// transaction needs that wasn't read first is read live (a path other than
/// the ones the records led to).
pub struct WorkspaceStore<'a> {
    db: &'a Connection,
    repos: &'a Path,
    disk: RefCell<Probed>,
    /// The records this operation retired with a reason (`retire_logged`):
    /// their `runtime.log` lines, written once its transaction commits
    /// ([`WorkspaceStore::commit`]), never for a retirement rolled back.
    retired: RefCell<Vec<(String, String)>>,
}

/// What the disk said about the paths one operation looks at, read before
/// its transaction opened, and kept only until it ends.
#[derive(Default)]
struct Probed {
    /// A recorded `{root, path}` walked ([`Roots::recorded_where`]).
    wheres: HashMap<(String, String), Result<Resolved, (PathRefusal, Where)>>,
    /// A recorded `{root, path}` under a configured root ([`Roots::recorded`]).
    recorded: HashMap<(String, String), Result<Resolved, PathRefusal>>,
    /// A directory's Atem clone names.
    clones: HashMap<PathBuf, Option<CloneInfo>>,
    /// A directory's marker's id.
    markers: HashMap<PathBuf, Option<String>>,
    /// Whether what is read now is kept (before the transaction opens).
    keeping: bool,
    /// Tests: runs before each read of the disk.
    #[cfg(test)]
    hook: Option<std::rc::Rc<dyn Fn()>>,
}

/// An operation's [`Probed`] facts, forgotten when it ends.
struct ProbeScope<'s, 'a>(&'s WorkspaceStore<'a>);

impl Drop for ProbeScope<'_, '_> {
    fn drop(&mut self) {
        let mut disk = self.0.disk.borrow_mut();
        let hooked = std::mem::take(&mut *disk);
        #[cfg(test)]
        {
            disk.hook = hooked.hook;
        }
        #[cfg(not(test))]
        drop(hooked);
    }
}

impl<'a> WorkspaceStore<'a> {
    pub fn new(db: &'a Connection, repos_dir: &'a Path) -> Self {
        Self {
            db,
            repos: repos_dir,
            disk: RefCell::new(Probed::default()),
            retired: RefCell::new(Vec::new()),
        }
    }

    /// Tests: `hook` runs before each read of the disk.
    #[cfg(test)]
    pub fn on_disk_read(&self, hook: impl Fn() + 'static) {
        self.disk.borrow_mut().hook = Some(std::rc::Rc::new(hook));
    }

    /// An operation's facts start being kept (until its scope ends); no
    /// retirement of an earlier one that didn't commit is logged.
    fn probing(&self) -> ProbeScope<'_, 'a> {
        self.disk.borrow_mut().keeping = true;
        self.retired.borrow_mut().clear();
        ProbeScope(self)
    }

    /// `tx` (the operation's own, if it opened one) committed, then each
    /// retirement it holds logged ([`WorkspaceStore::retire_logged`]). In a
    /// transaction of the caller's (none here), they are logged now: the
    /// caller's to keep short and to commit.
    fn commit(&self, tx: Option<Transaction<'_>>) -> rusqlite::Result<()> {
        if let Some(tx) = tx {
            tx.commit()?;
        }
        for (id, why) in self.retired.borrow_mut().drain(..) {
            if first_line("retired", &id) {
                eprintln!("atem runtime: workspaces: record {id:?} retired: {why}");
                #[cfg(test)]
                RETIREMENTS_LOGGED
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(id);
            }
        }
        Ok(())
    }

    /// What is read from now on isn't kept: the transaction is open.
    fn probed(&self) {
        self.disk.borrow_mut().keeping = false;
    }

    #[cfg(test)]
    fn before_read(&self) {
        let hook = self.disk.borrow().hook.clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(not(test))]
    fn before_read(&self) {}

    /// [`Roots::recorded_where`], as probed before the transaction.
    fn where_of(
        &self,
        roots: &Roots,
        root: &str,
        path: &str,
    ) -> Result<Resolved, (PathRefusal, Where)> {
        let key = (root.to_string(), path.to_string());
        if let Some(hit) = self.disk.borrow().wheres.get(&key) {
            return hit.clone();
        }
        self.before_read();
        let found = roots.recorded_where(root, path);
        if self.disk.borrow().keeping {
            self.disk.borrow_mut().wheres.insert(key, found.clone());
        }
        found
    }

    /// [`Roots::recorded`], as probed before the transaction.
    fn recorded_of(&self, roots: &Roots, root: &str, path: &str) -> Result<Resolved, PathRefusal> {
        let key = (root.to_string(), path.to_string());
        if let Some(hit) = self.disk.borrow().recorded.get(&key) {
            return hit.clone();
        }
        self.before_read();
        let found = roots.recorded(root, path);
        if self.disk.borrow().keeping {
            self.disk.borrow_mut().recorded.insert(key, found.clone());
        }
        found
    }

    /// [`atem_clone_of`], as probed before the transaction.
    fn clone_of(&self, dir: &Path) -> Option<CloneInfo> {
        if let Some(hit) = self.disk.borrow().clones.get(dir) {
            return hit.clone();
        }
        self.before_read();
        let found = atem_clone_of(dir, self.repos);
        if self.disk.borrow().keeping {
            self.disk
                .borrow_mut()
                .clones
                .insert(dir.to_path_buf(), found.clone());
        }
        found
    }

    /// [`marker_id`] of `at`'s directory, as probed before the
    /// transaction; none when a `.git` is on its way up to its root
    /// ([`git_on_the_way`]): a repo's tree (a marker committed to it, a
    /// worktree checked out over one) never makes a directory look
    /// Atem-made (review M9).
    fn marker_of(&self, at: &Resolved) -> Option<String> {
        let dir = at.dir();
        if let Some(hit) = self.disk.borrow().markers.get(dir) {
            return hit.clone();
        }
        self.before_read();
        let found = marker_id(dir).filter(|_| !git_on_the_way(at));
        if self.disk.borrow().keeping {
            self.disk
                .borrow_mut()
                .markers
                .insert(dir.to_path_buf(), found.clone());
        }
        found
    }

    /// Reads, before any transaction, what checking `row` looks at: its
    /// recorded path, what that directory's content proves, and (for the
    /// directory it leads to, or a root re-spelled) the record holding that
    /// directory, down to a few levels (`displace`, `free_for`).
    fn prefetch_row(
        &self,
        roots: &Roots,
        row: &WorkspaceRow,
        depth: usize,
    ) -> rusqlite::Result<()> {
        if depth > 4 || row.state == WorkspaceState::Deleted {
            return Ok(());
        }
        let found = match self.where_of(roots, &row.root, &row.path) {
            Ok(at) => {
                self.proves(row, &at);
                Some(at)
            }
            Err((PathRefusal::UnknownRoot, _)) => roots.configured().iter().find_map(|root| {
                self.recorded_of(roots, root, &row.path)
                    .ok()
                    .filter(|at| at.id().same(&row.dir_id))
            }),
            Err(_) => None,
        };
        if let Some(at) = found
            && let Some(holder) = self.by_dir(at.id())?
            && holder.id != row.id
        {
            self.prefetch_row(roots, &holder, depth + 1)?;
        }
        Ok(())
    }

    /// Reads, before any transaction, what finding the workspace at (or
    /// enclosing) `at` looks at: each directory of its chain's content and
    /// the record holding it.
    fn prefetch_spot(&self, roots: &Roots, at: &Resolved) -> rusqlite::Result<()> {
        for k in 0..at.chain().len() {
            let spot = at.upto(k);
            if let Some(row) = self.content_row(&spot)? {
                self.prefetch_row(roots, &row, 0)?;
            }
            if let Some(holder) = self.by_dir(spot.id())? {
                self.prefetch_row(roots, &holder, 0)?;
            }
        }
        Ok(())
    }

    /// The record `id`, whatever its state (none when this build can't
    /// read it: [`WorkspaceStore::list`]'s rule).
    pub fn by_id(&self, id: &str) -> rusqlite::Result<Option<WorkspaceRow>> {
        self.one(
            &format!("SELECT {COLUMNS} FROM workspaces WHERE id=?1"),
            [Value::Text(id.to_string())],
        )
    }

    /// Whether a row with id `id` is stored, readable or not.
    pub fn has_row(&self, id: &str) -> rusqlite::Result<bool> {
        self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id=?1)",
            [id],
            |r| r.get(0),
        )
    }

    /// The live (not deleted) record holding `dir`'s device and inode, as
    /// stored (unchecked: [`WorkspaceStore::validated`] checks it).
    pub fn by_dir(&self, dir: DirId) -> rusqlite::Result<Option<WorkspaceRow>> {
        self.one(
            &format!(
                "SELECT {COLUMNS} FROM workspaces
                WHERE dev=?1 AND ino=?2 AND state!='deleted'"
            ),
            [
                Value::Integer(dir.dev as i64),
                Value::Integer(dir.ino as i64),
            ],
        )
    }

    /// `row` checked on disk: its recorded `{root, path}` walked again
    /// ([`Roots::recorded`]) and the directory's identity compared with
    /// the record's ([`DirId::same`]).
    ///
    /// - The same directory: `Current`.
    /// - Another identity at its path, and the record a created workspace
    ///   whose directory still proves it by its content (its clone's names
    ///   for one with a repo, its marker naming it for one without), or an
    ///   existing one renumbered by a remount (Linux: only the device
    ///   changed, the inode and birth time the same): its identity is
    ///   updated, `Current`. Another live record holding the new device and
    ///   inode with another birth time gives them up first
    ///   ([`WorkspaceStore::displace`]); one of the same directory is
    ///   retired for a proven created workspace (the content decides), else
    ///   this record is.
    /// - Not found, not a directory or a symlink under its root, or another
    ///   directory there: the record becomes `deleted` ("directory gone"),
    ///   `Gone`, so no other directory ever inherits it.
    /// - Its root no longer configured (the owner spelled it another way
    ///   in `runtime.toml`, `~/Dev` as `/home/u/Dev`): the record moves to
    ///   a configured root under which its path leads to its directory (the
    ///   same identity), `Current`; under none, `Unusable`, kept. A created
    ///   one that can't move there (onto a root itself, or onto a
    ///   directory holding another live created record) is retired, `Gone`
    ///   ([`WorkspaceStore::relocate`]).
    /// - Any other refusal at or above its root (the root missing,
    ///   unmounted or refused), or another refusal under it: `Unusable`,
    ///   kept, never `Gone`.
    ///
    /// The disk is read first, outside any transaction; then a short
    /// IMMEDIATE one reads `row` again and applies the retirement,
    /// re-stamp or move only if it is unchanged. A row that changed in
    /// between is checked again once from its new state, and a second
    /// change is `Unusable` (`Unreadable`: not checked now, left as it is).
    pub fn validated(&self, roots: &Roots, row: &WorkspaceRow) -> rusqlite::Result<Validity> {
        let mut row = row.clone();
        for _ in 0..2 {
            let _scope = self.probing();
            self.prefetch_row(roots, &row, 0)?;
            self.probed();
            let tx = self.begin()?;
            // Read again inside the transaction: the caller's copy is never
            // the one decided on.
            let now = self.by_id(&row.id)?;
            if now.as_ref() == Some(&row) {
                let validity = self.check(roots, &row, None)?;
                self.commit(tx)?;
                return Ok(validity);
            }
            if tx.is_none() {
                // The caller's transaction (its own to keep short): the row
                // as it is in it.
                let Some(now) = now else { break };
                let validity = self.check(roots, &now, None)?;
                self.commit(None)?;
                return Ok(validity);
            }
            drop(tx);
            match now {
                Some(now) => row = now,
                // A record this build can't read now: not checked.
                None => break,
            }
        }
        Ok(Validity::Unusable(PathRefusal::Unreadable))
    }

    /// An IMMEDIATE transaction, unless the caller's is open.
    fn begin(&self) -> rusqlite::Result<Option<Transaction<'_>>> {
        self.db
            .is_autocommit()
            .then(|| Transaction::new_unchecked(self.db, TransactionBehavior::Immediate))
            .transpose()
    }

    /// [`WorkspaceStore::validated`]; with `fresh`, a directory the caller
    /// has just resolved under a configured root, which takes in a record
    /// of the same directory whose root is no longer configured.
    fn check(
        &self,
        roots: &Roots,
        row: &WorkspaceRow,
        fresh: Option<&Resolved>,
    ) -> rusqlite::Result<Validity> {
        if row.state == WorkspaceState::Deleted {
            return Ok(Validity::Gone);
        }
        let at = match self.where_of(roots, &row.root, &row.path) {
            Ok(at) => at,
            Err((
                PathRefusal::NotFound | PathRefusal::NotDirectory | PathRefusal::Symlink,
                Where::Under,
            )) => {
                self.retire(&row.id)?;
                return Ok(Validity::Gone);
            }
            Err((PathRefusal::UnknownRoot, _)) => {
                let here = fresh
                    .filter(|at| at.id().same(&row.dir_id))
                    .cloned()
                    .or_else(|| {
                        roots.configured().iter().find_map(|root| {
                            self.recorded_of(roots, root, &row.path)
                                .ok()
                                .filter(|at| at.id().same(&row.dir_id))
                        })
                    });
                let Some(at) = here else {
                    return Ok(Validity::Unusable(PathRefusal::UnknownRoot));
                };
                if !self.relocate(roots, row, &at)? {
                    return Ok(Validity::Gone);
                }
                let row = self
                    .by_id(&row.id)?
                    .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
                return Ok(Validity::Current { row, at });
            }
            Err((refusal, _)) => return Ok(Validity::Unusable(refusal)),
        };
        if at.id().same(&row.dir_id) {
            return Ok(Validity::Current {
                row: row.clone(),
                at,
            });
        }
        let follows = match row.kind {
            WorkspaceKind::Created => self.proves(row, &at),
            WorkspaceKind::Existing => remounted(&row.dir_id, &at.id()),
        };
        let wins = row.kind == WorkspaceKind::Created;
        if follows
            && self.free_for(roots, row, at.id(), wins, &mut vec![row.id.clone()])?
            && self.restamp(&row.id, at.id())?
        {
            let row = self
                .by_id(&row.id)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            return Ok(Validity::Current { row, at });
        }
        self.retire(&row.id)?;
        Ok(Validity::Gone)
    }

    /// The live created workspace `at` is, or is inside (`at`'s directory,
    /// or one of its chain from the root), outermost first:
    ///
    /// 1. by content: a directory that is one of Atem's clones leads to the
    ///    record with that clone's names, one holding a marker to the
    ///    record it names, taken as [`WorkspaceStore::claim`] says: when
    ///    its own path proves it at that very directory (its identity
    ///    updated if it changed), or when its own path no longer does and
    ///    that directory is its own (the same identity: it moved, and the
    ///    record follows it here, never onto a root itself nor onto a
    ///    directory holding another live created record); not when its own
    ///    path still holds its content elsewhere, nor when that directory
    ///    is another (a copy or a restore);
    /// 2. then by identity, each record checked
    ///    ([`WorkspaceStore::holder`]).
    ///
    /// `Busy` when a record that decides the answer can't be checked now.
    pub fn enclosing(
        &self,
        roots: &Roots,
        at: &Resolved,
    ) -> Result<Option<WorkspaceRow>, StoreError> {
        let _scope = self.probing();
        self.prefetch_spot(roots, at)?;
        self.probed();
        let tx = self.begin()?;
        let row = self.enclosing_in(roots, at)?;
        self.commit(tx)?;
        Ok(row)
    }

    /// [`WorkspaceStore::enclosing`] in the caller's transaction.
    fn enclosing_in(
        &self,
        roots: &Roots,
        at: &Resolved,
    ) -> Result<Option<WorkspaceRow>, StoreError> {
        for k in 0..at.chain().len() {
            let spot = at.upto(k);
            if let Some(row) = self.content_row(&spot)?
                && let Some(row) = self.claim(roots, row, &spot)?
            {
                return Ok(Some(row));
            }
        }
        for k in 0..at.chain().len() {
            match self.holder(roots, &at.upto(k))? {
                Held::Row(row) if row.kind == WorkspaceKind::Created => return Ok(Some(row)),
                Held::Unusable(row) if row.kind == WorkspaceKind::Created => {
                    return Err(StoreError::Busy);
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// The workspace `at` is, recorded in one transaction: the created one
    /// enclosing it ([`WorkspaceStore::enclosing`]); else the live record
    /// of its directory, checked (a stale one, whose directory is gone,
    /// retired first); else a new `existing`, `ready` record with a fresh
    /// id, used `now`, spelled as `at` names it. `Busy` (nothing recorded)
    /// when the record of its directory, or of a created workspace that
    /// may enclose it, can't be checked now; `Root` for a root itself,
    /// which is never a workspace.
    pub fn record_existing(
        &self,
        roots: &Roots,
        at: &Resolved,
        project: Option<&str>,
        now: u64,
    ) -> Result<WorkspaceRow, StoreError> {
        if at.path().is_empty() {
            return Err(StoreError::Root);
        }
        let _scope = self.probing();
        self.prefetch_spot(roots, at)?;
        self.probed();
        let tx = self.begin()?;
        let row = match self.enclosing_in(roots, at)? {
            Some(created) => created,
            None => match self.holder(roots, at)? {
                Held::Row(row) => row,
                Held::Unusable(_) => return Err(StoreError::Busy),
                Held::No => {
                    let row = WorkspaceRow {
                        id: self.fresh_id()?,
                        root: at.root().to_string(),
                        path: at.path().to_string(),
                        dir_id: at.id(),
                        kind: WorkspaceKind::Existing,
                        project: project.unwrap_or(UNREAD_PROJECT).to_string(),
                        state: WorkspaceState::Ready,
                        git_ref: None,
                        branch: None,
                        repo: None,
                        clone: None,
                        created_by: None,
                        created_at: now,
                        last_used: now,
                        reason: None,
                        agent_config: true,
                        start: None,
                    };
                    self.insert(
                        &row,
                        " ON CONFLICT(dev, ino) WHERE state != 'deleted' DO NOTHING",
                    )?;
                    self.by_dir(at.id())?
                        .ok_or(rusqlite::Error::QueryReturnedNoRows)?
                }
            },
        };
        self.commit(tx)?;
        Ok(row)
    }

    /// Records a workspace Atem creates, as given, its directory just made
    /// (`mkdir`). A live record holding that device and inode gives them up
    /// first: one with another birth time at once
    /// ([`WorkspaceStore::displace`]: re-stamped where its own path proves
    /// it, else retired); one with no birth time to compare is checked by
    /// its own path (review N5: a stale one whose directory is gone, or
    /// whose path holds another, retired or re-stamped,
    /// [`WorkspaceStore::check`]). `Full` (nothing recorded) when `max`
    /// created workspaces exist ([`WorkspaceStore::created_count`]); an
    /// error when its id is taken, or a live record holds its directory (as
    /// its own path proves) or its clone.
    pub fn insert_created(
        &self,
        roots: &Roots,
        row: &WorkspaceRow,
        max: usize,
    ) -> Result<(), StoreError> {
        let _scope = self.probing();
        if let Some(holder) = self.by_dir(row.dir_id)? {
            self.prefetch_row(roots, &holder, 0)?;
        }
        self.probed();
        let tx = self.begin()?;
        if self.created_count()? >= max {
            return Err(StoreError::Full);
        }
        if let Some(holder) = self.by_dir(row.dir_id)? {
            if !holder.dir_id.same(&row.dir_id) {
                self.displace(roots, &holder, &mut Vec::new())?;
            } else if !born_proven(&holder.dir_id, &row.dir_id) {
                self.check(roots, &holder, None)?;
            }
        }
        self.insert(row, "")?;
        self.commit(tx)?;
        Ok(())
    }

    /// Sets `id`'s state and reason (an error when there's no such record).
    pub fn set_state(
        &self,
        id: &str,
        state: WorkspaceState,
        reason: Option<&str>,
    ) -> rusqlite::Result<()> {
        let n = self.db.execute(
            "UPDATE workspaces SET state=?2, reason=?3 WHERE id=?1",
            params![id, state_text(state), reason],
        )?;
        if n == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    /// Created workspace `id`, still `preparing`, is `ready`, with what its
    /// content proves (its clone's names, for one with a repo): an error
    /// when no such record is preparing (retired meanwhile), or a live
    /// record holds that clone.
    pub fn prepared(&self, id: &str, clone: Option<&CloneName>) -> rusqlite::Result<()> {
        let n = self.db.execute(
            "UPDATE workspaces SET state='ready', reason=NULL, clone_bare=?2, clone_worktree=?3
            WHERE id=?1 AND state='preparing' AND kind='created'",
            params![
                id,
                clone.map(|c| c.bare.as_str()),
                clone.map(|c| c.worktree.as_str())
            ],
        )?;
        if n == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    /// A session ran in `id` at `now`: its last use, never moved back (an
    /// error when there's no such record). A `ready` one's reason (why the
    /// last expiry kept it: `lifecycle.rs`) goes, its work having moved
    /// since; the next expiry that finds it idle judges it again.
    pub fn touch(&self, id: &str, now: u64) -> rusqlite::Result<()> {
        let n = self.db.execute(
            "UPDATE workspaces SET last_used=max(last_used, ?2),
                reason=CASE WHEN state='ready' THEN NULL ELSE reason END
            WHERE id=?1",
            params![id, now],
        )?;
        if n == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    /// Created workspace `id`, still `ready`, takes `reason` (why the expiry
    /// kept it: its work, counted), or none.
    pub fn set_reason(&self, id: &str, reason: Option<&str>) -> rusqlite::Result<()> {
        self.db.execute(
            "UPDATE workspaces SET reason=?2 WHERE id=?1 AND state='ready' AND kind='created'",
            params![id, reason],
        )?;
        Ok(())
    }

    /// Created workspace `id`, which Atem just removed from disk, is
    /// `deleted` with `reason` ([`DELETED`], [`DISCARDED`] or [`EXPIRED`]),
    /// and the `workspace_delete` that asked for it (if one did) recorded
    /// with it, in one IMMEDIATE transaction (never held across the disk's
    /// or Git's work, done before). A record retired meanwhile because its
    /// directory was found gone (Atem's own removal, read by a list) takes
    /// the precise reason. Whether it was marked (false: no such record,
    /// or one deleted for another reason; the request is recorded either
    /// way: its workspace is gone).
    pub fn mark_deleted(
        &self,
        id: &str,
        reason: &str,
        request: Option<&DeleteRequest>,
    ) -> rusqlite::Result<bool> {
        let tx = self.begin()?;
        let n = self.db.execute(
            "UPDATE workspaces SET state='deleted', reason=?2
            WHERE id=?1 AND kind='created' AND (state!='deleted' OR reason=?3)",
            params![id, reason, DIRECTORY_GONE],
        )?;
        // The request is recorded whatever the record's state, so a retry
        // gets the same answer.
        if let Some(r) = request {
            self.db.execute(
                "INSERT INTO workspace_deletes(request_id, workspace_id, discard, principal, at)
                VALUES(?1, ?2, ?3, ?4, ?5)",
                params![r.request_id, r.workspace_id, r.discard, r.principal, r.at],
            )?;
        }
        self.commit(tx)?;
        Ok(n == 1)
    }

    /// The `workspace_delete` recorded under `request_id`, if one deleted
    /// its workspace.
    pub fn delete_request(&self, request_id: &str) -> rusqlite::Result<Option<DeleteRequest>> {
        self.db
            .query_row(
                "SELECT request_id, workspace_id, discard, principal, at
                FROM workspace_deletes WHERE request_id=?1",
                [request_id],
                |r| {
                    Ok(DeleteRequest {
                        request_id: r.get(0)?,
                        workspace_id: r.get(1)?,
                        discard: r.get(2)?,
                        principal: r.get(3)?,
                        at: r.get(4)?,
                    })
                },
            )
            .optional()
    }

    /// Every created record of no repo, whatever its state (what a start
    /// looks for tombstones of: `lifecycle::sweep`); one this build can't
    /// read is left out.
    pub fn created_plain(&self) -> rusqlite::Result<Vec<WorkspaceRow>> {
        let mut q = self.db.prepare(&format!(
            "SELECT {COLUMNS} FROM workspaces WHERE kind='created' AND repo IS NULL ORDER BY id"
        ))?;
        let raws = q.query_map([], raw_row)?;
        let mut rows = Vec::new();
        for raw in raws {
            if let Some(row) = parse_row(&raw?) {
                rows.push(row);
            }
        }
        Ok(rows)
    }

    /// Whether a live record names bare clone `bare` (`<slug>-<8 hex>.git`)
    /// as its workspace's clone.
    pub fn clone_named(&self, bare: &str) -> rusqlite::Result<bool> {
        self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces WHERE clone_bare=?1 AND state!='deleted')",
            [bare],
            |r| r.get(0),
        )
    }

    /// When bare clone `name` was first found with no worktree, recorded
    /// now (`now`) if it wasn't.
    pub fn clone_empty_since(&self, name: &str, now: u64) -> rusqlite::Result<u64> {
        self.db.execute(
            "INSERT INTO bare_clones(name, empty_since) VALUES(?1, ?2)
            ON CONFLICT(name) DO NOTHING",
            params![name, now],
        )?;
        self.db.query_row(
            "SELECT empty_since FROM bare_clones WHERE name=?1",
            [name],
            |r| r.get(0),
        )
    }

    /// The `bare_clones` rows of clones no longer in the store dropped (only
    /// `names` are).
    pub fn clone_rows_only(&self, names: &[String]) -> rusqlite::Result<()> {
        let mut q = self.db.prepare("SELECT name FROM bare_clones")?;
        let rows: Vec<String> = q
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        for name in rows.iter().filter(|n| !names.contains(n)) {
            self.clone_not_empty(name)?;
        }
        Ok(())
    }

    /// Bare clone `name` has a worktree again, or is gone: no longer empty.
    pub fn clone_not_empty(&self, name: &str) -> rusqlite::Result<()> {
        self.db
            .execute("DELETE FROM bare_clones WHERE name=?1", [name])?;
        Ok(())
    }

    /// The live record holding `dir` (its device and inode, and its birth
    /// time where both have one) takes `project`, its directory's project
    /// key as read now: a record's key is bookkeeping, never shown or
    /// compared (a lookup reads the directory's own); none when no record
    /// holds it, or `project` isn't a project key.
    pub fn set_project(&self, dir: DirId, project: &str) -> rusqlite::Result<()> {
        if !is_project_key(project) {
            return Ok(());
        }
        self.db.execute(
            "UPDATE workspaces SET project=?3
            WHERE dev=?1 AND ino=?2 AND state!='deleted' AND project!=?3
                AND (born IS NULL OR ?4 IS NULL OR born=?4)",
            params![
                dir.dev as i64,
                dir.ino as i64,
                project,
                dir.born.map(|born| born as i64)
            ],
        )?;
        Ok(())
    }

    /// Every live record, sorted by id, as stored (unchecked); a record
    /// this build can't read is left out (a `runtime.log` line, once per
    /// id).
    pub fn list(&self) -> rusqlite::Result<Vec<WorkspaceRow>> {
        let mut q = self.db.prepare(&format!(
            "SELECT {COLUMNS} FROM workspaces WHERE state!='deleted' ORDER BY id"
        ))?;
        let raws = q.query_map([], raw_row)?;
        let mut rows = Vec::new();
        for raw in raws {
            let raw = raw?;
            match parse_row(&raw) {
                Some(row) => rows.push(row),
                None => log_unreadable(&id_text(&raw)),
            }
        }
        Ok(rows)
    }

    /// The created workspaces being prepared or ready (`[workspaces] max`
    /// counts them): not a failed one (its directory removed, or kept as
    /// the owner's, unmanaged), nor a deleted one.
    pub fn created_count(&self) -> rusqlite::Result<usize> {
        self.db.query_row(
            "SELECT count(*) FROM workspaces WHERE kind='created'
                AND state IN ('preparing','ready')",
            [],
            |r| r.get(0),
        )
    }

    /// The ids of the records [`WorkspaceStore::created_count`] counts.
    pub fn created_ids(&self) -> rusqlite::Result<std::collections::HashSet<String>> {
        let mut q = self.db.prepare(
            "SELECT id FROM workspaces WHERE kind='created' AND state IN ('preparing','ready')",
        )?;
        let ids = q.query_map([], |r| r.get::<_, String>(0))?;
        ids.collect()
    }

    /// Whether `at`'s content proves it is created workspace `row`: its
    /// clone's names (one with a repo), or its marker naming the record
    /// (one without; none with a `.git` on its way, `marker_of`).
    fn proves(&self, row: &WorkspaceRow, at: &Resolved) -> bool {
        if row.kind != WorkspaceKind::Created {
            return false;
        }
        match &row.repo {
            Some(_) => match (self.clone_of(at.dir()), &row.clone) {
                (Some(info), Some(clone)) => {
                    info.bare_name == clone.bare && info.worktree_name == clone.worktree
                }
                _ => false,
            },
            None => is_workspace_id(&row.id) && self.marker_of(at).as_deref() == Some(&row.id),
        }
    }

    /// The live created record `at`'s content names: one of Atem's clones
    /// by its names, else its marker by the record's id (none with a
    /// `.git` on its way, `marker_of`).
    fn content_row(&self, at: &Resolved) -> rusqlite::Result<Option<WorkspaceRow>> {
        if let Some(info) = self.clone_of(at.dir()) {
            return self.one(
                &format!(
                    "SELECT {COLUMNS} FROM workspaces
                    WHERE clone_bare=?1 AND clone_worktree=?2 AND state!='deleted'
                        AND kind='created'"
                ),
                [Value::Text(info.bare_name), Value::Text(info.worktree_name)],
            );
        }
        let Some(id) = self.marker_of(at) else {
            return Ok(None);
        };
        Ok(self.by_id(&id)?.filter(|row| {
            row.state != WorkspaceState::Deleted
                && row.kind == WorkspaceKind::Created
                && row.repo.is_none()
        }))
    }

    /// `row` (the record `spot`'s content names) taken for `spot`:
    ///
    /// - its own path proving it there: taken, its identity updated if
    ///   renumbered;
    /// - its own path proving it elsewhere: none (`spot` is a copy);
    /// - its own path no longer holding it (gone under its root, another
    ///   directory there, or its root no longer configured), or refused
    ///   while its birth time proves `spot` is its directory (Linux): when
    ///   `spot` is its very directory (the same identity: a move within a
    ///   filesystem keeps it, or a re-spelled root), the record follows it
    ///   there ([`WorkspaceStore::relocate`]). Onto a root itself, or onto a
    ///   directory holding another live created record, it is retired
    ///   instead (logged), none, so `spot` is then recorded as an existing
    ///   workspace (Atem stops managing it; nothing on disk changes). When
    ///   `spot` is another directory (a copy or a restore): none, its record
    ///   isn't moved by content alone (one holding `spot`'s device and inode
    ///   with another birth time gives them up by identity,
    ///   [`WorkspaceStore::holder`]);
    /// - its own path refused and `spot` of another identity (another device
    ///   and inode, or another birth time): none, `spot` proven not its
    ///   directory (ruling R9);
    /// - its own path refused and `spot` of its identity with no birth time
    ///   to compare: `Busy` (a copy can't be told from a move now).
    fn claim(
        &self,
        roots: &Roots,
        row: WorkspaceRow,
        spot: &Resolved,
    ) -> Result<Option<WorkspaceRow>, StoreError> {
        match self.where_of(roots, &row.root, &row.path) {
            Ok(own) if self.proves(&row, &own) => {
                if !own.id().same(&spot.id()) {
                    return Ok(None);
                }
                match self.check(roots, &row, Some(spot))? {
                    Validity::Current { row, .. } => Ok(Some(row)),
                    _ => Err(StoreError::Busy),
                }
            }
            Ok(_)
            | Err((PathRefusal::UnknownRoot, _))
            | Err((
                PathRefusal::NotFound | PathRefusal::NotDirectory | PathRefusal::Symlink,
                Where::Under,
            )) => {
                if !spot.id().same(&row.dir_id) {
                    return Ok(None);
                }
                self.follow(roots, &row, spot)
            }
            Err(_) if born_proven(&row.dir_id, &spot.id()) => self.follow(roots, &row, spot),
            // Another device and inode, or its own with another birth time:
            // `spot` is proven another directory (a copy or a restore), not
            // this record's, whatever its path holds (ruling R9).
            Err(_) if !row.dir_id.same(&spot.id()) => Ok(None),
            Err(_) => Err(StoreError::Busy),
        }
    }

    /// `row` follows its directory to `spot` ([`WorkspaceStore::relocate`]):
    /// the record as it is then; none when it was retired instead.
    fn follow(
        &self,
        roots: &Roots,
        row: &WorkspaceRow,
        spot: &Resolved,
    ) -> Result<Option<WorkspaceRow>, StoreError> {
        if !self.relocate(roots, row, spot)? {
            return Ok(None);
        }
        Ok(self.by_id(&row.id)?)
    }

    /// The live record holding `spot`'s device and inode, checked (`spot`
    /// taking in one whose root is no longer configured):
    ///
    /// - one with another birth time gives them up
    ///   ([`WorkspaceStore::displace`]): none, unless its own path leads to
    ///   `spot` and proves it there (re-stamped onto it, then checked as
    ///   below);
    /// - one whose own path no longer leads to `spot` isn't it: none;
    /// - one whose own path is refused while its birth time proves `spot`
    ///   is its directory (Linux) follows it there by identity
    ///   ([`WorkspaceStore::relocate`]; none when it is retired instead);
    /// - one whose own path is refused with no birth time to tell the two
    ///   apart: `Unusable`, the one case left that waits.
    fn holder(&self, roots: &Roots, spot: &Resolved) -> rusqlite::Result<Held> {
        let id = spot.id();
        let Some(mut row) = self.by_dir(id)? else {
            return Ok(Held::No);
        };
        if !row.dir_id.same(&id) {
            self.displace(roots, &row, &mut Vec::new())?;
            match self.by_dir(id)? {
                Some(now) => row = now,
                None => return Ok(Held::No),
            }
        }
        Ok(match self.check(roots, &row, Some(spot))? {
            Validity::Current { row, at } if at.id().same(&id) => Held::Row(row),
            Validity::Unusable(_) if born_proven(&row.dir_id, &id) => {
                match self.relocate(roots, &row, spot)? {
                    true => Held::Row(
                        self.by_id(&row.id)?
                            .ok_or(rusqlite::Error::QueryReturnedNoRows)?,
                    ),
                    false => Held::No,
                }
            }
            Validity::Unusable(_) => Held::Unusable(row),
            Validity::Current { .. } | Validity::Gone => Held::No,
        })
    }

    /// `holder` gives up the device and inode it holds: another directory
    /// has them now (another birth time; its own left that inode, removed
    /// and the inode reused, or restored elsewhere). Never kept holding
    /// them, so no directory waits on a record that can't be its own:
    ///
    /// - re-stamped where its own path leads to its directory, by `check`'s
    ///   rules: a created one that directory's content proves, an existing
    ///   one renumbered by a remount (Linux: the same inode and birth time,
    ///   another device); the record holding that directory's device and
    ///   inode moved first ([`WorkspaceStore::free_for`], `on_way` the
    ///   records about to be re-stamped, this one added). That directory
    ///   may be the very one being freed (made again at its path, its
    ///   content proving it): callers look again;
    /// - else retired, with a `runtime.log` line saying why: its root not
    ///   configured, its path refused, gone or holding another directory
    ///   (re-homing it later would need the identity it just lost).
    fn displace(
        &self,
        roots: &Roots,
        holder: &WorkspaceRow,
        on_way: &mut Vec<String>,
    ) -> rusqlite::Result<()> {
        let home = match self.where_of(roots, &holder.root, &holder.path) {
            Err((PathRefusal::UnknownRoot, _)) => Err("its root isn't configured".to_string()),
            Err((
                PathRefusal::NotFound | PathRefusal::NotDirectory | PathRefusal::Symlink,
                Where::Under,
            )) => Err("its directory is gone".to_string()),
            Err((refusal, _)) => Err(format!("its path is refused ({})", refusal.detail())),
            // Its path shows the identity it holds, while another directory
            // has that device and inode: no birth time can be trusted there.
            Ok(at) if at.id().same(&holder.dir_id) => {
                Err("its path shows the same device and inode".to_string())
            }
            Ok(at) => match holder.kind {
                WorkspaceKind::Created if self.proves(holder, &at) => Ok(at),
                WorkspaceKind::Existing if remounted(&holder.dir_id, &at.id()) => Ok(at),
                _ => Err("its path holds another directory".to_string()),
            },
        };
        let at = match home {
            Ok(at) => at,
            Err(why) => {
                return self.retire_logged(
                    &holder.id,
                    &format!("its device and inode are another directory's now; {why}"),
                );
            }
        };
        on_way.push(holder.id.clone());
        let wins = holder.kind == WorkspaceKind::Created;
        let free = self.free_for(roots, holder, at.id(), wins, on_way)?;
        on_way.pop();
        if free {
            self.restamp(&holder.id, at.id())?;
            Ok(())
        } else {
            self.retire_logged(
                &holder.id,
                "its device and inode are another directory's now; another record holds its own",
            )
        }
    }

    /// Whether `row` may take `dir`'s device and inode, the live record
    /// holding them moved off first:
    ///
    /// - one `on_way` (about to be re-stamped itself: the caller's record,
    ///   or one being displaced on the way here) has its stamp set aside
    ///   for this transaction ([`WorkspaceStore::set_aside`]), so records
    ///   that swapped inodes, or a chain of them, each end up stamped at
    ///   their own directory;
    /// - one of another birth time gives them up
    ///   ([`WorkspaceStore::displace`], in turn);
    /// - one of the same directory (the same birth time, or none to
    ///   compare; or re-stamped onto it, its own path leading there) is
    ///   retired when `wins` (`row` a created workspace its content proves
    ///   there: the content decides), else `row` can't;
    /// - one this build can't read (its raw row): `row` can't (its stamp
    ///   would break the one live record per directory).
    fn free_for(
        &self,
        roots: &Roots,
        row: &WorkspaceRow,
        dir: DirId,
        wins: bool,
        on_way: &mut Vec<String>,
    ) -> rusqlite::Result<bool> {
        let mut displaced = false;
        loop {
            let Some(holder) = self.by_dir(dir)? else {
                // None readable: free only if no raw row holds it either.
                return Ok(!self.slot_held(dir)?);
            };
            if holder.id == row.id {
                return Ok(true);
            }
            if on_way.contains(&holder.id) {
                self.set_aside(&holder.id)?;
                return Ok(true);
            }
            if !displaced && !holder.dir_id.same(&dir) {
                self.displace(roots, &holder, on_way)?;
                displaced = true;
                continue;
            }
            if wins {
                self.retire_logged(
                    &holder.id,
                    "another record's content proves its directory is that record's",
                )?;
                return Ok(true);
            }
            return Ok(false);
        }
    }

    /// Whether a live row, readable or not, holds `dir`'s device and inode.
    fn slot_held(&self, dir: DirId) -> rusqlite::Result<bool> {
        self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces
                WHERE dev=?1 AND ino=?2 AND state!='deleted')",
            params![dir.dev as i64, dir.ino as i64],
            |r| r.get(0),
        )
    }

    /// `id`'s record becomes `deleted` ("directory gone"): whether it was
    /// live.
    fn retire(&self, id: &str) -> rusqlite::Result<bool> {
        let n = self.db.execute(
            "UPDATE workspaces SET state='deleted', reason=?2 WHERE id=?1 AND state!='deleted'",
            params![id, DIRECTORY_GONE],
        )?;
        Ok(n == 1)
    }

    /// [`WorkspaceStore::retire`], with a `runtime.log` line saying why
    /// once its transaction commits (once per record, in this process:
    /// [`WorkspaceStore::commit`]).
    fn retire_logged(&self, id: &str, why: &str) -> rusqlite::Result<()> {
        if self.retire(id)? {
            self.retired
                .borrow_mut()
                .push((id.to_string(), why.to_string()));
        }
        Ok(())
    }

    /// Live record `id` holds `dir` now: whether it was live.
    fn restamp(&self, id: &str, dir: DirId) -> rusqlite::Result<bool> {
        let n = self.db.execute(
            "UPDATE workspaces SET dev=?2, ino=?3, born=?4 WHERE id=?1 AND state!='deleted'",
            params![
                id,
                dir.dev as i64,
                dir.ino as i64,
                dir.born.map(|b| b as i64)
            ],
        )?;
        Ok(n == 1)
    }

    /// `id`'s stamp moved off every device and inode a directory can have
    /// (device `u64::MAX`, inode the row's own negated rowid: one slot per
    /// record), until it is re-stamped later in this transaction.
    fn set_aside(&self, id: &str) -> rusqlite::Result<()> {
        self.db
            .execute("UPDATE workspaces SET dev=-1, ino=-rowid WHERE id=?1", [id])?;
        Ok(())
    }

    /// `row` follows its directory to `spot` (its root, path and
    /// identity), the live record holding that device and inode moved off
    /// first ([`WorkspaceStore::free_for`]: one of the same directory
    /// retired). A created record never moves onto a root itself (deleting
    /// the workspace would take the root) nor onto a directory holding
    /// another live created record, and no record onto a directory a record
    /// this build can't read holds: it is retired instead (logged; Atem
    /// stops managing it, nothing on disk changes), false. False too when
    /// it is no longer live.
    fn relocate(
        &self,
        roots: &Roots,
        row: &WorkspaceRow,
        spot: &Resolved,
    ) -> rusqlite::Result<bool> {
        if row.kind == WorkspaceKind::Created {
            let refused = if spot.path().is_empty() {
                Some("its directory is a workspace root now")
            } else if self.encloses_created(&row.id, spot)? {
                Some("its directory holds another live created workspace")
            } else {
                None
            };
            if let Some(why) = refused {
                self.retire_logged(&row.id, why)?;
                return Ok(false);
            }
        }
        if !self.free_for(roots, row, spot.id(), true, &mut vec![row.id.clone()])? {
            // A record this build can't read holds its directory.
            self.retire_logged(
                &row.id,
                "a record this build can't read holds its directory",
            )?;
            return Ok(false);
        }
        let dir = spot.id();
        let n = self.db.execute(
            "UPDATE workspaces SET root=?2, path=?3, dev=?4, ino=?5, born=?6
            WHERE id=?1 AND state!='deleted'",
            params![
                row.id,
                spot.root(),
                spot.path(),
                dir.dev as i64,
                dir.ino as i64,
                dir.born.map(|b| b as i64)
            ],
        )?;
        Ok(n == 1)
    }

    /// Whether a live created record other than `id` is at `spot` or
    /// inside it, by the records' own spelling.
    fn encloses_created(&self, id: &str, spot: &Resolved) -> rusqlite::Result<bool> {
        self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspaces
                WHERE id!=?1 AND kind='created' AND state!='deleted' AND root=?2
                    AND (path=?3 OR substr(path, 1, length(?3)+1)=?3||'/'))",
            params![id, spot.root(), spot.path()],
            |r| r.get(0),
        )
    }

    /// The one row `sql` selects, read strictly: one this build can't read
    /// is left out (a `runtime.log` line, once per id), as
    /// [`WorkspaceStore::list`] leaves it out.
    fn one<const N: usize>(
        &self,
        sql: &str,
        args: [Value; N],
    ) -> rusqlite::Result<Option<WorkspaceRow>> {
        let Some(raw) = self
            .db
            .query_row(sql, rusqlite::params_from_iter(args), raw_row)
            .optional()?
        else {
            return Ok(None);
        };
        let row = parse_row(&raw);
        if row.is_none() {
            log_unreadable(&id_text(&raw));
        }
        Ok(row)
    }

    fn insert(&self, row: &WorkspaceRow, on_conflict: &str) -> rusqlite::Result<()> {
        let (ref_kind, ref_name) = match &row.git_ref {
            None => (None, None),
            Some(RefName::Branch(name)) => (Some("branch"), Some(name.as_str())),
            Some(RefName::Tag(name)) => (Some("tag"), Some(name.as_str())),
        };
        self.db.execute(
            &format!(
                "INSERT INTO workspaces({COLUMNS})
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,\
                    ?21)\
                {on_conflict}"
            ),
            params![
                row.id,
                row.root,
                row.path,
                row.dir_id.dev as i64,
                row.dir_id.ino as i64,
                row.dir_id.born.map(|b| b as i64),
                kind_text(row.kind),
                row.project,
                state_text(row.state),
                ref_kind,
                ref_name,
                row.branch,
                row.repo,
                row.clone.as_ref().map(|c| c.bare.as_str()),
                row.clone.as_ref().map(|c| c.worktree.as_str()),
                row.created_by,
                row.created_at,
                row.last_used,
                row.reason,
                row.agent_config,
                row.start,
            ],
        )?;
        Ok(())
    }

    /// A workspace id no record has had.
    fn fresh_id(&self) -> rusqlite::Result<String> {
        loop {
            let id = super::new_workspace_id();
            let taken: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM workspaces WHERE id=?1)",
                [&id],
                |r| r.get(0),
            )?;
            if !taken {
                return Ok(id);
            }
        }
    }
}
