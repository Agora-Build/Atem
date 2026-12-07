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
use anyhow::{Result, bail};
use atem_client::session::workspace::{
    RefName, WorkspaceKind, WorkspaceState, is_project_key, is_repo_key, is_workspace_id,
    reason_ok, ref_name_ok, rel_path_ok, root_ok,
};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::fs::OpenOptions;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{DirId, PathRefusal, Resolved, Roots, Where, atem_clone_of, marker_id, marker_matches};

/// A created Git workspace's clone, as its content names it: the bare
/// clone's name in Atem's store (`<slug>.git`) and the worktree's name in
/// it ([`super::CloneInfo`]).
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
/// 64 bits (SQLite's integers are signed).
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
";

/// The workspaces table in `db`, made if missing.
pub fn prepare(db: &Connection) -> rusqlite::Result<()> {
    let tx = db.unchecked_transaction()?;
    tx.execute_batch(TABLES)?;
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
}

const COLUMNS: &str = "id, root, path, dev, ino, born, kind, project, state, ref_kind,
    ref_name, branch, repo, clone_bare, clone_worktree, created_by, created_at, last_used,
    reason, agent_config";
const COLUMN_COUNT: usize = 20;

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
    let project = text(7).filter(|p| is_project_key(p))?;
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
    let fields_ok = git_ref.as_ref().is_none_or(RefName::valid)
        && branch.as_deref().is_none_or(ref_name_ok)
        && (branch.is_none() || git_ref.is_some())
        && repo.as_deref().is_none_or(is_repo_key)
        && (clone.is_none() || repo.is_some())
        && created_by
            .as_deref()
            .is_none_or(|p| !p.is_empty() && !p.chars().any(char::is_control))
        && reason.as_deref().is_none_or(reason_ok)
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
    })
}

/// The error a lookup returns for a record this build can't read.
fn unreadable(id: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        0,
        rusqlite::types::Type::Text,
        format!("workspace record {id:?} unreadable").into(),
    )
}

/// One `runtime.log` line per unreadable record id, in this process.
fn log_unreadable(id: &str) {
    use std::sync::{Mutex, OnceLock};
    static LOGGED: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    let first = LOGGED
        .get_or_init(Default::default)
        .lock()
        .map(|mut logged| logged.insert(id.to_string()))
        .unwrap_or(false);
    if first {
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

/// Why a record became `deleted` when its directory was found gone.
pub const DIRECTORY_GONE: &str = "directory gone";

/// Whether `new` is `old`'s directory renumbered by a remount (Linux): the
/// same inode and birth time (both known), only the device changed.
fn remounted(old: &DirId, new: &DirId) -> bool {
    cfg!(target_os = "linux")
        && old.dev != new.dev
        && old.ino == new.ino
        && old.born.is_some()
        && old.born == new.born
}

/// The live record holding a directory, checked ([`WorkspaceStore::holder`]).
enum Held {
    No,
    Row(WorkspaceRow),
    /// Its path can't be checked now.
    Unusable(WorkspaceRow),
}

/// The workspace records in a connection ([`WorkspaceDb::store`]), and
/// where Atem's bare clones are (`repos`, to tell its created Git
/// workspaces by their content).
pub struct WorkspaceStore<'a> {
    db: &'a Connection,
    repos: &'a Path,
}

impl<'a> WorkspaceStore<'a> {
    pub fn new(db: &'a Connection, repos_dir: &'a Path) -> Self {
        Self {
            db,
            repos: repos_dir,
        }
    }

    /// The record `id`, whatever its state (an error when it can't be read).
    pub fn by_id(&self, id: &str) -> rusqlite::Result<Option<WorkspaceRow>> {
        self.one(
            &format!("SELECT {COLUMNS} FROM workspaces WHERE id=?1"),
            [Value::Text(id.to_string())],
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
    ///   updated, `Current`. Another live record holding the new identity
    ///   is retired when its birth time differs (its directory is gone),
    ///   or, for a proven created workspace, whatever it is (the content
    ///   decides).
    /// - Not found, not a directory or a symlink under its root, or another
    ///   directory there: the record becomes `deleted` ("directory gone"),
    ///   `Gone`, so no other directory ever inherits it.
    /// - Its root no longer configured (the owner spelled it another way
    ///   in `runtime.toml`, `~/Dev` as `/home/u/Dev`): the record moves to
    ///   a configured root under which its path leads to its directory (the
    ///   same identity), `Current`; under none, `Unusable`, kept.
    /// - Any other refusal at or above its root (the root missing,
    ///   unmounted or refused), or another refusal under it: `Unusable`,
    ///   kept, never `Gone`.
    pub fn validated(&self, roots: &Roots, row: &WorkspaceRow) -> rusqlite::Result<Validity> {
        self.check(roots, row, None)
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
        let at = match roots.recorded_where(&row.root, &row.path) {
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
                            roots
                                .recorded(root, &row.path)
                                .ok()
                                .filter(|at| at.id().same(&row.dir_id))
                        })
                    });
                let Some(at) = here else {
                    return Ok(Validity::Unusable(PathRefusal::UnknownRoot));
                };
                self.relocate(&row.id, &at)?;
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
            WorkspaceKind::Created => self.proves(row, at.dir()),
            WorkspaceKind::Existing => remounted(&row.dir_id, &at.id()),
        };
        if follows && self.free_for(row, at.id())? {
            self.restamp(&row.id, at.id())?;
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
    ///    record it names; the record is taken when its own path leads to
    ///    that directory (its identity updated if it changed) or no longer
    ///    holds it (it moved: the record follows it here, and any other
    ///    record of this directory is retired); not when its own path still
    ///    holds its content elsewhere (this is a copy);
    /// 2. then by identity, each record checked
    ///    ([`WorkspaceStore::validated`]).
    ///
    /// `Busy` when a record that decides the answer can't be checked now.
    pub fn enclosing(
        &self,
        roots: &Roots,
        at: &Resolved,
    ) -> Result<Option<WorkspaceRow>, StoreError> {
        for k in 0..at.chain().len() {
            let spot = at.upto(k);
            if let Some(row) = self.content_row(spot.dir())?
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
    /// may enclose it, can't be checked now.
    pub fn record_existing(
        &self,
        roots: &Roots,
        at: &Resolved,
        project: &str,
        now: u64,
    ) -> Result<WorkspaceRow, StoreError> {
        let tx = self
            .db
            .is_autocommit()
            .then(|| Transaction::new_unchecked(self.db, TransactionBehavior::Immediate))
            .transpose()?;
        let row = match self.enclosing(roots, at)? {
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
                        project: project.to_string(),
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
        if let Some(tx) = tx {
            tx.commit()?;
        }
        Ok(row)
    }

    /// Records a workspace Atem creates, as given: a live record holding
    /// its device and inode with another birth time is retired first (its
    /// directory is gone); an error when its id is taken, or a live record
    /// holds its directory or its clone.
    pub fn insert_created(&self, row: &WorkspaceRow) -> rusqlite::Result<()> {
        if let Some(holder) = self.by_dir(row.dir_id)?
            && !holder.dir_id.same(&row.dir_id)
        {
            self.retire(&holder.id)?;
        }
        self.insert(row, "")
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

    /// A session ran in `id` at `now`: its last use, never moved back (an
    /// error when there's no such record).
    pub fn touch(&self, id: &str, now: u64) -> rusqlite::Result<()> {
        let n = self.db.execute(
            "UPDATE workspaces SET last_used=max(last_used, ?2) WHERE id=?1",
            params![id, now],
        )?;
        if n == 0 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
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

    /// The created workspaces not deleted (`[workspaces] max` counts them).
    pub fn created_count(&self) -> rusqlite::Result<usize> {
        self.db.query_row(
            "SELECT count(*) FROM workspaces WHERE kind='created' AND state!='deleted'",
            [],
            |r| r.get(0),
        )
    }

    /// Whether `dir`'s content proves it is created workspace `row`: its
    /// clone's names (one with a repo), or its marker naming the record
    /// (one without).
    fn proves(&self, row: &WorkspaceRow, dir: &Path) -> bool {
        if row.kind != WorkspaceKind::Created {
            return false;
        }
        match &row.repo {
            Some(_) => match (atem_clone_of(dir, self.repos), &row.clone) {
                (Some(info), Some(clone)) => {
                    info.bare_name == clone.bare && info.worktree_name == clone.worktree
                }
                _ => false,
            },
            None => marker_matches(dir, &row.id),
        }
    }

    /// The live created record `dir`'s content names: one of Atem's clones
    /// by its names, else its marker by the record's id.
    fn content_row(&self, dir: &Path) -> rusqlite::Result<Option<WorkspaceRow>> {
        if let Some(info) = atem_clone_of(dir, self.repos) {
            return self.one(
                &format!(
                    "SELECT {COLUMNS} FROM workspaces
                    WHERE clone_bare=?1 AND clone_worktree=?2 AND state!='deleted'
                        AND kind='created'"
                ),
                [Value::Text(info.bare_name), Value::Text(info.worktree_name)],
            );
        }
        let Some(id) = marker_id(dir) else {
            return Ok(None);
        };
        Ok(self.by_id(&id)?.filter(|row| {
            row.state != WorkspaceState::Deleted
                && row.kind == WorkspaceKind::Created
                && row.repo.is_none()
        }))
    }

    /// `row` (the record `spot`'s content names) taken for `spot`: its own
    /// path still proving it there (its identity updated if renumbered),
    /// or not any more, or its root no longer configured (it moved, or its
    /// root was re-spelled: the record follows to `spot`); none when its
    /// own path still holds its content elsewhere (`spot` is a copy).
    fn claim(
        &self,
        roots: &Roots,
        row: WorkspaceRow,
        spot: &Resolved,
    ) -> Result<Option<WorkspaceRow>, StoreError> {
        match roots.recorded_where(&row.root, &row.path) {
            Ok(own) if self.proves(&row, own.dir()) => {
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
                self.relocate(&row.id, spot)?;
                Ok(self.by_id(&row.id)?)
            }
            Err(_) => Err(StoreError::Busy),
        }
    }

    /// The live record holding `spot`'s device and inode, checked (`spot`
    /// taking in one whose root is no longer configured): one with another
    /// birth time is of a directory that's gone (retired); one whose own
    /// path no longer leads to `spot` isn't it.
    fn holder(&self, roots: &Roots, spot: &Resolved) -> rusqlite::Result<Held> {
        let id = spot.id();
        let Some(row) = self.by_dir(id)? else {
            return Ok(Held::No);
        };
        if !row.dir_id.same(&id) {
            self.retire(&row.id)?;
            return Ok(Held::No);
        }
        Ok(match self.check(roots, &row, Some(spot))? {
            Validity::Current { row, at } if at.id().same(&id) => Held::Row(row),
            Validity::Unusable(_) => Held::Unusable(row),
            Validity::Current { .. } | Validity::Gone => Held::No,
        })
    }

    /// Whether `row` may take `dir`'s identity ([`WorkspaceStore::validated`]):
    /// another live record holding its device and inode is retired when its
    /// birth time differs or when `row` is a created workspace its content
    /// proves; else `row` can't.
    fn free_for(&self, row: &WorkspaceRow, dir: DirId) -> rusqlite::Result<bool> {
        match self.by_dir(dir)? {
            Some(holder)
                if holder.id != row.id
                    && (!holder.dir_id.same(&dir) || row.kind == WorkspaceKind::Created) =>
            {
                self.retire(&holder.id)?;
                Ok(true)
            }
            Some(holder) => Ok(holder.id == row.id),
            None => Ok(true),
        }
    }

    /// `id`'s record becomes `deleted`: its directory is gone.
    fn retire(&self, id: &str) -> rusqlite::Result<()> {
        self.db.execute(
            "UPDATE workspaces SET state='deleted', reason=?2 WHERE id=?1 AND state!='deleted'",
            params![id, DIRECTORY_GONE],
        )?;
        Ok(())
    }

    /// `id`'s record holds `dir` now.
    fn restamp(&self, id: &str, dir: DirId) -> rusqlite::Result<()> {
        self.db.execute(
            "UPDATE workspaces SET dev=?2, ino=?3, born=?4 WHERE id=?1",
            params![
                id,
                dir.dev as i64,
                dir.ino as i64,
                dir.born.map(|b| b as i64)
            ],
        )?;
        Ok(())
    }

    /// `id`'s record follows its directory to `spot` (its root, path and
    /// identity), any other live record of that directory retired.
    fn relocate(&self, id: &str, spot: &Resolved) -> rusqlite::Result<()> {
        if let Some(holder) = self.by_dir(spot.id())?
            && holder.id != id
        {
            self.retire(&holder.id)?;
        }
        let dir = spot.id();
        self.db.execute(
            "UPDATE workspaces SET root=?2, path=?3, dev=?4, ino=?5, born=?6 WHERE id=?1",
            params![
                id,
                spot.root(),
                spot.path(),
                dir.dev as i64,
                dir.ino as i64,
                dir.born.map(|b| b as i64)
            ],
        )?;
        Ok(())
    }

    /// The one row `sql` selects, read strictly.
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
        parse_row(&raw)
            .map(Some)
            .ok_or_else(|| unreadable(&id_text(&raw)))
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
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20)\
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
