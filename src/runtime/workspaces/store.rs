//! The workspaces Atem has used or made: `runtime/workspaces.sqlite`.
//!
//! Bookkeeping only. A record is keyed by its directory's identity
//! ([`DirId`]) and spelled as first recorded, and both are checked on disk
//! again at every use ([`WorkspaceStore::validated`]): an identity can
//! change (a remount, a restore) or pass to another directory (a reused
//! inode), so what a directory is (created by Atem or not, its project) is
//! read from the directory ([`super::created`], [`super::project_key`]),
//! never from its record.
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

use super::{DirId, PathRefusal, Resolved, Roots, atem_clone_of, marker_matches};

/// A workspace Atem has used or made, as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceRow {
    pub id: String,
    /// The root as configured, as first recorded.
    pub root: String,
    /// Relative to the root, as first recorded; `""` for the root itself.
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
    /// Its path can't be checked now (an unconfigured root, a directory
    /// another user owns or others may write, a permission or I/O error):
    /// not usable, kept as it is.
    Unusable(PathRefusal),
}

/// The workspaces' file in the runtime's state directory.
pub const DB_FILE: &str = "workspaces.sqlite";
/// Atem's bare clones, in the runtime's state directory.
pub const REPOS_DIR: &str = "repos";

/// `<state>/repos`: Atem's bare clones, one per repo.
pub fn repos_dir(state: &Path) -> PathBuf {
    state.join(REPOS_DIR)
}

/// The `workspaces` table: one live record (not `deleted`) per directory
/// (device and inode); deleted ones kept, so an id is never reused. `dev`,
/// `ino` and `born` (ns since the epoch) are stored as their 64 bits
/// (SQLite's integers are signed).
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
    created_by TEXT,
    created_at INTEGER NOT NULL,
    last_used INTEGER NOT NULL,
    reason TEXT,
    agent_config INTEGER NOT NULL CHECK (agent_config IN (0,1)),
    CHECK ((ref_kind IS NULL) = (ref_name IS NULL)),
    CHECK (branch IS NULL OR ref_kind IS NOT NULL),
    CHECK (kind = 'created' OR (ref_kind IS NULL AND repo IS NULL
        AND created_by IS NULL AND agent_config = 1))
);
CREATE UNIQUE INDEX IF NOT EXISTS workspaces_live_dir
    ON workspaces(dev, ino) WHERE state != 'deleted';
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
    ref_name, branch, repo, created_by, created_at, last_used, reason, agent_config";
const COLUMN_COUNT: usize = 18;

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
    let created_by = opt_text(13)?;
    let created_at = u64::try_from(int(14)?).ok()?;
    let last_used = u64::try_from(int(15)?).ok()?;
    let reason = opt_text(16)?;
    let agent_config = match int(17)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let fields_ok = git_ref.as_ref().is_none_or(RefName::valid)
        && branch.as_deref().is_none_or(ref_name_ok)
        && (branch.is_none() || git_ref.is_some())
        && repo.as_deref().is_none_or(is_repo_key)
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
    ///   whose directory still proves it by its content (a worktree of one
    ///   of Atem's clones for one with a repo, its marker for one without),
    ///   no other live record holding that identity: its identity is
    ///   updated (a remount or a restore renumbered it), `Current`.
    /// - Its path gone (not found, not a directory, a symlink now), or
    ///   another directory there: the record becomes `deleted` ("directory
    ///   gone"), `Gone`, so no other directory ever inherits it.
    /// - Its path can't be checked now: `Unusable`, kept.
    pub fn validated(&self, roots: &Roots, row: &WorkspaceRow) -> rusqlite::Result<Validity> {
        if row.state == WorkspaceState::Deleted {
            return Ok(Validity::Gone);
        }
        let at = match roots.recorded(&row.root, &row.path) {
            Ok(at) => at,
            Err(PathRefusal::NotFound | PathRefusal::NotDirectory | PathRefusal::Symlink) => {
                self.retire(&row.id)?;
                return Ok(Validity::Gone);
            }
            Err(refusal) => return Ok(Validity::Unusable(refusal)),
        };
        if at.id().same(&row.dir_id) {
            return Ok(Validity::Current {
                row: row.clone(),
                at,
            });
        }
        let proven = row.kind == WorkspaceKind::Created
            && match row.repo {
                Some(_) => atem_clone_of(at.dir(), self.repos).is_some(),
                None => marker_matches(at.dir(), &row.id),
            };
        if proven
            && self
                .by_dir(at.id())?
                .is_none_or(|holder| holder.id == row.id)
        {
            self.restamp(&row.id, at.id())?;
            let row = self
                .by_id(&row.id)?
                .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
            return Ok(Validity::Current { row, at });
        }
        self.retire(&row.id)?;
        Ok(Validity::Gone)
    }

    /// The live record of the directory `id` is, checked
    /// ([`WorkspaceStore::validated`]): one holding its device and inode
    /// with another birth time is of a directory that's gone (retired); one
    /// whose own path no longer leads to `id` isn't it.
    fn holder(&self, roots: &Roots, id: DirId) -> rusqlite::Result<Option<WorkspaceRow>> {
        let Some(row) = self.by_dir(id)? else {
            return Ok(None);
        };
        if !row.dir_id.same(&id) {
            self.retire(&row.id)?;
            return Ok(None);
        }
        Ok(match self.validated(roots, &row)? {
            Validity::Current { row, at } if at.id().same(&id) => Some(row),
            Validity::Unusable(_) => Some(row),
            Validity::Current { .. } | Validity::Gone => None,
        })
    }

    /// The live created workspace whose record holds any directory of
    /// `chain` (a [`Resolved::chain`]), the outermost first, each checked
    /// ([`WorkspaceStore::validated`]). Bookkeeping: whether a directory
    /// is inside a created clone is [`super::created_clone_enclosing`]'s to
    /// say.
    pub fn enclosing(
        &self,
        roots: &Roots,
        chain: &[DirId],
    ) -> rusqlite::Result<Option<WorkspaceRow>> {
        for id in chain {
            if let Some(row) = self.holder(roots, *id)?
                && row.kind == WorkspaceKind::Created
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    /// The workspace `at` is, recorded in one transaction: the created one
    /// enclosing it ([`WorkspaceStore::enclosing`]); else the live record
    /// of its directory, checked (a stale one, whose directory is gone,
    /// retired first); else a new `existing`, `ready` record with a fresh
    /// id, used `now`, spelled as `at` names it.
    pub fn record_existing(
        &self,
        roots: &Roots,
        at: &Resolved,
        project: &str,
        now: u64,
    ) -> rusqlite::Result<WorkspaceRow> {
        let tx = self
            .db
            .is_autocommit()
            .then(|| Transaction::new_unchecked(self.db, TransactionBehavior::Immediate))
            .transpose()?;
        let row = match self.enclosing(roots, at.chain())? {
            Some(created) => created,
            None => match self.holder(roots, at.id())? {
                Some(row) => row,
                None => {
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

    /// Records a workspace Atem creates, as given (an error when its id is
    /// taken or a live record holds its directory).
    pub fn insert_created(&self, row: &WorkspaceRow) -> rusqlite::Result<()> {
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
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)\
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
