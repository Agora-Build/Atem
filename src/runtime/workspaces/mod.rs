//! Agent workspaces on the host (designs/agent-workspaces.md §3): the
//! directories under the owner's configured roots where launched agents
//! work.
//!
//! - [`Roots`]: the configured roots, resolved and checked once (each an
//!   existing directory of this user's with no symlinked component), and
//!   every `{root, path}` a request names checked against them again at use
//!   (each component under the root `lstat`ed: no symlink, a directory of
//!   this user's), the spot a created workspace goes to, and which root a
//!   local session's directory is under;
//! - [`WorkspaceStore`]: the workspaces Atem has used or made, in the
//!   `workspaces` table of `runtime/host-work.sqlite` ([`prepare`], made by
//!   every store's open, since workspaces aren't behind a feature);
//! - [`browse`](browse::browse): one directory's subdirectories, for a
//!   picker.
//!
//! Only [`project_key`] runs Git (and so [`browse`](browse::browse), once
//! per checkout it lists); callers run them off the async pass.
// Wired into launches and the workspace requests by the next steps of
// designs/agent-workspaces.md's Stage 1.
#![cfg_attr(not(test), allow(dead_code))]

use anyhow::{Result, bail};
use atem_client::session::workspace::{
    MAX_NAME_BYTES, MAX_ROOTS, RefName, RootPath, WorkspaceKind, WorkspaceState, create_name_ok,
    is_repo_key, is_workspace_id, rel_path_ok, request_path_ok, root_ok,
};
use rusqlite::{Connection, OptionalExtension, params};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

pub mod browse;
#[cfg(test)]
mod tests;

/// The owner's workspace roots (`[workspaces] roots`), each as configured
/// and as resolved.
#[derive(Clone, Debug)]
pub struct Roots {
    roots: Vec<(String /* as configured */, PathBuf /* resolved */)>,
    /// Who must own every directory a workspace path names: this user (a
    /// test sets another to see a directory someone else owns refused).
    uid: u32,
}

impl Roots {
    /// Each configured root: `~` (alone or as `~/…`) expanded to this
    /// user's home, then an absolute path with no `.` or `..` component
    /// that exists, is a directory owned by this uid, and has no symlinked
    /// component (each component `lstat`ed from `/`). No two roots are the
    /// same directory or one inside another (one directory, one name). Err
    /// names the root.
    pub fn new(configured: &[String]) -> Result<Roots> {
        Self::checked(configured, dirs::home_dir().as_deref(), unsafe {
            libc::getuid()
        })
    }

    fn checked(configured: &[String], home: Option<&Path>, uid: u32) -> Result<Roots> {
        if configured.len() > MAX_ROOTS {
            bail!("at most {MAX_ROOTS} workspace roots");
        }
        let mut roots: Vec<(String, PathBuf)> = Vec::with_capacity(configured.len());
        for root in configured {
            let resolved = resolve_root(root, home, uid)
                .map_err(|why| anyhow::anyhow!("workspace root {root:?}: {why}"))?;
            if let Some((other, _)) = roots
                .iter()
                .find(|(_, r)| r.starts_with(&resolved) || resolved.starts_with(r))
            {
                bail!("workspace roots {other:?} and {root:?} overlap");
            }
            roots.push((root.clone(), resolved));
        }
        Ok(Roots { roots, uid })
    }

    /// The roots as configured, in order (the first is the default spot).
    pub fn configured(&self) -> Vec<String> {
        self.roots.iter().map(|(root, _)| root.clone()).collect()
    }

    /// `{root, path}` → the existing directory, checked: the root
    /// configured (exactly as configured), the path one a request may name
    /// ([`request_path_ok`]; `""` the root itself, never `~`-expanded), and
    /// the root and every component under it `lstat`ed: no symlink, each a
    /// directory owned by this uid (every one, not only the last, so none
    /// can be swapped by another user after the check).
    pub fn existing(&self, rp: &RootPath) -> Result<PathBuf, PathRefusal> {
        let base = self.root(&rp.root)?;
        if !request_path_ok(&rp.path, true) {
            return Err(PathRefusal::BadPath);
        }
        self.walk(base, &rp.path)
    }

    /// A new path for a created workspace, as `(root as configured,
    /// relative path, directory)`. With `root_path`: the root configured,
    /// a non-empty path a request may name, which must not exist (as
    /// anything), its parent an existing directory as [`Roots::existing`]
    /// checks it; no `name` beside it (a name only names the default
    /// spot). With none: the first root, at `name` ([`create_name_ok`]), or
    /// `<repo-slug>-<ws_id>` with a repo, or `<ws_id>` with neither.
    pub fn new_spot(
        &self,
        root_path: Option<&RootPath>,
        name: Option<&str>,
        repo: Option<&str>,
        ws_id: &str,
    ) -> Result<(String, String, PathBuf), PathRefusal> {
        let (root, path) = match root_path {
            Some(rp) => {
                self.root(&rp.root)?;
                if name.is_some() || !request_path_ok(&rp.path, false) {
                    return Err(PathRefusal::BadPath);
                }
                (rp.root.as_str(), rp.path.clone())
            }
            None => {
                let (root, _) = self.roots.first().ok_or(PathRefusal::UnknownRoot)?;
                let path = match (name, repo) {
                    (Some(name), _) if create_name_ok(name) => name.to_string(),
                    (Some(_), _) => return Err(PathRefusal::BadPath),
                    (None, Some(repo)) if is_repo_key(repo) && is_workspace_id(ws_id) => {
                        format!("{}-{ws_id}", repo_slug(repo))
                    }
                    (None, None) if is_workspace_id(ws_id) => ws_id.to_string(),
                    _ => return Err(PathRefusal::BadPath),
                };
                (root.as_str(), path)
            }
        };
        let base = self.root(root)?;
        let (parent, _) = path.rsplit_once('/').unwrap_or(("", &path));
        let parent = self.walk(base, parent).map_err(|refusal| match refusal {
            PathRefusal::NotFound => PathRefusal::ParentMissing,
            other => other,
        })?;
        let dir = base.join(&path);
        debug_assert!(dir.starts_with(&parent));
        match std::fs::symlink_metadata(&dir) {
            Ok(_) => Err(PathRefusal::Exists),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((root.to_string(), path, dir)),
            // Can't tell (the parent can't be searched): nothing goes there.
            Err(_) => Err(PathRefusal::ParentMissing),
        }
    }

    /// Which root a directory (absolute, as `getcwd` gives it: a local
    /// launch's) is under, and its path relative to it, checked as
    /// [`Roots::existing`] checks a request's except that the owner's
    /// hidden directories count ([`rel_path_ok`]): none when it is under no
    /// root, or isn't a directory there of this user's with no symlinked
    /// component.
    pub fn locate(&self, dir: &Path) -> Option<(String, String)> {
        self.roots.iter().find_map(|(root, base)| {
            let rel = dir.strip_prefix(base).ok()?.to_str()?;
            if !rel_path_ok(rel, true) {
                return None;
            }
            self.walk(base, rel).ok()?;
            Some((root.clone(), rel.to_string()))
        })
    }

    /// Where a recorded workspace's directory is (`root` as configured,
    /// `path` relative to it), by name only: nothing on disk is checked.
    pub fn dir_of(&self, root: &str, path: &str) -> Option<PathBuf> {
        let base = self.root(root).ok()?;
        if !rel_path_ok(path, true) {
            return None;
        }
        Some(if path.is_empty() {
            base.to_path_buf()
        } else {
            base.join(path)
        })
    }

    /// The resolved root configured as `root`.
    fn root(&self, root: &str) -> Result<&Path, PathRefusal> {
        self.roots
            .iter()
            .find(|(configured, _)| configured == root)
            .map(|(_, resolved)| resolved.as_path())
            .ok_or(PathRefusal::UnknownRoot)
    }

    /// `base`, then each component of `rel` (`/`-separated, already
    /// checked) under it, each [`Roots::check_dir`]ed.
    fn walk(&self, base: &Path, rel: &str) -> Result<PathBuf, PathRefusal> {
        let mut dir = base.to_path_buf();
        self.check_dir(&dir)?;
        for component in rel.split('/').filter(|c| !c.is_empty()) {
            dir.push(component);
            self.check_dir(&dir)?;
        }
        Ok(dir)
    }

    /// `dir`, `lstat`ed: not a symlink, a directory, owned by this uid.
    fn check_dir(&self, dir: &Path) -> Result<(), PathRefusal> {
        let meta = std::fs::symlink_metadata(dir).map_err(|e| {
            if e.raw_os_error() == Some(libc::ENOTDIR) {
                PathRefusal::NotDirectory
            } else {
                PathRefusal::NotFound
            }
        })?;
        if meta.file_type().is_symlink() {
            Err(PathRefusal::Symlink)
        } else if !meta.is_dir() {
            Err(PathRefusal::NotDirectory)
        } else if !self.owner_ok(&meta) {
            Err(PathRefusal::NotOwned)
        } else {
            Ok(())
        }
    }

    /// Whether this user owns what `meta` describes.
    fn owner_ok(&self, meta: &Metadata) -> bool {
        meta.uid() == self.uid
    }
}

/// A configured root resolved and checked ([`Roots::new`]), or why not.
fn resolve_root(root: &str, home: Option<&Path>, uid: u32) -> Result<PathBuf, String> {
    if !root_ok(root) {
        return Err("not a root's form (1 to 1024 bytes, no control character)".into());
    }
    let expanded = match root.strip_prefix('~') {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => {
            let home = home.ok_or("no home directory to expand `~`")?;
            let rest = rest.trim_start_matches('/');
            if rest.is_empty() {
                home.to_path_buf()
            } else {
                home.join(rest)
            }
        }
        Some(_) => return Err("only `~` or `~/…` names a home directory".into()),
        None => PathBuf::from(root),
    };
    if !expanded.is_absolute() {
        return Err("not an absolute path".into());
    }
    let mut resolved = PathBuf::new();
    for component in expanded.components() {
        match component {
            Component::RootDir => resolved.push("/"),
            Component::Normal(name) => resolved.push(name),
            _ => return Err("has a `.` or `..` component".into()),
        }
        let meta = std::fs::symlink_metadata(&resolved).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                "doesn't exist".to_string()
            } else {
                format!("can't be read ({e})")
            }
        })?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "has a symlinked component ({}); name the directory it points to",
                resolved.display()
            ));
        }
        if !meta.is_dir() {
            return Err("not a directory".into());
        }
    }
    let meta = std::fs::symlink_metadata(&resolved).map_err(|e| e.to_string())?;
    if meta.uid() != uid {
        return Err("not owned by this user".into());
    }
    Ok(resolved)
}

/// Why a `{root, path}` isn't taken: each with a short, fixed detail that
/// names no path ([`PathRefusal::detail`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathRefusal {
    /// Not one of the configured roots.
    UnknownRoot,
    /// Not a relative path a request may name.
    BadPath,
    NotFound,
    NotDirectory,
    /// A directory another user owns.
    NotOwned,
    /// A symlinked component.
    Symlink,
    /// A created workspace's path is taken.
    Exists,
    /// A created workspace's parent doesn't exist.
    ParentMissing,
}

impl PathRefusal {
    /// The text a refusal's `forbidden` or `invalid_request` detail
    /// carries.
    pub fn detail(&self) -> &'static str {
        match self {
            Self::UnknownRoot => "not a workspace root",
            Self::BadPath => "not a relative path under the root",
            Self::NotFound => "no such directory",
            Self::NotDirectory => "not a directory",
            Self::NotOwned => "directory not owned by this user",
            Self::Symlink => "path has a symlinked component",
            Self::Exists => "path already exists",
            Self::ParentMissing => "parent directory doesn't exist",
        }
    }
}

const ID_CHARS: usize = 12;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// A new workspace id: `ws-` and 12 lowercase base32 characters from the
/// thread's CSPRNG, as session ids are made.
pub fn new_workspace_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let suffix: String = (0..ID_CHARS)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect();
    format!("ws-{suffix}")
}

/// A directory's project key: its Git `origin`'s, else `local:<directory
/// name>` (`memory::project::project_key_for`, today's rule). Runs Git:
/// off the async pass.
pub fn project_key(dir: &Path) -> String {
    crate::memory::project::project_key_for(dir)
}

/// The longest [`repo_slug`]: with `-` and a workspace id it stays within
/// a created name's bound.
const MAX_SLUG_BYTES: usize = MAX_NAME_BYTES - "-ws-".len() - ID_CHARS;

/// A repo's short, readable name for a default spot (`<repo-slug>-<ws-id>`):
/// its key's last segment, each character outside `[a-z0-9._-]` as `-`,
/// no leading `.`, at most [`MAX_SLUG_BYTES`] bytes; `repo` when nothing
/// is left. Not unique across repos (two repos may share a last segment):
/// the workspace id makes the spot unique.
pub fn repo_slug(repo: &str) -> String {
    let last = repo.rsplit('/').next().unwrap_or(repo);
    let slug: String = last
        .chars()
        .map(|c| {
            if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let slug = slug.trim_start_matches('.');
    // ASCII only: any byte is a character boundary.
    let slug = &slug[..slug.len().min(MAX_SLUG_BYTES)];
    if slug.is_empty() {
        "repo".to_string()
    } else {
        slug.to_string()
    }
}

/// A workspace Atem has used or made, as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkspaceRow {
    pub id: String,
    /// The root as configured.
    pub root: String,
    /// Relative to the root; `""` for the root itself.
    pub path: String,
    pub kind: WorkspaceKind,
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

/// The `workspaces` table: one live record (not `deleted`) per `{root,
/// path}`; deleted ones kept, so an id is never reused.
const TABLES: &str = "
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    root TEXT NOT NULL,
    path TEXT NOT NULL,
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
    CHECK ((ref_kind IS NULL) = (ref_name IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS workspaces_live_path
    ON workspaces(root, path) WHERE state != 'deleted';
";

/// The workspaces table in `db`, made if missing (every host-work store's
/// open: `host_work::Store::open_file`).
pub fn prepare(db: &Connection) -> rusqlite::Result<()> {
    let tx = db.unchecked_transaction()?;
    tx.execute_batch(TABLES)?;
    tx.commit()
}

const COLUMNS: &str = "id, root, path, kind, project, state, ref_kind, ref_name, branch, repo,
    created_by, created_at, last_used, reason, agent_config";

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

/// A value this build can't read, at column `i`.
fn unreadable(i: usize, what: &str) -> rusqlite::Error {
    rusqlite::Error::FromSqlConversionFailure(
        i,
        rusqlite::types::Type::Text,
        format!("workspace record: unknown {what}").into(),
    )
}

/// A row of [`COLUMNS`], strictly.
fn read_row(r: &rusqlite::Row) -> rusqlite::Result<WorkspaceRow> {
    let kind = match r.get::<_, String>(3)?.as_str() {
        "existing" => WorkspaceKind::Existing,
        "created" => WorkspaceKind::Created,
        _ => return Err(unreadable(3, "kind")),
    };
    let state = match r.get::<_, String>(5)?.as_str() {
        "preparing" => WorkspaceState::Preparing,
        "ready" => WorkspaceState::Ready,
        "failed" => WorkspaceState::Failed,
        "deleted" => WorkspaceState::Deleted,
        _ => return Err(unreadable(5, "state")),
    };
    let git_ref = match (
        r.get::<_, Option<String>>(6)?,
        r.get::<_, Option<String>>(7)?,
    ) {
        (None, None) => None,
        (Some(kind), Some(name)) => Some(match kind.as_str() {
            "branch" => RefName::Branch(name),
            "tag" => RefName::Tag(name),
            _ => return Err(unreadable(6, "ref kind")),
        }),
        _ => return Err(unreadable(6, "ref")),
    };
    let agent_config = match r.get::<_, i64>(14)? {
        0 => false,
        1 => true,
        _ => return Err(unreadable(14, "agent_config")),
    };
    Ok(WorkspaceRow {
        id: r.get(0)?,
        root: r.get(1)?,
        path: r.get(2)?,
        kind,
        project: r.get(4)?,
        state,
        git_ref,
        branch: r.get(8)?,
        repo: r.get(9)?,
        created_by: r.get(10)?,
        created_at: r.get(11)?,
        last_used: r.get(12)?,
        reason: r.get(13)?,
        agent_config,
    })
}

/// The workspace records in a host-work store's connection.
pub struct WorkspaceStore<'a> {
    db: &'a Connection,
}

impl<'a> WorkspaceStore<'a> {
    pub fn new(db: &'a Connection) -> Self {
        Self { db }
    }

    /// The record `id`, whatever its state.
    pub fn by_id(&self, id: &str) -> rusqlite::Result<Option<WorkspaceRow>> {
        self.db
            .query_row(
                &format!("SELECT {COLUMNS} FROM workspaces WHERE id=?1"),
                [id],
                read_row,
            )
            .optional()
    }

    /// The live (not deleted) record at exactly `{root, path}`.
    pub fn by_path(&self, root: &str, path: &str) -> rusqlite::Result<Option<WorkspaceRow>> {
        self.db
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM workspaces
                    WHERE root=?1 AND path=?2 AND state!='deleted'"
                ),
                [root, path],
                read_row,
            )
            .optional()
    }

    /// The live created workspace whose directory is `{root, path}` or
    /// contains it (the outermost, should two ever nest): a path naming a
    /// created workspace's directory, or anything inside it, is that
    /// workspace, never an existing directory of its own.
    pub fn enclosing(&self, root: &str, path: &str) -> rusqlite::Result<Option<WorkspaceRow>> {
        self.db
            .query_row(
                &format!(
                    "SELECT {COLUMNS} FROM workspaces
                    WHERE root=?1 AND kind='created' AND state!='deleted'
                        AND (path=?2 OR path='' OR substr(?2, 1, length(path)+1)=path||'/')
                    ORDER BY length(path) LIMIT 1"
                ),
                [root, path],
                read_row,
            )
            .optional()
    }

    /// The live record at `{root, path}` (whatever its kind: a caller
    /// looks for an [`enclosing`](WorkspaceStore::enclosing) created one
    /// first), else a new `existing`, `ready` one with a fresh id, used
    /// `now`.
    pub fn record_existing(
        &self,
        root: &str,
        path: &str,
        project: &str,
        now: u64,
    ) -> rusqlite::Result<WorkspaceRow> {
        if let Some(row) = self.by_path(root, path)? {
            return Ok(row);
        }
        let row = WorkspaceRow {
            id: self.fresh_id()?,
            root: root.to_string(),
            path: path.to_string(),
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
        self.insert(&row)?;
        Ok(row)
    }

    /// Records a workspace Atem creates, as given (an error when its id is
    /// taken or a live record holds its path).
    pub fn insert_created(&self, row: &WorkspaceRow) -> rusqlite::Result<()> {
        self.insert(row)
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

    /// Every live record, sorted by id.
    pub fn list(&self) -> rusqlite::Result<Vec<WorkspaceRow>> {
        let mut q = self.db.prepare(&format!(
            "SELECT {COLUMNS} FROM workspaces WHERE state!='deleted' ORDER BY id"
        ))?;
        q.query_map([], read_row)?.collect()
    }

    /// The created workspaces not deleted (`[workspaces] max` counts them).
    pub fn created_count(&self) -> rusqlite::Result<usize> {
        self.db.query_row(
            "SELECT count(*) FROM workspaces WHERE kind='created' AND state!='deleted'",
            [],
            |r| r.get(0),
        )
    }

    fn insert(&self, row: &WorkspaceRow) -> rusqlite::Result<()> {
        let (ref_kind, ref_name) = match &row.git_ref {
            None => (None, None),
            Some(RefName::Branch(name)) => (Some("branch"), Some(name.as_str())),
            Some(RefName::Tag(name)) => (Some("tag"), Some(name.as_str())),
        };
        self.db.execute(
            &format!(
                "INSERT INTO workspaces({COLUMNS})
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)"
            ),
            params![
                row.id,
                row.root,
                row.path,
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
            let id = new_workspace_id();
            if self.by_id(&id)?.is_none() {
                return Ok(id);
            }
        }
    }
}
