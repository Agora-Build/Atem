//! Agent workspaces on the host (designs/agent-workspaces.md §3): the
//! directories under the owner's configured roots where launched agents
//! work.
//!
//! - [`Roots`]: the configured roots, and every directory a request or a
//!   record names under them, checked on disk at each use from `/` down
//!   ([`Resolved`]: the directory and its identity chain);
//! - [`WorkspaceDb`] and [`WorkspaceStore`]: the workspaces Atem has used or
//!   made, in `runtime/workspaces.sqlite`, a file of its own (a new host
//!   identity retires the host-work store, never this), one live record per
//!   directory by its identity on disk ([`DirId`]), never by its spelling;
//! - [`browse`](browse::browse): one directory's subdirectories, for a
//!   picker;
//! - [`git`]: Git, bounded.
//!
//! A directory is known by its identity (`st_dev`, `st_ino`), not by how a
//! request spells it: on a case-insensitive filesystem (macOS's default),
//! through another root or a bind mount, `A/WS` is the created workspace at
//! `a/ws` ([`WorkspaceStore::enclosing`]), never a second, existing one.
//!
//! [`project_key`] and [`browse`](browse::browse) run Git and every check
//! here reads the disk: callers run them off the async pass
//! (`spawn_blocking`).
// Wired into launches and the workspace requests by the next steps of
// designs/agent-workspaces.md's Stage 1.
#![cfg_attr(not(test), allow(dead_code))]

use anyhow::{Result, bail};
use atem_client::session::workspace::{
    MAX_NAME_BYTES, MAX_ROOTS, RefName, RootPath, WorkspaceKind, WorkspaceState, create_name_ok,
    is_project_key, is_repo_key, is_workspace_id, reason_ok, ref_name_ok, rel_path_ok,
    request_path_ok, root_ok,
};
use rusqlite::types::Value;
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::fs::{Metadata, OpenOptions};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use crate::session::{ALPHABET, ID_CHARS};

pub mod browse;
pub mod git;
#[cfg(test)]
mod tests;

/// A directory's identity on disk: its device and inode, whatever path
/// spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct DirId {
    pub dev: u64,
    pub ino: u64,
}

impl DirId {
    pub fn of(meta: &Metadata) -> DirId {
        DirId {
            dev: meta.dev(),
            ino: meta.ino(),
        }
    }
}

/// A directory under a root, checked on disk.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The root as configured.
    pub root: String,
    /// Relative to the root, as named (`""`: the root itself).
    pub path: String,
    pub dir: PathBuf,
    /// The identities of the root and of each component under it, the
    /// directory's last.
    pub chain: Vec<DirId>,
}

impl Resolved {
    /// The directory's own identity.
    pub fn id(&self) -> DirId {
        *self.chain.last().expect("a chain holds at least the root")
    }
}

/// The owner's workspace roots (`[workspaces] roots`).
#[derive(Clone, Debug)]
pub struct Roots {
    roots: Vec<Root>,
    owner: Owner,
}

#[derive(Clone, Debug)]
struct Root {
    /// As configured (a request names it so).
    configured: String,
    /// Expanded (`~`), absolute, no `.` or `..` component.
    dir: PathBuf,
}

/// Who a directory on a workspace's path must belong to, and the check of
/// each one.
#[derive(Clone, Debug)]
struct Owner {
    /// This user.
    uid: u32,
    /// Tests: directories read as another user's (the ownership seam).
    #[cfg(test)]
    foreign: std::collections::HashSet<PathBuf>,
}

/// Whose a directory may be.
#[derive(Clone, Copy)]
enum Own {
    /// This user's: a root, and everything under it.
    User,
    /// This user's or the system's (uid 0): a root's ancestors.
    UserOrSystem,
}

impl Owner {
    fn this_user() -> Owner {
        Owner {
            uid: unsafe { libc::getuid() },
            #[cfg(test)]
            foreign: Default::default(),
        }
    }

    /// Who owns `at` (`meta` its `lstat`).
    fn of(&self, at: &Path, meta: &Metadata) -> u32 {
        #[cfg(test)]
        if self.foreign.contains(at) {
            // Neither this user nor the system.
            return self.uid.wrapping_add(1).max(1);
        }
        let _ = at;
        meta.uid()
    }

    /// `at`, `lstat`ed and [`Owner::judge`]d.
    fn check(&self, at: &Path, own: Own) -> Result<Metadata, PathRefusal> {
        let meta = std::fs::symlink_metadata(at).map_err(|e| io_refusal(&e))?;
        self.judge(at, &meta, own)?;
        Ok(meta)
    }

    /// `at` (`meta` its `lstat`): not a symlink, a directory, owned as
    /// `own` says, and not writable by others unless sticky (another user
    /// could rename what's in it; group write is allowed).
    fn judge(&self, at: &Path, meta: &Metadata, own: Own) -> Result<(), PathRefusal> {
        if meta.file_type().is_symlink() {
            return Err(PathRefusal::Symlink);
        }
        if !meta.is_dir() {
            return Err(PathRefusal::NotDirectory);
        }
        let owner = self.of(at, meta);
        let owned = match own {
            Own::User => owner == self.uid,
            Own::UserOrSystem => owner == self.uid || owner == 0,
        };
        if !owned {
            return Err(PathRefusal::NotOwned);
        }
        if meta.mode() & 0o002 != 0 && meta.mode() & 0o1000 == 0 {
            return Err(PathRefusal::Writable);
        }
        Ok(())
    }

    /// `dir` (absolute, no `.` or `..`) from `/` down: each component
    /// [`judge`](Owner::judge)d, `dir` itself this user's, its ancestors
    /// this user's or the system's. Its chain from `/`, or the refusal and
    /// where.
    fn root_chain(&self, dir: &Path) -> Result<Vec<DirId>, (PathRefusal, PathBuf)> {
        let count = dir.components().count();
        let mut at = PathBuf::new();
        let mut chain = Vec::with_capacity(count);
        for (i, component) in dir.components().enumerate() {
            match component {
                Component::RootDir => at.push("/"),
                Component::Normal(name) => at.push(name),
                _ => return Err((PathRefusal::BadPath, at)),
            }
            let own = if i + 1 == count {
                Own::User
            } else {
                Own::UserOrSystem
            };
            let meta = self.check(&at, own).map_err(|r| (r, at.clone()))?;
            chain.push(DirId::of(&meta));
        }
        Ok(chain)
    }
}

impl Roots {
    /// Each configured root: `~` (alone or as `~/…`) expanded to this
    /// user's home; then an absolute path, no `.` or `..` component, whose
    /// every component from `/` is a directory (no symlink) not writable by
    /// others unless sticky, the root owned by this uid and its ancestors
    /// by this uid or the system. No root may be another, or be inside
    /// another, by identity (whatever their spellings). Err names the root.
    pub fn new(configured: &[String]) -> Result<Roots> {
        Self::checked(configured, dirs::home_dir().as_deref(), Owner::this_user())
    }

    fn checked(configured: &[String], home: Option<&Path>, owner: Owner) -> Result<Roots> {
        if configured.len() > MAX_ROOTS {
            bail!("at most {MAX_ROOTS} workspace roots");
        }
        let mut roots = Vec::with_capacity(configured.len());
        let mut chains = Vec::with_capacity(configured.len());
        for root in configured {
            let dir = expand(root, home)
                .map_err(|why| anyhow::anyhow!("workspace root {root:?}: {why}"))?;
            let chain = owner.root_chain(&dir).map_err(|(refusal, at)| {
                anyhow::anyhow!(
                    "workspace root {root:?}: {} ({})",
                    refusal.detail(),
                    at.display()
                )
            })?;
            chains.push(chain);
            roots.push(Root {
                configured: root.clone(),
                dir,
            });
        }
        if let Some((a, b)) = overlap(&chains) {
            bail!(
                "workspace roots {:?} and {:?} overlap (one is, or is inside, the other)",
                roots[a].configured,
                roots[b].configured
            );
        }
        Ok(Roots { roots, owner })
    }

    /// The roots as configured, in order (the first is the default spot).
    pub fn configured(&self) -> Vec<String> {
        self.roots.iter().map(|r| r.configured.clone()).collect()
    }

    /// `{root, path}` a request names → the existing directory: the root
    /// exactly as configured, the path one a request may name
    /// ([`request_path_ok`]; `""` the root itself, never `~`-expanded),
    /// every directory from `/` checked as [`Roots::new`] checks a root's,
    /// and each under the root this user's. These checks narrow a swap of a
    /// component between this check and its use; they don't close it: a
    /// use compares the directory's identity with this one's
    /// ([`Resolved::id`]) when it gets there.
    pub fn existing(&self, rp: &RootPath) -> Result<Resolved, PathRefusal> {
        let root = self.root(&rp.root)?;
        if !request_path_ok(&rp.path, true) {
            return Err(PathRefusal::BadPath);
        }
        self.resolve(root, &rp.path)
    }

    /// A recorded workspace (its root as configured and its path as first
    /// recorded) checked on disk again as [`Roots::existing`] checks a
    /// request's, except that a hidden component is taken ([`rel_path_ok`]):
    /// a caller compares [`Resolved::id`] with the record's identity.
    pub fn recorded(&self, root: &str, path: &str) -> Result<Resolved, PathRefusal> {
        let root = self.root(root)?;
        if !rel_path_ok(path, true) {
            return Err(PathRefusal::BadPath);
        }
        self.resolve(root, path)
    }

    /// A new path for a created workspace, as `(root as configured,
    /// relative path, directory)`. With `root_path`: the root configured,
    /// a non-empty path a request may name, which must not exist (as
    /// anything), its parent an existing directory as [`Roots::existing`]
    /// checks it; no `name` beside it (a name only names the default
    /// spot). With none: the first root, at `name` ([`create_name_ok`]), or
    /// `<repo-slug>-<ws_id>` with a repo, or `<ws_id>` with neither.
    /// Nothing is made; the caller creates it with one `mkdir`.
    pub fn new_spot(
        &self,
        root_path: Option<&RootPath>,
        name: Option<&str>,
        repo: Option<&str>,
        ws_id: &str,
    ) -> Result<(String, String, PathBuf), PathRefusal> {
        let (root, path) = match root_path {
            Some(rp) => {
                let root = self.root(&rp.root)?;
                if name.is_some() {
                    return Err(PathRefusal::NameWithPath);
                }
                if !request_path_ok(&rp.path, false) {
                    return Err(PathRefusal::BadPath);
                }
                (root, rp.path.clone())
            }
            None => {
                let root = self.roots.first().ok_or(PathRefusal::UnknownRoot)?;
                let path = match (name, repo) {
                    (Some(name), _) if create_name_ok(name) => name.to_string(),
                    (Some(_), _) => return Err(PathRefusal::BadName),
                    (None, Some(repo)) if !is_repo_key(repo) => return Err(PathRefusal::BadRepo),
                    _ if !is_workspace_id(ws_id) => return Err(PathRefusal::BadId),
                    (None, Some(repo)) => format!("{}-{ws_id}", repo_slug(repo)),
                    (None, None) => ws_id.to_string(),
                };
                (root, path)
            }
        };
        let (parent, _) = path.rsplit_once('/').unwrap_or(("", &path));
        let parent = self
            .resolve(root, parent)
            .map_err(|refusal| match refusal {
                PathRefusal::NotFound => PathRefusal::ParentMissing,
                other => other,
            })?;
        let dir = root.dir.join(&path);
        debug_assert!(dir.starts_with(&parent.dir));
        match std::fs::symlink_metadata(&dir) {
            Ok(_) => Err(PathRefusal::Exists),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Ok((root.configured.clone(), path, dir))
            }
            Err(e) => Err(io_refusal(&e)),
        }
    }

    /// Which root a directory (absolute, as `getcwd` gives it: a local
    /// launch's) is under, found by identity (whatever spells the root),
    /// and the directory checked under it as [`Roots::existing`] checks a
    /// request's: none when it is under no root, has a symlinked or
    /// hidden component under it (a local session there belongs to no
    /// workspace), or fails a check.
    pub fn locate(&self, dir: &Path) -> Option<Resolved> {
        let mut components = dir.components();
        if components.next() != Some(Component::RootDir) {
            return None;
        }
        let names: Vec<&str> = components
            .map(|c| match c {
                Component::Normal(name) => name.to_str(),
                _ => None,
            })
            .collect::<Option<_>>()?;
        let roots: Vec<Option<DirId>> = self
            .roots
            .iter()
            .map(|r| {
                let meta = std::fs::symlink_metadata(&r.dir).ok()?;
                meta.is_dir().then(|| DirId::of(&meta))
            })
            .collect();
        let mut at = PathBuf::from("/");
        for i in 0..=names.len() {
            if i > 0 {
                at.push(names[i - 1]);
            }
            let meta = std::fs::symlink_metadata(&at).ok()?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return None;
            }
            let id = DirId::of(&meta);
            if let Some(k) = roots.iter().position(|r| *r == Some(id)) {
                let rel = names[i..].join("/");
                if !request_path_ok(&rel, true) {
                    return None;
                }
                return self.resolve(&self.roots[k], &rel).ok();
            }
        }
        None
    }

    /// The root configured exactly as `root`.
    fn root(&self, root: &str) -> Result<&Root, PathRefusal> {
        self.roots
            .iter()
            .find(|r| r.configured == root)
            .ok_or(PathRefusal::UnknownRoot)
    }

    /// `rel` (`/`-separated, already checked) under `root`: the root's
    /// chain from `/` checked again, then each component under it, this
    /// user's.
    fn resolve(&self, root: &Root, rel: &str) -> Result<Resolved, PathRefusal> {
        let from_slash = self.owner.root_chain(&root.dir).map_err(|(r, _)| r)?;
        let mut chain = vec![*from_slash.last().expect("a root has components")];
        let mut dir = root.dir.clone();
        for component in rel.split('/').filter(|c| !c.is_empty()) {
            dir.push(component);
            let meta = self.owner.check(&dir, Own::User)?;
            chain.push(DirId::of(&meta));
        }
        Ok(Resolved {
            root: root.configured.clone(),
            path: rel.to_string(),
            dir,
            chain,
        })
    }
}

/// The first two roots (by index) of which one is, or is inside, the
/// other: one's own identity (its chain's last) in the other's chain from
/// `/`.
fn overlap(chains: &[Vec<DirId>]) -> Option<(usize, usize)> {
    for (a, chain_a) in chains.iter().enumerate() {
        for (b, chain_b) in chains.iter().enumerate().skip(a + 1) {
            let (Some(id_a), Some(id_b)) = (chain_a.last(), chain_b.last()) else {
                continue;
            };
            if chain_b.contains(id_a) || chain_a.contains(id_b) {
                return Some((a, b));
            }
        }
    }
    None
}

/// A configured root expanded (`~`, `~/…`) and checked for its form: an
/// absolute path with no `.` or `..` component.
fn expand(root: &str, home: Option<&Path>) -> Result<PathBuf, &'static str> {
    if !root_ok(root) {
        return Err("not a root's form (1 to 1024 bytes, no control character)");
    }
    if root.split('/').any(|c| c == "." || c == "..") {
        return Err("has a `.` or `..` component");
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
        Some(_) => return Err("only `~` or `~/…` names a home directory"),
        None => PathBuf::from(root),
    };
    if !expanded.is_absolute() {
        return Err("not an absolute path");
    }
    if expanded
        .components()
        .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err("has a `.` or `..` component");
    }
    Ok(expanded)
}

/// What an I/O error on a directory of the path refuses.
fn io_refusal(e: &std::io::Error) -> PathRefusal {
    match e.raw_os_error() {
        Some(libc::ENOENT) => PathRefusal::NotFound,
        Some(libc::ENOTDIR) => PathRefusal::NotDirectory,
        Some(libc::EACCES | libc::EPERM) => PathRefusal::Permission,
        _ => PathRefusal::Unreadable,
    }
}

/// Why a directory isn't taken: each with a short, fixed detail of its own
/// that names no path ([`PathRefusal::detail`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathRefusal {
    /// Not one of the configured roots.
    UnknownRoot,
    /// Not a relative path a request may name.
    BadPath,
    /// Not a name for a new workspace.
    BadName,
    /// A name beside a `{root, path}` (a name only names the default spot).
    NameWithPath,
    /// Not a repo key.
    BadRepo,
    /// Not a workspace id.
    BadId,
    NotFound,
    NotDirectory,
    /// A directory on the path someone else owns.
    NotOwned,
    /// A symlinked component.
    Symlink,
    /// A directory on the path writable by others, not sticky.
    Writable,
    /// A directory on the path this user can't search.
    Permission,
    /// Another I/O error.
    Unreadable,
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
            Self::BadPath => "not a relative path a request may name",
            Self::BadName => "not a name for a new workspace",
            Self::NameWithPath => "a name goes only with the default spot",
            Self::BadRepo => "not a repo key",
            Self::BadId => "not a workspace id",
            Self::NotFound => "no such directory",
            Self::NotDirectory => "not a directory",
            Self::NotOwned => "a directory on the path isn't owned by this user",
            Self::Symlink => "the path has a symlinked component",
            Self::Writable => "a directory on the path is writable by other users",
            Self::Permission => "permission denied on the path",
            Self::Unreadable => "a directory on the path can't be read",
            Self::Exists => "the path already exists",
            Self::ParentMissing => "the parent directory doesn't exist",
        }
    }
}

/// A new workspace id: `ws-` and the session ids' random part (12
/// lowercase base32 characters from the thread's CSPRNG).
pub fn new_workspace_id() -> String {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    let suffix: String = (0..ID_CHARS)
        .map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())] as char)
        .collect();
    format!("ws-{suffix}")
}

/// Each Git call of [`project_key`].
pub const PROJECT_KEY_TIMEOUT: Duration = Duration::from_secs(10);

/// A directory's project key, today's rule (`memory::project`): its
/// repository's `origin` ([`atem_client::project::project_key_of_remote`]),
/// else `local:<the repository root's folder name>`, else `local:<its own
/// folder name>`; Git bounded ([`project_key_bounded`] with
/// [`PROJECT_KEY_TIMEOUT`]). Blocking: off the async pass.
pub fn project_key(dir: &Path) -> String {
    project_key_bounded(dir, PROJECT_KEY_TIMEOUT)
}

/// [`project_key`] with each Git call ([`git::run`]) given `timeout`: on
/// an error or a timeout, the folder name's key, as `project_key_for` falls
/// back when Git fails.
pub fn project_key_bounded(dir: &Path, timeout: Duration) -> String {
    project_key_until(dir, timeout, None)
}

/// [`project_key_bounded`], no Git call running past `deadline`.
fn project_key_until(dir: &Path, timeout: Duration, deadline: Option<Instant>) -> String {
    let fallback = || atem_client::project::local_project_key(&git::folder_name(dir));
    let left = || {
        deadline.map_or(timeout, |d| {
            timeout.min(d.saturating_duration_since(Instant::now()))
        })
    };
    if left().is_zero() {
        return fallback();
    }
    match git::run(dir, &["remote", "get-url", "origin"], left()) {
        Ok(url) => {
            if let Some(key) = atem_client::project::project_key_of_remote(url.trim())
                .filter(|key| is_project_key(key))
            {
                return key;
            }
        }
        // Git hangs here: asking again would too.
        Err(git::GitError::Timeout) => return fallback(),
        Err(_) => {}
    }
    if left().is_zero() {
        return fallback();
    }
    match git::run(dir, &["rev-parse", "--show-toplevel"], left()) {
        Ok(top) if !top.trim().is_empty() => Some(atem_client::project::local_project_key(
            &git::folder_name(Path::new(top.trim())),
        ))
        .filter(|key| is_project_key(key))
        .unwrap_or_else(fallback),
        _ => fallback(),
    }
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
    /// The root as configured, as first recorded.
    pub root: String,
    /// Relative to the root, as first recorded; `""` for the root itself.
    pub path: String,
    /// The directory's identity: what the record is of.
    pub dir_id: DirId,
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

/// The workspaces' file in the runtime's state directory.
pub const DB_FILE: &str = "workspaces.sqlite";

/// The `workspaces` table: one live record (not `deleted`) per directory
/// identity; deleted ones kept, so an id is never reused. `dev` and `ino`
/// are stored as their 64 bits (SQLite's integers are signed).
const TABLES: &str = "
CREATE TABLE IF NOT EXISTS workspaces (
    id TEXT PRIMARY KEY,
    root TEXT NOT NULL,
    path TEXT NOT NULL,
    dev INTEGER NOT NULL,
    ino INTEGER NOT NULL,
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
}

impl WorkspaceDb {
    /// `<state>/workspaces.sqlite`, made if missing, private as the
    /// host-work store is (the state directory 0700; the file 0600, this
    /// user's, never through a symlink), with its table.
    pub fn open(state: &Path) -> Result<WorkspaceDb> {
        super::worker::private_dir(state)?;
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
        Ok(WorkspaceDb { db })
    }

    pub fn store(&self) -> WorkspaceStore<'_> {
        WorkspaceStore::new(&self.db)
    }
}

const COLUMNS: &str = "id, root, path, dev, ino, kind, project, state, ref_kind, ref_name,
    branch, repo, created_by, created_at, last_used, reason, agent_config";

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
    (0..17).map(|i| r.get::<_, Value>(i)).collect()
}

/// A stored row read strictly: each field of its form (Task 1's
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
    };
    let kind = match text(5)?.as_str() {
        "existing" => WorkspaceKind::Existing,
        "created" => WorkspaceKind::Created,
        _ => return None,
    };
    let project = text(6).filter(|p| is_project_key(p))?;
    let state = match text(7)?.as_str() {
        "preparing" => WorkspaceState::Preparing,
        "ready" => WorkspaceState::Ready,
        "failed" => WorkspaceState::Failed,
        "deleted" => WorkspaceState::Deleted,
        _ => return None,
    };
    let git_ref = match (opt_text(8)?, opt_text(9)?) {
        (None, None) => None,
        (Some(kind), Some(name)) => Some(match kind.as_str() {
            "branch" => RefName::Branch(name),
            "tag" => RefName::Tag(name),
            _ => return None,
        }),
        _ => return None,
    };
    let branch = opt_text(10)?;
    let repo = opt_text(11)?;
    let created_by = opt_text(12)?;
    let reason = opt_text(15)?;
    let agent_config = match int(16)? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let created_at = u64::try_from(int(13)?).ok()?;
    let last_used = u64::try_from(int(14)?).ok()?;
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

/// The workspace records in a connection ([`WorkspaceDb::store`]).
pub struct WorkspaceStore<'a> {
    db: &'a Connection,
}

impl<'a> WorkspaceStore<'a> {
    pub fn new(db: &'a Connection) -> Self {
        Self { db }
    }

    /// The record `id`, whatever its state (an error when it can't be read).
    pub fn by_id(&self, id: &str) -> rusqlite::Result<Option<WorkspaceRow>> {
        self.one(
            &format!("SELECT {COLUMNS} FROM workspaces WHERE id=?1"),
            [Value::Text(id.to_string())],
        )
    }

    /// The live (not deleted) record of the directory `dir`.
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

    /// The live created workspace that is any directory of `chain` (a
    /// [`Resolved::chain`]: the root's, then each component's), the
    /// outermost first: a directory that is a created workspace, or is
    /// inside one, is that workspace, never an existing directory of its
    /// own, whatever spells it.
    pub fn enclosing(&self, chain: &[DirId]) -> rusqlite::Result<Option<WorkspaceRow>> {
        for dir in chain {
            if let Some(row) = self.by_dir(*dir)?
                && row.kind == WorkspaceKind::Created
            {
                return Ok(Some(row));
            }
        }
        Ok(None)
    }

    /// The workspace `at` is, recorded in one transaction: the created one
    /// enclosing it ([`WorkspaceStore::enclosing`]); else the live record
    /// of its directory (whatever spelled it first); else a new `existing`,
    /// `ready` record with a fresh id, used `now`, spelled as `at` names
    /// it.
    pub fn record_existing(
        &self,
        at: &Resolved,
        project: &str,
        now: u64,
    ) -> rusqlite::Result<WorkspaceRow> {
        let tx = self
            .db
            .is_autocommit()
            .then(|| Transaction::new_unchecked(self.db, TransactionBehavior::Immediate))
            .transpose()?;
        if let Some(created) = self.enclosing(&at.chain)? {
            return Ok(created);
        }
        let dir = at.id();
        let row = WorkspaceRow {
            id: self.fresh_id()?,
            root: at.root.clone(),
            path: at.path.clone(),
            dir_id: dir,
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
        let row = self
            .by_dir(dir)?
            .ok_or(rusqlite::Error::QueryReturnedNoRows)?;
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

    /// Every live record, sorted by id; a record this build can't read is
    /// left out (a `runtime.log` line, once per id).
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
                VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17){on_conflict}"
            ),
            params![
                row.id,
                row.root,
                row.path,
                row.dir_id.dev as i64,
                row.dir_id.ino as i64,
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

/// A raw row's id, for a log line.
fn id_text(raw: &[Value]) -> String {
    match raw.first() {
        Some(Value::Text(id)) => id.clone(),
        other => format!("{other:?}"),
    }
}
