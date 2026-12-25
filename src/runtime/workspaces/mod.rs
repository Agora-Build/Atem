//! Agent workspaces on the host (designs/agent-workspaces.md §3): the
//! directories under the owner's configured roots where launched agents
//! work.
//!
//! - [`Roots`]: the configured roots, and every directory a request or a
//!   record names under them, checked on disk at each use from `/` down
//!   ([`Resolved`]);
//! - [`created`]: whether Atem created a directory, decided by what's in it,
//!   never by a record: a worktree linked into Atem's own bare clones
//!   ([`atem_clone_of`], [`created_clones_on`]) or a directory holding its
//!   workspace's marker ([`marker_id`]; never one with a `.git` on its way
//!   up to its root, which a repo's own tree could carry). That holds
//!   across reboots,
//!   remounts, restores, renames, reused inodes and any spelling;
//! - [`WorkspaceDb`] and [`WorkspaceStore`]: the workspaces Atem has used or
//!   made, in `runtime/workspaces.sqlite`, a file of its own (a new host
//!   identity retires the host-work store, never this). Bookkeeping, keyed
//!   by the directory's identity ([`DirId`]) and checked again on disk at
//!   every use ([`WorkspaceStore::validated`]): an identity isn't durable
//!   (a device number changes at a remount, a restore changes inodes, an
//!   inode is reused at once), so no decision about what a directory is
//!   rests on a record;
//! - [`scan`](browse::scan): one directory's subdirectories, for a
//!   picker (`workspace_browse`);
//! - [`prepare`]: the workspaces a launch creates, made off the pass (an
//!   empty directory, or a worktree of Atem's bare clone of an allowed
//!   repo), and what a stopped run left half made, settled at a start;
//! - [`lifecycle`]: a created workspace's removal (`workspace_delete`, the
//!   daily expiry of idle Git ones), the pruning of a bare clone no
//!   worktree uses, and the tombstones a stopped removal left;
//! - [`git`]: Git, bounded ([`git::Git`]: Atem's bare clones, one job's Git
//!   on a clone at a time, [`git::hold`]).
//!
//! [`project_key`], [`scan`](browse::scan) and every check here read
//! the disk (and Git): callers run them off the async pass
//! (`spawn_blocking`).
//!
//! A directory's project key is read, never guessed (ruling R10,
//! [`KeyRead`]): what Git answered, `local:<folder>` only where no `.git`
//! is on the way from the directory up to its root, else nothing. No
//! caller turns an unread key into one; each says what it does without
//! (`workspace_requests.rs`, `workspace_launch.rs`).
//!
//! Limits:
//!
//! - Roots bound the search for a `.git`: one above a root (dotfiles in
//!   `~`, with `~/Dev` a root) is out of view, as a root bounds everything
//!   else a workspace is, so a directory under the root with none on the
//!   way is outside Git (its folder's key, no Git work), never in the
//!   repository above.
//! - One runtime per set of roots: Atem's clones are known by their store,
//!   `<state>/repos` of this runtime's profile. A worktree of another
//!   store (another profile's, or this one moved) counts as a clone of a
//!   repo no one can name (its configuration stays out), not as Atem's.
//! - A created workspace moved keeping its identity (same filesystem)
//!   keeps its record only if a launch (or a lookup by its content)
//!   reaches it at its new place before a [`WorkspaceStore::validated`] of
//!   its record, which finds its old path empty and retires the record.
//! - A mount point under a root that is unmounted reads as a directory
//!   gone under the root (not found, or another directory there), so the
//!   records under it are retired; nothing on disk is removed because a
//!   record was retired (Git's worktree metadata included).

use anyhow::Result;
use atem_client::session::workspace::{
    MAX_NAME_BYTES, MAX_ROOTS, RootPath, create_name_ok, is_project_key, is_repo_key,
    is_workspace_id, rel_path_ok, request_path_ok, root_ok,
};
use std::fs::Metadata;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
#[cfg(target_os = "linux")]
use std::time::UNIX_EPOCH;
use std::time::{Duration, Instant};

use crate::session::{ALPHABET, ID_CHARS};

pub mod browse;
pub mod created;
pub mod git;
#[cfg(test)]
pub(crate) mod git_tests;
pub mod lifecycle;
#[cfg(test)]
mod lifecycle_tests;
pub mod prepare;
#[cfg(test)]
mod prepare_tests;
mod store;
#[cfg(test)]
mod store_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub use created::CloneInfo;
#[cfg(test)]
pub use created::marker_matches;
pub use created::{MARKER, atem_clone_of, created_clones_on, marker_id, write_marker};
#[cfg(test)]
pub use store::DB_FILE;
pub use store::{
    CloneName, StoreError, UNREAD_PROJECT, Validity, WorkspaceDb, WorkspaceRow, repos_dir,
};

/// A directory's identity on disk: its device and inode, and on Linux its
/// birth time where the filesystem keeps one (`statx`'s `stx_btime`),
/// whatever path spells it. Not durable: a device number can change at a
/// reboot or remount, a restore gives new inodes, and an inode is reused
/// as soon as its directory is removed (the birth time tells a reused one
/// apart, where there is one). Not on macOS: APFS never reuses an inode
/// number, and copying tools set birth times back. A worker's spec carries
/// the one its launch resolved (`WorkerSpec::dir_id`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct DirId {
    pub dev: u64,
    pub ino: u64,
    /// Nanoseconds since the Unix epoch.
    pub born: Option<u64>,
}

impl DirId {
    pub fn of(meta: &Metadata) -> DirId {
        #[cfg(target_os = "linux")]
        let born = meta
            .created()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .and_then(|d| u64::try_from(d.as_nanos()).ok());
        #[cfg(not(target_os = "linux"))]
        let born = None;
        DirId {
            dev: meta.dev(),
            ino: meta.ino(),
            born,
        }
    }

    /// The same directory: the same device and inode, and the same birth
    /// time when both have one.
    pub fn same(&self, other: &DirId) -> bool {
        self.dev == other.dev
            && self.ino == other.ino
            && match (self.born, other.born) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }
}

/// A directory under a root, checked on disk from `/` down: made only by
/// [`Roots`]' checks (and the module's tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    root: String,
    path: String,
    dir: PathBuf,
    chain: Vec<DirId>,
    id: DirId,
}

impl Resolved {
    /// The root as configured.
    pub fn root(&self) -> &str {
        &self.root
    }

    /// Relative to the root, as named (`""`: the root itself).
    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The identities of the root and of each component under it, the
    /// directory's last.
    pub fn chain(&self) -> &[DirId] {
        &self.chain
    }

    /// The directory's own identity.
    pub fn id(&self) -> DirId {
        self.id
    }

    /// The directory of its chain's `k`th entry (`0`: the root), as
    /// checked with it.
    pub(super) fn upto(&self, k: usize) -> Resolved {
        let k = k.min(self.chain.len() - 1);
        let path: Vec<&str> = self.path.split('/').filter(|c| !c.is_empty()).collect();
        let below = self.chain.len() - 1 - k;
        let mut dir = self.dir.clone();
        for _ in 0..below {
            dir.pop();
        }
        Resolved {
            root: self.root.clone(),
            path: path[..path.len() - below].join("/"),
            dir,
            chain: self.chain[..=k].to_vec(),
            id: self.chain[k],
        }
    }

    /// Every directory from `/` down to this one (for
    /// [`created_clones_on`]): none of them a symlink, as checked.
    pub fn dirs_from_slash(&self) -> Vec<PathBuf> {
        let mut dirs: Vec<PathBuf> = self.dir.ancestors().map(Path::to_path_buf).collect();
        dirs.reverse();
        dirs
    }
}

/// Where a created workspace goes, checked on disk ([`Roots::spot`]).
#[derive(Clone, Debug)]
pub struct NewSpot {
    /// The root as configured.
    pub root: String,
    /// Relative to the root.
    pub path: String,
    /// The directory to make (not there yet).
    pub dir: PathBuf,
    /// Its last component, made in `parent`.
    pub leaf: String,
    /// Its parent, an existing directory under the root, checked as
    /// [`Roots::existing`] checks one.
    pub parent: Resolved,
}

/// Whether a new workspace may go in `parent` (as [`Roots::spot`] checked
/// it): not when `parent`, or a directory above it up to its root, holds a
/// `.git` of any kind (a checkout or a worktree, Atem's or another's; one
/// that can't be read counts, [`git_entry`]) or a created workspace's
/// marker (anything named so). Two workspaces never share a working tree,
/// and none is made inside another (designs/agent-workspaces.md §3).
pub fn nesting(parent: &Resolved) -> Result<(), PathRefusal> {
    for dir in parent.dir().ancestors().take(parent.chain().len()) {
        if git_entry(dir) != Some(false) {
            return Err(PathRefusal::InsideCheckout);
        }
        match std::fs::symlink_metadata(dir.join(MARKER)) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(PathRefusal::InsideWorkspace),
        }
    }
    Ok(())
}

/// `spot`'s directory made with one `mkdir` (0755, before the umask) in
/// its parent as opened (not through a symlink, and the same directory its
/// check saw), its device and inode read from that parent: a component
/// swapped meanwhile is refused, never followed. The caller compares them
/// with its walk from the root ([`Roots::recorded`]).
pub fn make_dir(spot: &NewSpot) -> std::io::Result<(u64, u64)> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let parent = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(spot.parent.dir())?;
    let meta = parent.metadata()?;
    let id = spot.parent.id();
    if meta.dev() != id.dev || meta.ino() != id.ino {
        return Err(std::io::Error::other("the parent directory changed"));
    }
    let leaf = CString::new(spot.leaf.as_bytes()).map_err(std::io::Error::other)?;
    if unsafe { libc::mkdirat(parent.as_raw_fd(), leaf.as_ptr(), 0o755) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            leaf.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    // Their widths differ by platform (macOS's `st_dev` is 32 bits).
    #[allow(clippy::unnecessary_cast)]
    Ok((st.st_dev as u64, st.st_ino as u64))
}

/// The owner's folders (`runtime.toml`'s `folders`): the workspace roots.
#[derive(Clone, Debug)]
pub struct Roots {
    roots: Vec<Root>,
    checker: Checker,
}

#[derive(Clone, Debug)]
struct Root {
    /// As configured (a request names it so).
    configured: String,
    /// Expanded (`~`), absolute, no `.` or `..` component.
    dir: PathBuf,
}

/// What a directory on a workspace's path must be, and its identity.
#[derive(Clone, Debug)]
struct Checker {
    /// This user.
    uid: u32,
    /// This user's private group (its primary group, named as the user),
    /// whose members may write a directory under a root; none when the
    /// primary group is shared.
    private_gid: Option<u32>,
    /// Tests: directories read as another user's (the ownership seam).
    #[cfg(test)]
    foreign: std::collections::HashSet<PathBuf>,
    /// Tests: directories read with another identity (a remount, a
    /// restore, a reused inode).
    #[cfg(test)]
    renumbered: std::collections::HashMap<PathBuf, DirId>,
}

/// Where a directory is on a workspace's path.
#[derive(Clone, Copy)]
enum Own {
    /// A root, or under it: this user's; never writable by others (sticky
    /// or not); writable by its group only when that's this user's private
    /// group.
    User,
    /// A root's ancestor: this user's or the system's (uid 0); writable by
    /// others, or by a group other than this user's private group, only
    /// when sticky (as `/tmp`: no one renames what isn't theirs there).
    UserOrSystem,
}

impl Checker {
    fn this_user() -> Checker {
        let uid = unsafe { libc::getuid() };
        Checker {
            uid,
            private_gid: private_gid(uid),
            #[cfg(test)]
            foreign: Default::default(),
            #[cfg(test)]
            renumbered: Default::default(),
        }
    }

    /// Who owns `at` (`meta` its `lstat`).
    fn owner_of(&self, at: &Path, meta: &Metadata) -> u32 {
        #[cfg(test)]
        if self.foreign.contains(at) {
            // Neither this user nor the system.
            return self.uid.wrapping_add(1).max(1);
        }
        let _ = at;
        meta.uid()
    }

    /// `at`'s identity (`meta` its `lstat`).
    fn id_of(&self, at: &Path, meta: &Metadata) -> DirId {
        #[cfg(test)]
        if let Some(id) = self.renumbered.get(at) {
            return *id;
        }
        let _ = at;
        DirId::of(meta)
    }

    /// `at`, `lstat`ed and [`Checker::judge`]d; its identity.
    fn check(&self, at: &Path, own: Own) -> Result<DirId, PathRefusal> {
        let meta = std::fs::symlink_metadata(at).map_err(|e| io_refusal(&e))?;
        self.judge(at, &meta, own)?;
        Ok(self.id_of(at, &meta))
    }

    /// `at` (`meta` its `lstat`): not a symlink, a directory, owned and
    /// writable only as `own` says (another user who can write a directory
    /// can rename what's in it, or put files there).
    fn judge(&self, at: &Path, meta: &Metadata, own: Own) -> Result<(), PathRefusal> {
        if meta.file_type().is_symlink() {
            return Err(PathRefusal::Symlink);
        }
        if !meta.is_dir() {
            return Err(PathRefusal::NotDirectory);
        }
        let owner = self.owner_of(at, meta);
        let mode = meta.mode();
        let (owned, writable) = match own {
            Own::User => (
                owner == self.uid,
                mode & 0o002 != 0 || (mode & 0o020 != 0 && Some(meta.gid()) != self.private_gid),
            ),
            Own::UserOrSystem => (
                owner == self.uid || owner == 0,
                mode & 0o1000 == 0
                    && (mode & 0o002 != 0
                        || (mode & 0o020 != 0 && Some(meta.gid()) != self.private_gid)),
            ),
        };
        if !owned {
            Err(PathRefusal::NotOwned)
        } else if writable {
            Err(PathRefusal::Writable)
        } else {
            Ok(())
        }
    }

    /// `dir` (absolute, no `.` or `..`) from `/` down: each component
    /// [`judge`](Checker::judge)d, `dir` itself as a root, its ancestors as
    /// a root's. Its chain from `/`, or the refusal and where.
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
            chain.push(self.check(&at, own).map_err(|r| (r, at.clone()))?);
        }
        Ok(chain)
    }
}

/// `uid`'s private group: its primary group when that group is named as
/// the user and lists no other member (a user private group, as `useradd`
/// makes by default); else none. What remains: an ACL (POSIX or macOS)
/// can let others write a directory whose mode bits don't say so, and no
/// check here reads ACLs; and a group's members don't list the users whose
/// primary group it is, so another user whose primary gid is this group
/// would go unseen.
fn private_gid(uid: u32) -> Option<u32> {
    use std::ffi::CStr;
    let mut buf = vec![0 as libc::c_char; 16 * 1024];
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe { libc::getpwuid_r(uid, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut found) };
    if rc != 0 || found.is_null() || pwd.pw_name.is_null() {
        return None;
    }
    let user = unsafe { CStr::from_ptr(pwd.pw_name) }.to_bytes().to_vec();
    let gid = pwd.pw_gid;
    // A group's entry lists its members: grow the buffer while it's short.
    let mut size = 16 * 1024;
    loop {
        let mut buf = vec![0 as libc::c_char; size];
        let mut grp: libc::group = unsafe { std::mem::zeroed() };
        let mut found: *mut libc::group = std::ptr::null_mut();
        let rc =
            unsafe { libc::getgrgid_r(gid, &mut grp, buf.as_mut_ptr(), buf.len(), &mut found) };
        if rc == libc::ERANGE && size < 1024 * 1024 {
            size *= 2;
            continue;
        }
        if rc != 0 || found.is_null() || grp.gr_name.is_null() {
            return None;
        }
        let name = unsafe { CStr::from_ptr(grp.gr_name) }.to_bytes();
        let mut members = Vec::new();
        let mut member = grp.gr_mem;
        while !member.is_null() && !unsafe { *member }.is_null() {
            members.push(unsafe { CStr::from_ptr(*member) }.to_bytes());
            member = unsafe { member.add(1) };
        }
        return is_private(name, &members, &user).then_some(gid);
    }
}

/// A group named `name` with `members` is `user`'s private group: named as
/// the user, and no member but the user.
fn is_private(name: &[u8], members: &[&[u8]], user: &[u8]) -> bool {
    name == user && members.iter().all(|m| *m == user)
}

impl Roots {
    /// Each configured root: `~` (alone or as `~/…`) expanded to this
    /// user's home; then an absolute path, no `.` or `..` component, every
    /// component from `/` a directory (no symlink); the root this user's,
    /// writable by no other user (sticky or not) and by its group only when
    /// that's this user's private group; its ancestors this user's or the
    /// system's, writable by others or by a group other than this user's
    /// private group only when sticky (as `/tmp`). No root may be another,
    /// or be inside another, by identity (whatever their spellings). Err
    /// names the root.
    ///
    /// What remains: an agent reads instructions from every ancestor of
    /// its directory (Claude Code reads each `CLAUDE.md` up to `/`), so a
    /// root under a sticky directory others write (`/tmp`) lets them put
    /// one above it.
    #[cfg(test)]
    pub fn new(configured: &[String]) -> Result<Roots> {
        Self::checked(
            configured,
            dirs::home_dir().as_deref(),
            Checker::this_user(),
        )
    }

    /// [`Roots::usable`], the first folder that doesn't hold an error.
    #[cfg(test)]
    fn checked(configured: &[String], home: Option<&Path>, checker: Checker) -> Result<Roots> {
        let (roots, skipped) = Self::checked_each(configured, home, checker);
        match skipped.first() {
            Some((i, why)) => anyhow::bail!("workspace root {:?}: {why}", configured[*i]),
            None => Ok(roots),
        }
    }

    /// The folders of `configured` that hold, in order, each checked as
    /// above; and those that don't, each with its index in `configured`
    /// and why. One folder's failure skips that folder alone
    /// (`runtime.toml`'s `folders`: a bad entry is skipped whole). Of two
    /// that overlap, the later is the one skipped; so are those past the
    /// first [`MAX_ROOTS`] that hold.
    pub fn usable(configured: &[String]) -> (Roots, Vec<(usize, String)>) {
        Self::checked_each(
            configured,
            dirs::home_dir().as_deref(),
            Checker::this_user(),
        )
    }

    fn checked_each(
        configured: &[String],
        home: Option<&Path>,
        checker: Checker,
    ) -> (Roots, Vec<(usize, String)>) {
        let mut roots: Vec<Root> = Vec::new();
        let mut chains: Vec<Vec<DirId>> = Vec::new();
        let mut skipped = Vec::new();
        for (i, root) in configured.iter().enumerate() {
            let why = if roots.len() == MAX_ROOTS {
                Err(format!("at most {MAX_ROOTS} folders"))
            } else {
                expand(root, home).map_err(str::to_owned).and_then(|dir| {
                    let chain = checker.root_chain(&dir).map_err(|(refusal, at)| {
                        format!("{} ({})", refusal.detail(), at.display())
                    })?;
                    chains.push(chain);
                    let other = overlap(&chains).map(|(a, _)| a);
                    match other {
                        Some(other) => {
                            chains.pop();
                            Err(format!(
                                "it and {:?} overlap (one is, or is inside, the other)",
                                roots[other].configured
                            ))
                        }
                        None => Ok(dir),
                    }
                })
            };
            match why {
                Ok(dir) => roots.push(Root {
                    configured: root.clone(),
                    dir,
                }),
                Err(why) => skipped.push((i, why)),
            }
        }
        (Roots { roots, checker }, skipped)
    }

    /// The roots as configured, in order (the first is the default spot).
    pub fn configured(&self) -> Vec<String> {
        self.roots.iter().map(|r| r.configured.clone()).collect()
    }

    /// `{root, path}` a request names → the existing directory: the root
    /// exactly as configured, the path one a request may name
    /// ([`request_path_ok`]; `""` the root itself, never `~`-expanded),
    /// the root's chain from `/` checked again as [`Roots::new`] checks it,
    /// and each directory under the root this user's and writable by no
    /// one else (its group only when that's this user's private group).
    /// These checks narrow a swap of a component between this check and
    /// its use; they don't close it: a use compares the directory's
    /// identity with this one's ([`Resolved::id`]) when it gets there.
    pub fn existing(&self, rp: &RootPath) -> Result<Resolved, PathRefusal> {
        let root = self.root(&rp.root)?;
        if !request_path_ok(&rp.path, true) {
            return Err(PathRefusal::BadPath);
        }
        self.resolve(root, &rp.path).map_err(|(r, _)| r)
    }

    /// A recorded workspace (its root as configured and its path as first
    /// recorded) checked on disk again as [`Roots::existing`] checks a
    /// request's, except that a hidden component is taken ([`rel_path_ok`]).
    /// [`WorkspaceStore::validated`] compares its identity with the
    /// record's.
    pub fn recorded(&self, root: &str, path: &str) -> Result<Resolved, PathRefusal> {
        self.recorded_where(root, path).map_err(|(r, _)| r)
    }

    /// [`Roots::recorded`], and where a refusal came from: the root and
    /// what's above it ([`Where::Root`], an unconfigured root and a bad
    /// path included), or under it.
    pub(super) fn recorded_where(
        &self,
        root: &str,
        path: &str,
    ) -> Result<Resolved, (PathRefusal, Where)> {
        let root = self.root(root).map_err(|r| (r, Where::Root))?;
        if !rel_path_ok(path, true) {
            return Err((PathRefusal::BadPath, Where::Root));
        }
        self.resolve(root, path)
    }

    /// The directory `{root, path}` spells (the root as configured, its
    /// path as recorded), by name alone (nothing on disk read); none for a
    /// root not configured.
    pub fn dir_of(&self, root: &str, path: &str) -> Option<PathBuf> {
        self.root(root).ok().map(|r| r.dir.join(path))
    }

    /// Where a created workspace goes, by its name alone (nothing on disk
    /// read): with `root_path`, the root configured and a non-empty path a
    /// request may name, no `name` beside it (a name only names the default
    /// spot); with none, the first root, at `name` ([`create_name_ok`]), or
    /// `<repo-slug>-<ws_id>` with a repo, or `<ws_id>` with neither. As
    /// `(root as configured, relative path, directory)`.
    pub fn spot_of(
        &self,
        root_path: Option<&RootPath>,
        name: Option<&str>,
        repo: Option<&str>,
        ws_id: &str,
    ) -> Result<(String, String, PathBuf), PathRefusal> {
        let (root, path) = self.place(root_path, name, repo, ws_id)?;
        Ok((root.configured.clone(), path.clone(), root.dir.join(&path)))
    }

    /// [`Roots::spot_of`]'s root and path.
    fn place(
        &self,
        root_path: Option<&RootPath>,
        name: Option<&str>,
        repo: Option<&str>,
        ws_id: &str,
    ) -> Result<(&Root, String), PathRefusal> {
        match root_path {
            Some(rp) => {
                let root = self.root(&rp.root)?;
                if name.is_some() {
                    return Err(PathRefusal::NameWithPath);
                }
                if !request_path_ok(&rp.path, false) {
                    return Err(PathRefusal::BadPath);
                }
                Ok((root, rp.path.clone()))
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
                Ok((root, path))
            }
        }
    }

    /// A new path for a created workspace ([`Roots::spot_of`]), checked on
    /// disk: it must not exist (as anything), and its parent must be an
    /// existing directory as [`Roots::existing`] checks it. Nothing is
    /// made; the caller creates it with one `mkdir` in that parent
    /// ([`make_dir`]), having checked nothing created is on its way
    /// ([`nesting`]).
    pub fn spot(
        &self,
        root_path: Option<&RootPath>,
        name: Option<&str>,
        repo: Option<&str>,
        ws_id: &str,
    ) -> Result<NewSpot, PathRefusal> {
        let (root, path) = self.place(root_path, name, repo, ws_id)?;
        let (parent, leaf) = path.rsplit_once('/').unwrap_or(("", &path));
        let leaf = leaf.to_string();
        let parent = self
            .resolve(root, parent)
            .map_err(|refusal| match refusal {
                (PathRefusal::NotFound, _) => PathRefusal::ParentMissing,
                (other, _) => other,
            })?;
        let dir = root.dir.join(&path);
        debug_assert!(dir.starts_with(&parent.dir));
        match std::fs::symlink_metadata(&dir) {
            Ok(_) => Err(PathRefusal::Exists),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(NewSpot {
                root: root.configured.clone(),
                path,
                dir,
                leaf,
                parent,
            }),
            Err(e) => Err(io_refusal(&e)),
        }
    }

    /// [`Roots::spot`] as `(root as configured, relative path, directory)`
    /// (tests).
    #[cfg(test)]
    pub fn new_spot(
        &self,
        root_path: Option<&RootPath>,
        name: Option<&str>,
        repo: Option<&str>,
        ws_id: &str,
    ) -> Result<(String, String, PathBuf), PathRefusal> {
        self.spot(root_path, name, repo, ws_id)
            .map(|spot| (spot.root, spot.path, spot.dir))
    }

    /// Which root a directory (absolute, as `getcwd` gives it: a local
    /// launch's) is under, found by identity (whatever spells the root),
    /// and the directory checked under it as [`Roots::existing`] checks a
    /// request's: none when it is under no root, is a root itself (a root
    /// is never a workspace), has a symlinked or hidden component under it
    /// (a local session there belongs to no workspace), or fails a check.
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
        let identity = |at: &Path| {
            let meta = std::fs::symlink_metadata(at).ok()?;
            (meta.is_dir() && !meta.file_type().is_symlink()).then(|| self.checker.id_of(at, &meta))
        };
        let roots: Vec<Option<DirId>> = self.roots.iter().map(|r| identity(&r.dir)).collect();
        let mut at = PathBuf::from("/");
        for i in 0..=names.len() {
            if i > 0 {
                at.push(names[i - 1]);
            }
            let id = identity(&at)?;
            if let Some(k) = roots.iter().position(|r| r.is_some_and(|r| r.same(&id))) {
                let rel = names[i..].join("/");
                if !request_path_ok(&rel, false) {
                    return None;
                }
                return self.resolve(&self.roots[k], &rel).ok();
            }
        }
        None
    }

    /// Whether `dir` is one of the folders or below one, whatever symlinks
    /// either is reached through.
    pub fn hold(&self, dir: &Path) -> bool {
        let canonical = |dir: &Path| std::fs::canonicalize(dir).ok();
        canonical(dir).is_some_and(|dir| {
            let mut roots = self.roots.iter().filter_map(|root| canonical(&root.dir));
            roots.any(|root| dir.starts_with(root))
        })
    }

    /// The root configured exactly as `root`.
    fn root(&self, root: &str) -> Result<&Root, PathRefusal> {
        self.roots
            .iter()
            .find(|r| r.configured == root)
            .ok_or(PathRefusal::UnknownRoot)
    }

    /// `rel` (`/`-separated, already checked) under `root`: the root's
    /// chain from `/` checked again, then each component under it; a
    /// refusal with where it came from.
    fn resolve(&self, root: &Root, rel: &str) -> Result<Resolved, (PathRefusal, Where)> {
        let from_slash = self
            .checker
            .root_chain(&root.dir)
            .map_err(|(r, _)| (r, Where::Root))?;
        let mut id = *from_slash
            .last()
            .ok_or((PathRefusal::BadPath, Where::Root))?;
        let mut chain = vec![id];
        let mut dir = root.dir.clone();
        for component in rel.split('/').filter(|c| !c.is_empty()) {
            dir.push(component);
            id = self
                .checker
                .check(&dir, Own::User)
                .map_err(|r| (r, Where::Under))?;
            chain.push(id);
        }
        Ok(Resolved {
            root: root.configured.clone(),
            path: rel.to_string(),
            dir,
            chain,
            id,
        })
    }
}

/// Where a refusal of a recorded path came from ([`Roots::recorded_where`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Where {
    /// The root itself or a directory above it (or the root unknown): the
    /// record's directory may well be there still.
    Root,
    /// A directory under the root.
    Under,
}

/// The first two roots (by index) of which one is, or is inside, the
/// other: one's own identity (its chain's last) in the other's chain from
/// `/`.
fn overlap(chains: &[Vec<DirId>]) -> Option<(usize, usize)> {
    let within = |chain: &[DirId], id: &DirId| chain.iter().any(|c| c.same(id));
    for (a, chain_a) in chains.iter().enumerate() {
        for (b, chain_b) in chains.iter().enumerate().skip(a + 1) {
            let (Some(id_a), Some(id_b)) = (chain_a.last(), chain_b.last()) else {
                continue;
            };
            if within(chain_b, id_a) || within(chain_a, id_b) {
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
    /// A directory on the path others may write ([`Roots::new`]).
    Writable,
    /// A directory on the path this user can't search.
    Permission,
    /// Another I/O error.
    Unreadable,
    /// A created workspace's path is taken.
    Exists,
    /// A created workspace's parent doesn't exist.
    ParentMissing,
    /// A created workspace's path is inside a Git checkout ([`nesting`]).
    InsideCheckout,
    /// A created workspace's path is inside one Atem created ([`nesting`]).
    InsideWorkspace,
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
            Self::InsideCheckout => "the path is inside a Git checkout",
            Self::InsideWorkspace => "the path is inside a workspace Atem created",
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

/// A directory's project key as read (ruling R10): what Git answered, the
/// folder's own key where no Git is on the way, or nothing. Never a guess:
/// no caller turns [`KeyRead::Unknown`] into a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyRead {
    /// Git answered: its repository's `origin`
    /// ([`atem_client::repo::repo_key_of_remote`]), else
    /// `local:<the repository root's folder name>`.
    Read(String),
    /// No `.git` from the directory up to its root (roots bound the
    /// search: one above the root isn't looked at): `local:<its folder
    /// name>`.
    NoGit(String),
    /// A `.git` is on the way and Git failed, ran out of time or was cut
    /// short (a deadline, no slot): no key.
    Unknown,
}

impl KeyRead {
    /// The key, when one was read.
    pub fn key(&self) -> Option<&str> {
        match self {
            Self::Read(key) | Self::NoGit(key) => Some(key),
            Self::Unknown => None,
        }
    }

    /// [`KeyRead::key`], owned.
    pub fn into_key(self) -> Option<String> {
        match self {
            Self::Read(key) | Self::NoGit(key) => Some(key),
            Self::Unknown => None,
        }
    }
}

/// `at`'s project key, today's rule (`memory::repo`) bounded by `at`'s
/// root (ruling R10, [`KeyRead`]): its repository's `origin`, else
/// `local:<the repository root's folder name>`, when a `.git` is on the
/// way from it up to its root; `local:<its own folder name>` when none is;
/// else [`KeyRead::Unknown`]. Git bounded ([`PROJECT_KEY_TIMEOUT`] a
/// call). Read from the directory at each use, never from a record.
/// Blocking: off the async pass.
pub fn project_key(at: &Resolved) -> KeyRead {
    project_key_until(at, PROJECT_KEY_TIMEOUT, None, None)
}

/// [`project_key`] with each Git call ([`git::run`]) given `timeout`, none
/// running past `deadline`, and, with `slots`, Git run only in one of
/// them (waited for until `deadline`): [`KeyRead::Unknown`] on an error, a
/// timeout, the deadline or no slot.
pub(crate) fn project_key_until(
    at: &Resolved,
    timeout: Duration,
    deadline: Option<Instant>,
    slots: Option<&git::Slots>,
) -> KeyRead {
    project_key_in(at.dir(), at.path(), timeout, deadline, slots)
}

/// [`project_key_until`] for `dir`, `path` (relative to its root) its
/// spelling under the root.
pub(crate) fn project_key_in(
    dir: &Path,
    path: &str,
    timeout: Duration,
    deadline: Option<Instant>,
    slots: Option<&git::Slots>,
) -> KeyRead {
    if !git_on_the_way_in(dir, path) {
        let key = atem_client::repo::local_folder_key(&git::folder_name(dir));
        return match is_project_key(&key) {
            true => KeyRead::NoGit(key),
            false => KeyRead::Unknown,
        };
    }
    let wait = || deadline.unwrap_or_else(|| Instant::now() + timeout);
    let _slot = match slots {
        Some(slots) => match slots.take(wait()) {
            Some(slot) => Some(slot),
            None => return KeyRead::Unknown,
        },
        None => None,
    };
    let left = || {
        deadline.map_or(timeout, |d| {
            timeout.min(d.saturating_duration_since(Instant::now()))
        })
    };
    if left().is_zero() {
        return KeyRead::Unknown;
    }
    match git::run(dir, &["remote", "get-url", "origin"], left()) {
        Ok(url) => {
            if let Some(key) = atem_client::repo::repo_key_of_remote(url.trim())
                .filter(|key| is_project_key(key))
            {
                return KeyRead::Read(key);
            }
        }
        // Git hangs here: asking again would too.
        Err(git::GitError::Timeout) => return KeyRead::Unknown,
        // No such remote: Git's exit code 2 (the next call says where the
        // repository is). Any other failure can't say, so no key.
        Err(git::GitError::Failed { code: Some(2), .. }) => {}
        Err(_) => return KeyRead::Unknown,
    }
    if left().is_zero() {
        return KeyRead::Unknown;
    }
    match git::run(dir, &["rev-parse", "--show-toplevel"], left()) {
        Ok(top) if !top.trim().is_empty() => {
            let key =
                atem_client::repo::local_folder_key(&git::folder_name(Path::new(top.trim())));
            match is_project_key(&key) {
                true => KeyRead::Read(key),
                false => KeyRead::Unknown,
            }
        }
        _ => KeyRead::Unknown,
    }
}

/// Whether a `.git` (directory, file or anything else) is in `at`'s
/// directory or one above it up to its root. One above the root (dotfiles
/// in `~`) isn't looked at: roots bound the search, as a root bounds
/// everything else a workspace is (its key, its Git work).
pub(crate) fn git_on_the_way(at: &Resolved) -> bool {
    git_on_the_way_in(at.dir(), at.path())
}

/// [`git_on_the_way`] for `dir`, `path` (relative to its root) its
/// spelling under the root.
fn git_on_the_way_in(dir: &Path, path: &str) -> bool {
    let below = path.split('/').filter(|c| !c.is_empty()).count();
    dir.ancestors()
        .take(below + 1)
        .any(|dir| git_entry(dir) != Some(false))
}

/// Whether `dir` holds a `.git` of any kind (a symlink included): `Some`
/// when the disk said (only `NotFound` is "none"), none when it couldn't
/// (EIO, ESTALE, EACCES…: not known to be absent, so read as there).
pub(crate) fn git_entry(dir: &Path) -> Option<bool> {
    match std::fs::symlink_metadata(dir.join(".git")) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

/// The longest [`repo_slug`]: with `-` and a workspace id it stays within
/// a created name's bound.
const MAX_SLUG_BYTES: usize = MAX_NAME_BYTES - "-ws-".len() - ID_CHARS;

/// The name of a repo's bare clone in Atem's store (`<state>/repos`, one
/// per repo): `<repo-slug>-<8 hex>.git`, the hex the first four bytes of
/// the SHA-256 of the repo's key, so two repos sharing a last segment have
/// clones of their own. The one definition: a clone is made under it
/// (`prepare.rs`) and a worktree's clone is told as a repo's by it
/// (`workspace_launch.rs`, whether the repo's agent configuration loads).
pub fn bare_name(repo: &str) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(repo.as_bytes());
    format!(
        "{}-{}.git",
        repo_slug(repo),
        atem_client::encoding::hex(&digest[..4])
    )
}

/// A repo's short, readable name for a default spot (`<repo-slug>-<ws-id>`):
/// its key's last segment, each character outside `[a-z0-9._-]` as `-`,
/// no leading `.`, at most [`MAX_SLUG_BYTES`] bytes; `repo` when nothing
/// is left. Not unique across repos (two repos may share a last segment):
/// the workspace id makes the spot unique, and a bare clone's name adds a
/// hash of the key ([`bare_name`]).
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

/// `text` on one line for `runtime.log` (its control characters as spaces),
/// at most 512 bytes of it.
pub fn one_line(text: &str) -> String {
    let mut line = String::new();
    for c in text.trim().chars() {
        if line.len() + c.len_utf8() > 512 {
            line.push('…');
            break;
        }
        line.push(if c.is_control() { ' ' } else { c });
    }
    line
}
