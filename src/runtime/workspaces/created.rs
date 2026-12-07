//! Whether Atem created a directory, read from the directory itself, never
//! from a record (records are keyed by identities that don't last: a
//! remount, a restore or a reused inode changes them):
//!
//! - a Git workspace Atem created is a worktree of one of Atem's bare
//!   clones (`<state>/repos/<slug>.git`): its `.git` is a file whose
//!   `gitdir:` names `<state>/repos/<slug>.git/worktrees/<name>`
//!   ([`atem_clone_of`]). A launch asks [`created_clones_on`] for every
//!   such clone its directory is, or is inside (the repo's own agent
//!   configuration loads only if each of them allows it);
//! - a non-Git workspace Atem created holds a marker file, [`MARKER`],
//!   whose content is its workspace id, written right after its `mkdir`
//!   ([`write_marker`]). Deleting one needs the marker to match its record
//!   ([`marker_matches`]): a missing or changed marker never lets Atem
//!   delete a directory.
use atem_client::session::workspace::is_workspace_id;
use std::ffi::OsStr;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

/// The most of a `.git` file read.
const MAX_GITFILE: u64 = 4096;

/// A worktree of one of Atem's bare clones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneInfo {
    /// The bare clone (`<repos>/<slug>.git`).
    pub bare: PathBuf,
    /// The bare clone's name in the store (`<slug>.git`; lossily UTF-8).
    pub bare_name: String,
    /// The worktree's name in it (`<bare>/worktrees/<name>`; lossily
    /// UTF-8).
    pub worktree_name: String,
}

/// What `dir/.git` is.
enum GitFile {
    /// None, a directory, a symlink: no worktree's link.
    None,
    /// A clone of a repo no one can name: a `.git` file another user owns
    /// (whose clone it names can't be trusted), or one naming a worktree of
    /// another Atem store (`…/runtime/repos/<x>.git/worktrees/<n>`: another
    /// profile's, or this one's moved).
    Unknown,
    /// One of Atem's worktrees.
    Atem(CloneInfo),
    /// Another worktree's link (the owner's own).
    Other,
}

/// `dir` as a worktree of one of Atem's bare clones under `repos_dir`:
/// `dir/.git` a regular file of this user's (not a symlink) of at most
/// 4 KiB, read as bytes: `gitdir: <path>`, its trailing CR and LF dropped
/// as Git drops them, one line, no NUL (a relative path read from `dir`, as
/// `worktree.useRelativePaths` writes it), naming
/// `<slug>.git/worktrees/<name>` under `repos_dir`, normalized by name or
/// canonicalized (either spelling of either path: a worktree whose
/// metadata is gone still counts, the safe direction for a launch).
pub fn atem_clone_of(dir: &Path, repos_dir: &Path) -> Option<CloneInfo> {
    match git_file(dir, repos_dir, &|meta: &Metadata| meta.uid()) {
        GitFile::Atem(info) => Some(info),
        _ => None,
    }
}

fn git_file(dir: &Path, repos_dir: &Path, owner_of: &dyn Fn(&Metadata) -> u32) -> GitFile {
    let gitfile = dir.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&gitfile) else {
        return GitFile::None;
    };
    if !meta.file_type().is_file() {
        return GitFile::None;
    }
    if owner_of(&meta) != unsafe { libc::getuid() } {
        return GitFile::Unknown;
    }
    let Some(target) = read_link(&gitfile) else {
        return GitFile::Other;
    };
    if let Some(info) = clone_named(dir, &target, repos_dir) {
        return GitFile::Atem(info);
    }
    let target = dir.join(OsStr::from_bytes(&target));
    let shaped = [normalized(&target), std::fs::canonicalize(&target).ok()]
        .iter()
        .flatten()
        .any(|t| store_shaped(t));
    if shaped {
        GitFile::Unknown
    } else {
        GitFile::Other
    }
}

/// `target` shaped as a worktree of an Atem store:
/// `…/runtime/repos/<x>.git/worktrees/<n>`.
fn store_shaped(target: &Path) -> bool {
    let parts: Vec<&OsStr> = target.iter().collect();
    match parts.as_slice() {
        [.., runtime, repos, bare, worktrees, _name] => {
            *runtime == "runtime"
                && *repos == "repos"
                && *worktrees == "worktrees"
                && bare.len() > ".git".len()
                && bare.as_bytes().ends_with(b".git")
        }
        _ => false,
    }
}

/// The path a `.git` file's one `gitdir:` line names, as bytes.
fn read_link(gitfile: &Path) -> Option<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(gitfile)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_GITFILE + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_GITFILE {
        return None;
    }
    let rest = bytes.strip_prefix(b"gitdir: ")?;
    let end = rest
        .iter()
        .rposition(|&b| b != b'\n' && b != b'\r')
        .map_or(0, |i| i + 1);
    let target = &rest[..end];
    (!target.is_empty() && !target.contains(&b'\n') && !target.contains(&0))
        .then(|| target.to_vec())
}

/// The clone `target` (read from `dir`'s `.git`) names under the store.
fn clone_named(dir: &Path, target: &[u8], repos_dir: &Path) -> Option<CloneInfo> {
    let target = dir.join(OsStr::from_bytes(target));
    let targets = [normalized(&target), std::fs::canonicalize(&target).ok()];
    let stores = [
        Some(repos_dir.to_path_buf()),
        std::fs::canonicalize(repos_dir).ok(),
    ];
    stores.iter().flatten().find_map(|store| {
        targets
            .iter()
            .flatten()
            .find_map(|target| worktree_under(store, target))
    })
}

/// `path` (absolute) with its `.` and `..` components applied by name.
fn normalized(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::Normal(name) => out.push(name),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() || out.as_os_str().is_empty() {
                    return None;
                }
            }
            Component::Prefix(_) => return None,
        }
    }
    out.is_absolute().then_some(out)
}

/// `target` as `<store>/<slug>.git/worktrees/<name>`, exactly.
fn worktree_under(store: &Path, target: &Path) -> Option<CloneInfo> {
    let rel = target.strip_prefix(store).ok()?;
    let parts: Vec<&OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .collect::<Option<_>>()?;
    match parts.as_slice() {
        [bare, worktrees, name]
            if *worktrees == "worktrees"
                && bare.len() > ".git".len()
                && bare.as_bytes().ends_with(b".git") =>
        {
            Some(CloneInfo {
                bare: store.join(bare),
                bare_name: bare.to_string_lossy().into_owned(),
                worktree_name: name.to_string_lossy().into_owned(),
            })
        }
        _ => None,
    }
}

/// Every directory of `dirs_from_slash` (every directory from `/` down to
/// one a launch resolved: [`super::Resolved::dirs_from_slash`]) that is a
/// worktree of one of Atem's bare clones, outermost first, with which; and
/// with none every one whose `.git` file another user owns, or names a
/// worktree of another Atem store (`…/runtime/repos/<x>.git/worktrees/<n>`):
/// a clone of a repo no one can name, which whatever asks treats as
/// unknown, never as no clone.
pub fn created_clones_on(
    dirs_from_slash: &[PathBuf],
    repos_dir: &Path,
) -> Vec<(PathBuf, Option<CloneInfo>)> {
    clones_on(dirs_from_slash, repos_dir, &|meta: &Metadata| meta.uid())
}

/// [`created_clones_on`] with who owns a `.git` file read by `owner_of`
/// (the tests' seam).
pub(crate) fn clones_on(
    dirs_from_slash: &[PathBuf],
    repos_dir: &Path,
    owner_of: &dyn Fn(&Metadata) -> u32,
) -> Vec<(PathBuf, Option<CloneInfo>)> {
    dirs_from_slash
        .iter()
        .filter_map(|dir| match git_file(dir, repos_dir, owner_of) {
            GitFile::Atem(info) => Some((dir.clone(), Some(info))),
            GitFile::Unknown => Some((dir.clone(), None)),
            GitFile::None | GitFile::Other => None,
        })
        .collect()
}

/// A created non-Git workspace's marker file.
pub const MARKER: &str = ".atem-workspace";

/// Writes `dir`'s marker (0600, exactly `ws_id`), made new (never over an
/// existing file or through a symlink), synced with its directory entry.
// Created workspaces (Stage 2, agent-workspaces.md §8): a created non-Git workspace's marker.
#[cfg_attr(not(test), allow(dead_code))]
pub fn write_marker(dir: &Path, ws_id: &str) -> std::io::Result<()> {
    if !is_workspace_id(ws_id) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a workspace id",
        ));
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir.join(MARKER))?;
    file.write_all(ws_id.as_bytes())?;
    file.sync_all()?;
    File::open(dir)?.sync_all()
}

/// The workspace id `dir`'s marker names: a regular file (not a symlink)
/// of this user's holding exactly a workspace id.
pub fn marker_id(dir: &Path) -> Option<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(dir.join(MARKER))
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } || meta.len() > 64 {
        return None;
    }
    let mut text = Vec::new();
    file.take(65).read_to_end(&mut text).ok()?;
    String::from_utf8(text)
        .ok()
        .filter(|id| is_workspace_id(id))
}

/// Whether `dir`'s marker names `ws_id` ([`marker_id`]); the store reads it
/// through its probes (`WorkspaceStore::proves`).
#[cfg(test)]
pub fn marker_matches(dir: &Path, ws_id: &str) -> bool {
    is_workspace_id(ws_id) && marker_id(dir).as_deref() == Some(ws_id)
}
