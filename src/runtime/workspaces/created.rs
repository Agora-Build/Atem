//! Whether Atem created a directory, read from the directory itself, never
//! from a record (records are keyed by identities that don't last: a
//! remount, a restore or a reused inode changes them):
//!
//! - a Git workspace Atem created is a worktree of one of Atem's bare
//!   clones (`<state>/repos/<slug>.git`): its `.git` is a file whose
//!   `gitdir:` names `<state>/repos/<slug>.git/worktrees/<name>`
//!   ([`atem_clone_of`]). A launch asks [`created_clone_enclosing`] whether
//!   its directory is, or is inside, such a worktree (whose repo's own
//!   agent configuration is off unless that repo allows it);
//! - a non-Git workspace Atem created holds a marker file,
//!   [`MARKER`], whose content is its workspace id, written right after its
//!   `mkdir` ([`write_marker`]). Deleting one needs the marker to match its
//!   record ([`marker_matches`]): a missing or changed marker never lets
//!   Atem delete a directory.
use atem_client::session::workspace::is_workspace_id;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

/// The most of a `.git` file read.
const MAX_GITFILE: u64 = 4096;

/// A worktree of one of Atem's bare clones.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CloneInfo {
    /// The bare clone (`<repos>/<slug>.git`).
    pub bare: PathBuf,
    /// The worktree's name in it (`<bare>/worktrees/<name>`).
    pub worktree_name: String,
}

/// `dir` as a worktree of one of Atem's bare clones under `repos_dir`:
/// `dir/.git` a regular file (not a symlink) of at most 4 KiB holding
/// exactly one line, `gitdir: <path>` (a relative path read from `dir`,
/// as `worktree.useRelativePaths` writes it), naming
/// `<slug>.git/worktrees/<name>` under `repos_dir`, normalized by name or
/// canonicalized (either spelling of either path: a worktree whose
/// metadata is gone still counts, the safe direction for a launch).
pub fn atem_clone_of(dir: &Path, repos_dir: &Path) -> Option<CloneInfo> {
    let gitfile = dir.join(".git");
    let meta = std::fs::symlink_metadata(&gitfile).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_GITFILE {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(&gitfile)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_GITFILE + 1).read_to_string(&mut text).ok()?;
    if text.len() as u64 > MAX_GITFILE {
        return None;
    }
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let target = line.strip_prefix("gitdir: ")?;
    if target.is_empty() || target.contains(['\n', '\r', '\0']) {
        return None;
    }
    let target = dir.join(target);
    let targets = [normalized(&target), std::fs::canonicalize(&target).ok()];
    let stores = [
        Some(repos_dir.to_path_buf()),
        std::fs::canonicalize(repos_dir).ok(),
    ];
    for store in stores.iter().flatten() {
        for target in targets.iter().flatten() {
            if let Some(info) = worktree_under(store, target) {
                return Some(info);
            }
        }
    }
    None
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
    let parts: Vec<&str> = rel
        .components()
        .map(|c| match c {
            Component::Normal(name) => name.to_str(),
            _ => None,
        })
        .collect::<Option<_>>()?;
    match parts.as_slice() {
        [bare, "worktrees", name] if bare.len() > ".git".len() && bare.ends_with(".git") => {
            Some(CloneInfo {
                bare: store.join(bare),
                worktree_name: (*name).to_string(),
            })
        }
        _ => None,
    }
}

/// The outermost directory of `dirs_from_slash` (every directory from `/`
/// down to one a launch resolved: [`super::Resolved::dirs_from_slash`])
/// that is a worktree of one of Atem's bare clones, and which: a directory
/// inside a created clone is that clone, whatever spells it.
pub fn created_clone_enclosing(
    dirs_from_slash: &[PathBuf],
    repos_dir: &Path,
) -> Option<(PathBuf, CloneInfo)> {
    dirs_from_slash
        .iter()
        .find_map(|dir| atem_clone_of(dir, repos_dir).map(|info| (dir.clone(), info)))
}

/// A created non-Git workspace's marker file.
pub const MARKER: &str = ".atem-workspace";

/// Writes `dir`'s marker (0600, exactly `ws_id`), made new (never over an
/// existing file or through a symlink), synced with its directory entry.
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

/// Whether `dir`'s marker names `ws_id`: a regular file (not a symlink) of
/// this user's holding exactly the id.
pub fn marker_matches(dir: &Path, ws_id: &str) -> bool {
    if !is_workspace_id(ws_id) {
        return false;
    }
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(dir.join(MARKER))
    else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } || meta.len() > 64 {
        return false;
    }
    let mut text = Vec::new();
    file.take(65).read_to_end(&mut text).is_ok() && text == ws_id.as_bytes()
}
