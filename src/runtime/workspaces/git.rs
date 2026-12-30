//! Git for workspaces, bounded: every call has a timeout that kills it
//! (and anything it started), its output is bounded, and nothing of the
//! runtime's own environment steers it (`GIT_*` removed, no prompt, no
//! askpass, no optional locks, no stdin). Blocking: callers run it off the
//! async pass.
//!
//! [`Git`] is what created workspaces do with Atem's bare clones
//! (designs/agent-workspaces.md §3, "Where created workspaces go" and
//! "Lifecycle"): clone, fetch one ref, add, list and remove worktrees,
//! delete a branch; one job's Git on a clone at a time ([`hold`]). Each of its
//! calls runs no hook (the clone's own, or the user's `core.hooksPath`) and
//! no fsmonitor, and writes worktree links as absolute paths; a ref is named
//! fully qualified (`refs/heads/…`, `refs/tags/…`), after `--` wherever Git
//! takes one, and only once it passed [`checked_ref`]. A clone's URL comes
//! from `[[repos]]` only, and Git runs with the host's own credentials (its
//! SSH keys, its credential helper). The uncommitted and unpushed work of a
//! checkout is `GitWork::read`'s (`workspace_launch.rs`).
use atem_client::session::workspace::{RefName, ref_name_ok};
use std::ffi::{OsStr, OsString};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The most of a call's stdout, and of its stderr, kept (the rest is read
/// and dropped, so the child never blocks on a full pipe).
pub const MAX_OUTPUT: usize = 64 * 1024;

/// How long a call's output reader waits on its quiet pipe before it looks
/// again whether git exited ([`Drained`]).
const DRAIN_POLL_MS: libc::c_int = 100;

#[derive(Debug)]
pub enum GitError {
    /// `git` couldn't be started (or waited for).
    Spawn(std::io::Error),
    /// It ran past its timeout and was killed.
    Timeout,
    /// It exited unsuccessfully: its code (none when a signal ended it)
    /// and its stderr (bounded, lossily UTF-8).
    Failed { code: Option<i32>, stderr: String },
    /// Its stdout wasn't UTF-8.
    NotUtf8,
    /// Never given to Git (a ref name it could misread, a URL it could
    /// read as an option): why.
    Refused(&'static str),
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "git couldn't run: {e}"),
            Self::Timeout => f.write_str("git timed out"),
            Self::Refused(why) => f.write_str(why),
            Self::Failed { code, stderr } => {
                match code {
                    Some(code) => write!(f, "git exited with {code}")?,
                    None => f.write_str("git was ended by a signal")?,
                }
                let stderr = stderr.trim();
                if stderr.is_empty() {
                    Ok(())
                } else {
                    write!(f, ": {stderr}")
                }
            }
            Self::NotUtf8 => f.write_str("git's output isn't UTF-8"),
        }
    }
}

impl std::error::Error for GitError {}

enum Event {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    Exited(std::io::Result<ExitStatus>),
}

/// `git -C <dir> <args…>`, its stdout on success ([`exec`]).
pub fn run<S: AsRef<OsStr>>(dir: &Path, args: &[S], timeout: Duration) -> Result<String, GitError> {
    run_in(dir, args, timeout, None)
}

/// [`run`], counted in `groups` while it runs (killed with them at an
/// orderly stop; none starts once they were).
pub fn run_in<S: AsRef<OsStr>>(
    dir: &Path,
    args: &[S],
    timeout: Duration,
    groups: Option<&Groups>,
) -> Result<String, GitError> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(args);
    exec(cmd, &[], groups, timeout, Vec::new(), MAX_OUTPUT)
}

/// [`run`], given `input` on its stdin, up to `limit` bytes of its stdout
/// kept.
pub fn run_on<S: AsRef<OsStr>>(
    dir: &Path,
    args: &[S],
    timeout: Duration,
    input: &[u8],
    limit: usize,
) -> Result<String, GitError> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(args);
    exec(cmd, &[], None, timeout, input.to_vec(), limit)
}

/// The process groups of the Git calls a set of jobs runs (a
/// [`Git`]'s): killed together at an orderly stop ([`Groups::kill`]), so
/// none outlives its runtime.
#[derive(Clone, Debug, Default)]
pub struct Groups(std::sync::Arc<std::sync::Mutex<GroupSet>>);

/// [`Groups`]' running groups, and whether they were killed (no call
/// starts after that).
#[derive(Debug, Default)]
struct GroupSet {
    running: std::collections::HashSet<libc::pid_t>,
    killed: bool,
}

impl Groups {
    fn lock(&self) -> std::sync::MutexGuard<'_, GroupSet> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether they were killed ([`Groups::kill`]): a call that failed
    /// since failed for it, or was refused.
    pub fn killed(&self) -> bool {
        self.lock().killed
    }

    /// Every group still running killed (SIGKILL), and none started from
    /// now on. A call spawns and counts its group under the same lock
    /// ([`exec`]), so none slips between.
    pub fn kill(&self) {
        let mut set = self.lock();
        set.killed = true;
        for group in set.running.drain() {
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
    }
}

/// A Git command (`git` and its arguments, set) run: its stdout on
/// success. In its own process group, so a timeout kills it with anything
/// it started (and, with `groups`, counted there while it runs); on Linux
/// killed too when the thread that started it ends (`PR_SET_PDEATHSIG`: a
/// runtime that dies takes its Git with it); inherited `GIT_*` variables
/// removed, then `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0` and an
/// empty `GIT_ASKPASS` (Git then asks no askpass program, `core.askPass`
/// and `SSH_ASKPASS` included), with `SSH_ASKPASS` removed and
/// `SSH_ASKPASS_REQUIRE=never` for SSH itself, then `env`; stdin `input`,
/// null when that is empty; stdout and stderr bounded (`limit`,
/// [`MAX_OUTPUT`]) and read to their end or,
/// once git exited, to what they held then ([`Drained`]): never waiting
/// for a process left holding them (one that escaped a kill of the group,
/// or left it).
fn exec(
    mut cmd: Command,
    env: &[(OsString, OsString)],
    groups: Option<&Groups>,
    timeout: Duration,
    input: Vec<u8>,
    limit: usize,
) -> Result<String, GitError> {
    let deadline = Instant::now() + timeout;
    for (key, _) in std::env::vars_os() {
        if key.as_bytes().starts_with(b"GIT_") {
            cmd.env_remove(&key);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_ASKPASS", "")
        .env_remove("SSH_ASKPASS")
        .env("SSH_ASKPASS_REQUIRE", "never");
    for (key, value) in env {
        cmd.env(key, value);
    }
    let stdin = if input.is_empty() {
        Stdio::null()
    } else {
        Stdio::piped()
    };
    cmd.stdin(stdin)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    #[cfg(target_os = "linux")]
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            Ok(())
        });
    }
    // Spawned and counted under one lock: a kill never misses it, and none
    // starts once its groups were killed.
    let counted = groups.map(Groups::lock);
    if counted.as_ref().is_some_and(|set| set.killed) {
        return Err(GitError::Refused("its jobs were stopped"));
    }
    let mut child = cmd.spawn().map_err(GitError::Spawn)?;
    let group = child.id() as libc::pid_t;
    if let Some(mut set) = counted {
        set.running.insert(group);
    }
    let done = |groups: Option<&Groups>| {
        if let Some(groups) = groups {
            groups.lock().running.remove(&group);
        }
    };
    if let Some(mut pipe) = child.stdin.take() {
        std::thread::spawn(move || pipe.write_all(&input));
    }
    let (tx, rx) = mpsc::channel();
    let (mut stdout, mut stderr, mut status) = (None, None, None);
    let exited = Arc::new(AtomicBool::new(false));
    match child.stdout.take() {
        Some(pipe) => {
            let (tx, out) = (tx.clone(), Drained::new(pipe, &exited));
            std::thread::spawn(move || tx.send(Event::Stdout(read_bounded(out, limit))));
        }
        None => stdout = Some(Vec::new()),
    }
    match child.stderr.take() {
        Some(pipe) => {
            let (tx, err) = (tx.clone(), Drained::new(pipe, &exited));
            std::thread::spawn(move || tx.send(Event::Stderr(read_bounded(err, MAX_OUTPUT))));
        }
        None => stderr = Some(Vec::new()),
    }
    std::thread::spawn(move || {
        let waited = child.wait();
        exited.store(true, Ordering::SeqCst);
        tx.send(Event::Exited(waited))
    });
    while stdout.is_none() || stderr.is_none() || status.is_none() {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Event::Stdout(bytes)) => stdout = Some(bytes),
            Ok(Event::Stderr(bytes)) => stderr = Some(bytes),
            Ok(Event::Exited(exited)) => {
                done(groups);
                status = Some(exited.map_err(GitError::Spawn)?);
            }
            Err(_) => {
                // The group: git, and whatever it started that still holds
                // its pipes. The waiter reaps git; the readers end once
                // they read what their pipes held then ([`Drained`]).
                unsafe { libc::kill(-group, libc::SIGKILL) };
                done(groups);
                return Err(GitError::Timeout);
            }
        }
    }
    let (stdout, stderr, status) = (
        stdout.unwrap_or_default(),
        stderr.unwrap_or_default(),
        status.expect("the loop ends with a status"),
    );
    if !status.success() {
        return Err(GitError::Failed {
            code: status.code(),
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        });
    }
    String::from_utf8(stdout).map_err(|_| GitError::NotUtf8)
}

/// A call's output pipe ([`exec`]), read to its end or, once git exited
/// (`exited`, set by the call's waiter), up to what was in it then: all git
/// wrote is read, and a process git left holding the pipe is never waited
/// for, however much it writes. One may: a process that left git's group,
/// or a child forked as the group was killed (macOS's `kill(-group)` can
/// miss a process being forked; Linux's can't).
struct Drained<R> {
    pipe: R,
    exited: Arc<AtomicBool>,
    /// Once git exited: what is left to read of what the pipe held then.
    left: Option<usize>,
}

impl<R> Drained<R> {
    fn new(pipe: R, exited: &Arc<AtomicBool>) -> Self {
        Self {
            pipe,
            exited: exited.clone(),
            left: None,
        }
    }
}

impl<R: Read + AsRawFd> Read for Drained<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let fd = self.pipe.as_raw_fd();
        loop {
            if let Some(left) = self.left {
                if left == 0 {
                    return Ok(0);
                }
                let room = buf.len().min(left);
                let n = self.pipe.read(&mut buf[..room])?;
                self.left = Some(if n == 0 { 0 } else { left - n });
                return Ok(n);
            }
            if self.exited.load(Ordering::SeqCst) {
                // Every byte git wrote is in the pipe by now (or read):
                // what it holds is all that is still read.
                let mut queued: libc::c_int = 0;
                if unsafe { libc::ioctl(fd, libc::FIONREAD, &mut queued) } < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                self.left = Some(queued.max(0) as usize);
                continue;
            }
            let mut ready = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            match unsafe { libc::poll(&mut ready, 1, DRAIN_POLL_MS) } {
                0 => {}
                n if n < 0 => return Err(std::io::Error::last_os_error()),
                // Bytes, or the pipe's end.
                _ => return self.pipe.read(buf),
            }
        }
    }
}

/// Everything `r` gives until its end, keeping the first `limit` bytes.
pub(super) fn read_bounded(mut r: impl Read, limit: usize) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return kept,
            Ok(n) => {
                let room = limit.saturating_sub(kept.len());
                kept.extend_from_slice(&buf[..n.min(room)]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => return kept,
        }
    }
}

/// `dir`'s last component (`root` for `/`), as `memory::repo` names a
/// folder.
pub(super) fn folder_name(dir: &Path) -> String {
    dir.file_name()
        .map(OsStr::to_string_lossy)
        .map(|name| name.into_owned())
        .unwrap_or_else(|| "root".into())
}

/// What every call on one of Atem's clones runs with: no hook (its own, or
/// a `core.hooksPath` of the user's), no fsmonitor, worktree links
/// written as absolute paths (`worktree.useRelativePaths`, pinned: what
/// tells a worktree as Atem's, `created.rs`, reads either), and no
/// `refs/remotes/origin/HEAD` made by a fetch (Git 2.48 and later make one
/// by default, `remote.<name>.followRemoteHEAD`): a clone's refs are its
/// remote's branches, whatever Git the host has. An older Git ignores the
/// keys it doesn't know.
const CLONE_CONFIG: [&str; 8] = [
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.fsmonitor=false",
    "-c",
    "worktree.useRelativePaths=false",
    "-c",
    "remote.origin.followRemoteHEAD=never",
];

/// Why a worktree is locked (`git worktree list` shows it): so neither
/// Git's own prune nor anyone else's drops one whose disk isn't mounted.
const LOCK_REASON: &str = "an Atem workspace";

/// `name` (a branch's or a tag's) as one Git may see: no leading `-` (no
/// option), the wire's rules ([`ref_name_ok`]: `git check-ref-format`'s,
/// checked again by Git itself where a ref is fetched,
/// [`Git::ref_format_ok`]).
pub fn checked_ref(name: &str) -> Result<(), GitError> {
    if name.starts_with('-') || !ref_name_ok(name) {
        return Err(GitError::Refused("not a branch or tag name"));
    }
    Ok(())
}

/// Whether `id` is a full commit id as Git prints one: 40 (SHA-1) or 64
/// (SHA-256) lowercase hex digits.
pub fn is_commit_id(id: &str) -> bool {
    matches!(id.len(), 40 | 64) && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `r` fully qualified, as the remote names it.
fn remote_ref(r: &RefName) -> String {
    match r {
        RefName::Branch(name) => format!("refs/heads/{name}"),
        RefName::Tag(name) => format!("refs/tags/{name}"),
    }
}

/// `r` as one of Atem's clones keeps it once fetched (a branch as
/// `refs/remotes/origin/<name>`, so `--remotes` names what the remote
/// holds; a tag as itself).
fn kept_ref(r: &RefName) -> String {
    match r {
        RefName::Branch(name) => format!("refs/remotes/origin/{name}"),
        RefName::Tag(name) => format!("refs/tags/{name}"),
    }
}

/// Git on Atem's bare clones (designs/agent-workspaces.md §3), each call
/// bounded by its kind's timeout. Every call names its clone with
/// `--git-dir` (never `-C`: a path that isn't a Git directory then lets Git
/// act on no repository, never on one it would discover around it), with
/// `GIT_CEILING_DIRECTORIES` at the store's parent as a second guard.
/// Blocking.
#[derive(Clone, Debug)]
pub struct Git {
    /// A clone (every branch of the remote fetched).
    pub clone: Duration,
    /// A fetch of one ref, or the checkout a worktree's add writes (a whole
    /// tree).
    pub fetch: Duration,
    /// A worktree's removal (a whole tree, its ignored files included:
    /// `target/`, `node_modules/`).
    pub remove: Duration,
    /// Anything else.
    pub other: Duration,
    /// Where its calls are counted while they run (killed together at an
    /// orderly stop): a preparation's jobs'.
    pub groups: Option<Groups>,
    /// Tests: variables set for each call after the inherited `GIT_*` are
    /// removed (a global configuration of the test's own).
    #[cfg(test)]
    pub env: Vec<(OsString, OsString)>,
}

impl Default for Git {
    fn default() -> Self {
        Self {
            clone: Duration::from_secs(10 * 60),
            fetch: Duration::from_secs(2 * 60),
            remove: Duration::from_secs(5 * 60),
            other: Duration::from_secs(30),
            groups: None,
            #[cfg(test)]
            env: Vec::new(),
        }
    }
}

impl Git {
    /// `git <CLONE_CONFIG> <args…>` in `cwd`, discovering nothing above
    /// `ceiling` (`GIT_CEILING_DIRECTORIES`).
    fn exec<S: AsRef<OsStr>>(
        &self,
        cwd: &Path,
        ceiling: &Path,
        git_dir: Option<&Path>,
        args: &[S],
        timeout: Duration,
    ) -> Result<String, GitError> {
        self.exec_in(cwd, ceiling, git_dir, args, timeout, self.groups.as_ref())
    }

    /// [`Git::exec`], counted in `groups` (none: never refused because its
    /// jobs were stopped).
    fn exec_in<S: AsRef<OsStr>>(
        &self,
        cwd: &Path,
        ceiling: &Path,
        git_dir: Option<&Path>,
        args: &[S],
        timeout: Duration,
        groups: Option<&Groups>,
    ) -> Result<String, GitError> {
        let mut cmd = Command::new("git");
        if let Some(git_dir) = git_dir {
            let mut flag = OsString::from("--git-dir=");
            flag.push(git_dir);
            cmd.arg(flag);
        }
        cmd.args(CLONE_CONFIG).args(args).current_dir(cwd);
        #[allow(unused_mut)]
        let mut env = vec![(
            OsString::from("GIT_CEILING_DIRECTORIES"),
            ceiling.as_os_str().to_os_string(),
        )];
        #[cfg(test)]
        env.extend(self.env.iter().cloned());
        exec(cmd, &env, groups, timeout, Vec::new(), MAX_OUTPUT)
    }

    /// `args` on the bare clone `bare` (`--git-dir`), from its store.
    fn on<S: AsRef<OsStr>>(
        &self,
        bare: &Path,
        args: &[S],
        timeout: Duration,
    ) -> Result<String, GitError> {
        let store = bare
            .parent()
            .ok_or(GitError::Refused("a clone with no parent directory"))?;
        let ceiling = store.parent().unwrap_or(store);
        self.exec(store, ceiling, Some(bare), args, timeout)
    }

    /// Whether `bare` is a bare Git directory: `HEAD`, `objects/` and
    /// `refs/` there (none a symlink), and Git says it is bare. Checked
    /// before an existing clone is used: anything else there is never
    /// touched.
    pub fn is_bare(&self, bare: &Path) -> Result<bool, GitError> {
        let kind = |name: &str| {
            std::fs::symlink_metadata(bare.join(name))
                .ok()
                .filter(|m| !m.file_type().is_symlink())
        };
        let shaped = kind("HEAD").is_some_and(|m| m.is_file())
            && kind("objects").is_some_and(|m| m.is_dir())
            && kind("refs").is_some_and(|m| m.is_dir());
        if !shaped {
            return Ok(false);
        }
        match self.on(bare, &["rev-parse", "--is-bare-repository"], self.other) {
            Ok(out) => Ok(out.trim() == "true"),
            Err(GitError::Failed { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// A bare clone of `url` at `dest` (which mustn't exist; its parent
    /// must): made as `<dest>.partial` (one left by a run that stopped
    /// removed first: Atem's own), with no template (no sample hook), its
    /// `origin` `url` and every branch fetched as
    /// `refs/remotes/origin/<name>`, no tag; then renamed into place, so
    /// `dest` is only ever a whole clone. A URL beginning with `-` never
    /// reaches Git.
    pub fn clone_bare(&self, url: &str, dest: &Path) -> Result<(), GitError> {
        if url.starts_with('-') {
            return Err(GitError::Refused("a URL beginning with `-`"));
        }
        let store = dest
            .parent()
            .ok_or(GitError::Refused("a clone with no parent directory"))?;
        let ceiling = store.parent().unwrap_or(store);
        let mut partial = dest.as_os_str().to_os_string();
        partial.push(".partial");
        let partial = PathBuf::from(partial);
        match std::fs::remove_dir_all(&partial) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(GitError::Spawn(e)),
        }
        let made = (|| {
            let init: [&OsStr; 5] = [
                "init".as_ref(),
                "--bare".as_ref(),
                "-q".as_ref(),
                "--template=".as_ref(),
                partial.as_os_str(),
            ];
            self.exec(store, ceiling, None, &init, self.other)?;
            self.on(
                &partial,
                &["config", "--", "remote.origin.url", url],
                self.other,
            )?;
            self.on(
                &partial,
                &[
                    "config",
                    "--",
                    "remote.origin.fetch",
                    "+refs/heads/*:refs/remotes/origin/*",
                ],
                self.other,
            )?;
            self.on(
                &partial,
                &["fetch", "-q", "--no-tags", "origin"],
                self.clone,
            )?;
            std::fs::rename(&partial, dest).map_err(GitError::Spawn)
        })();
        if made.is_err() {
            let _ = std::fs::remove_dir_all(&partial);
        }
        made
    }

    /// `bare`'s `origin` set to `url` (as `[[repos]]` names it now: the
    /// owner may have changed it since the clone was made).
    pub fn set_origin(&self, bare: &Path, url: &str) -> Result<(), GitError> {
        if url.starts_with('-') {
            return Err(GitError::Refused("a URL beginning with `-`"));
        }
        self.on(
            bare,
            &["config", "--", "remote.origin.url", url],
            self.other,
        )
        .map(drop)
    }

    /// `r` fetched from `bare`'s `origin` into the clone (a branch as
    /// `refs/remotes/origin/<name>`, a tag as itself; moved upstream, it
    /// follows), its name checked first ([`checked_ref`]).
    pub fn fetch_ref(&self, bare: &Path, r: &RefName) -> Result<(), GitError> {
        checked_ref(r.name())?;
        let spec = format!("+{}:{}", remote_ref(r), kept_ref(r));
        self.on(
            bare,
            &["fetch", "-q", "--no-tags", "origin", "--", &spec],
            self.fetch,
        )
        .map(drop)
    }

    /// Whether `r` passes `git check-ref-format`, fully qualified (in
    /// `store`, Atem's clones' directory: a command that reads no
    /// repository, and discovers none above it).
    pub fn ref_format_ok(&self, store: &Path, r: &RefName) -> Result<bool, GitError> {
        checked_ref(r.name())?;
        let ceiling = store.parent().unwrap_or(store);
        match self.exec(
            store,
            ceiling,
            None,
            &["check-ref-format", &remote_ref(r)],
            self.other,
        ) {
            Ok(_) => Ok(true),
            Err(GitError::Failed { code: Some(1), .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// The commit `rev` names in `bare` (none when it names none).
    fn commit(&self, bare: &Path, rev: &str) -> Result<Option<String>, GitError> {
        let rev = format!("{rev}^{{commit}}");
        match self.on(
            bare,
            &["rev-parse", "--verify", "--quiet", &rev],
            self.other,
        ) {
            Ok(out) => Ok(Some(out.trim().to_string())),
            Err(GitError::Failed { code: Some(1), .. }) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The commit `r` is at in `bare` as fetched ([`Git::fetch_ref`]).
    pub fn commit_of(&self, bare: &Path, r: &RefName) -> Result<Option<String>, GitError> {
        checked_ref(r.name())?;
        self.commit(bare, &kept_ref(r))
    }

    /// The commit branch `branch` is at in `bare`.
    pub fn branch_tip(&self, bare: &Path, branch: &str) -> Result<Option<String>, GitError> {
        checked_ref(branch)?;
        self.commit(bare, &format!("refs/heads/{branch}"))
    }

    /// A worktree of `bare` added at `dir` (an empty directory, or none
    /// yet) from `r` as fetched ([`Git::fetch_ref`]), locked: detached at
    /// it, or on a new `branch` from it (no upstream set). Git refuses a
    /// `dir` that isn't empty, and a `branch` that already exists.
    pub fn worktree_add(
        &self,
        bare: &Path,
        dir: &Path,
        r: &RefName,
        branch: Option<&str>,
    ) -> Result<(), GitError> {
        checked_ref(r.name())?;
        let mut args: Vec<OsString> = ["worktree", "add", "-q", "--lock", "--reason", LOCK_REASON]
            .iter()
            .map(OsString::from)
            .collect();
        match branch {
            Some(branch) => {
                checked_ref(branch)?;
                args.extend(["--no-track", "-b", branch].map(OsString::from));
            }
            None => args.push("--detach".into()),
        }
        args.push("--".into());
        args.push(dir.as_os_str().to_os_string());
        args.push(kept_ref(r).into());
        self.on(bare, &args, self.fetch).map(drop)
    }

    /// The worktree at `dir` removed from `bare` (its directory and its
    /// metadata): unlocked, then removed only as Git removes a clean one
    /// (no `--force`: one holding changes or files Git doesn't ignore
    /// stays, locked again).
    pub fn worktree_remove(&self, bare: &Path, dir: &Path) -> Result<(), GitError> {
        self.remove_worktree(bare, dir, false)
    }

    /// [`Git::worktree_remove`] with `--force`: its uncommitted changes and
    /// the files Git doesn't ignore go too. Only for a `workspace_delete`
    /// with `discard: true`, once what it discards was listed
    /// (`lifecycle.rs`).
    pub fn worktree_remove_discarding(&self, bare: &Path, dir: &Path) -> Result<(), GitError> {
        self.remove_worktree(bare, dir, true)
    }

    fn remove_worktree(&self, bare: &Path, dir: &Path, force: bool) -> Result<(), GitError> {
        let unlock: [&OsStr; 4] = [
            "worktree".as_ref(),
            "unlock".as_ref(),
            "--".as_ref(),
            dir.as_os_str(),
        ];
        // Not locked (any more): nothing to do.
        let _ = self.on(bare, &unlock, self.other);
        let mut remove: Vec<&OsStr> = vec!["worktree".as_ref(), "remove".as_ref()];
        if force {
            remove.push("--force".as_ref());
        }
        remove.extend(["--".as_ref(), dir.as_os_str()]);
        let removed = self.on(bare, &remove, self.remove).map(drop);
        if removed.is_err() {
            let _ = self.worktree_lock(bare, dir);
        }
        removed
    }

    /// The worktree at `dir` locked in `bare` (Atem's reason), whether or
    /// not its jobs were stopped: relocking is always allowed (a removal
    /// killed after its unlock leaves the worktree locked again).
    pub fn worktree_lock(&self, bare: &Path, dir: &Path) -> Result<(), GitError> {
        let lock: [&OsStr; 6] = [
            "worktree".as_ref(),
            "lock".as_ref(),
            "--reason".as_ref(),
            LOCK_REASON.as_ref(),
            "--".as_ref(),
            dir.as_os_str(),
        ];
        let store = bare
            .parent()
            .ok_or(GitError::Refused("a clone with no parent directory"))?;
        let ceiling = store.parent().unwrap_or(store);
        self.exec_in(store, ceiling, Some(bare), &lock, self.other, None)
            .map(drop)
    }

    /// Every branch of `bare`'s `origin` fetched as
    /// `refs/remotes/origin/<name>`, those the remote no longer has pruned:
    /// what "on some remote branch" is judged on, current.
    pub fn fetch_branches(&self, bare: &Path) -> Result<(), GitError> {
        self.on(
            bare,
            &[
                "fetch",
                "-q",
                "--no-tags",
                "--prune",
                "origin",
                "--",
                "+refs/heads/*:refs/remotes/origin/*",
            ],
            self.clone,
        )
        .map(drop)
    }

    /// `branch` deleted from `bare` only while its tip is still `tip`
    /// (`update-ref -d`, an atomic compare and delete).
    pub fn branch_delete_at(&self, bare: &Path, branch: &str, tip: &str) -> Result<(), GitError> {
        checked_ref(branch)?;
        if tip.is_empty() || !tip.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(GitError::Refused("not a commit id"));
        }
        let name = format!("refs/heads/{branch}");
        self.on(bare, &["update-ref", "-d", &name, tip], self.other)
            .map(drop)
    }

    /// Whether `bare` holds work no remote has: a local branch with commits
    /// on no remote branch (which branches, at most 8), or a stash.
    pub fn local_work(&self, bare: &Path) -> Result<Vec<String>, GitError> {
        let mut found = Vec::new();
        let unpushed = self.on(
            bare,
            &["rev-list", "-n", "1", "--branches", "--not", "--remotes"],
            self.other,
        )?;
        if !unpushed.trim().is_empty() {
            let branches = self.on(
                bare,
                &["for-each-ref", "--format=%(refname:short)", "refs/heads/"],
                self.other,
            )?;
            for branch in branches.lines().filter(|b| !b.is_empty()) {
                let only_here = self.on(
                    bare,
                    &[
                        "rev-list",
                        "-n",
                        "1",
                        &format!("refs/heads/{branch}"),
                        "--not",
                        "--remotes",
                    ],
                    self.other,
                )?;
                if !only_here.trim().is_empty() && found.len() < 8 {
                    found.push(format!("branch {branch}"));
                }
            }
            if found.is_empty() {
                found.push("a local branch".to_string());
            }
        }
        match self.on(
            bare,
            &["rev-parse", "--verify", "--quiet", "refs/stash"],
            self.other,
        ) {
            Ok(_) => found.push("a stash".to_string()),
            Err(GitError::Failed { code: Some(1), .. }) => {}
            Err(e) => return Err(e),
        }
        Ok(found)
    }

    /// Whether `bare` has a local branch (`refs/heads/`): a create's, which
    /// may hold commits no remote has.
    pub fn has_local_branches(&self, bare: &Path) -> Result<bool, GitError> {
        let first = self.on(
            bare,
            &[
                "for-each-ref",
                "--count=1",
                "--format=%(refname)",
                "refs/heads/",
            ],
            self.other,
        )?;
        Ok(!first.trim().is_empty())
    }

    /// `branch` deleted from `bare`, merged or not.
    pub fn branch_delete(&self, bare: &Path, branch: &str) -> Result<(), GitError> {
        checked_ref(branch)?;
        self.on(bare, &["branch", "-q", "-D", "--", branch], self.other)
            .map(drop)
    }

    /// Whether `branch` is checked out in one of `bare`'s worktrees.
    pub fn branch_checked_out(&self, bare: &Path, branch: &str) -> Result<bool, GitError> {
        checked_ref(branch)?;
        let list = self.on(bare, &["worktree", "list", "--porcelain"], self.other)?;
        let line = format!("branch refs/heads/{branch}");
        Ok(list.lines().any(|l| l == line))
    }

    /// Whether `bare` has a branch `branch` (a worktree's, made with `-b`).
    pub fn has_branch(&self, bare: &Path, branch: &str) -> Result<bool, GitError> {
        checked_ref(branch)?;
        let name = format!("refs/heads/{branch}");
        match self.on(
            bare,
            &["show-ref", "--verify", "--quiet", &name],
            self.other,
        ) {
            Ok(_) => Ok(true),
            Err(GitError::Failed { code: Some(1), .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// `bare`'s registry of worktrees, as `git worktree list --porcelain`
    /// lists them (the bare clone itself left out): each one's path, its
    /// `HEAD` commit, its branch and whether it is locked. One whose
    /// directory is gone is listed while its metadata stays (a locked one's
    /// always: neither Git's prune nor Atem's drops it).
    pub fn worktrees(&self, bare: &Path) -> Result<Vec<Worktree>, GitError> {
        let list = self.on(bare, &["worktree", "list", "--porcelain"], self.other)?;
        let mut out = Vec::new();
        for entry in list.split("\n\n") {
            let mut wt = Worktree::default();
            let mut is_bare = false;
            for line in entry.lines() {
                let (key, value) = line.split_once(' ').unwrap_or((line, ""));
                match key {
                    "worktree" => wt.path = PathBuf::from(value),
                    "HEAD" => wt.head = Some(value.to_string()),
                    "branch" => wt.branch = value.strip_prefix("refs/heads/").map(str::to_string),
                    "locked" => wt.locked = true,
                    "bare" => is_bare = true,
                    _ => {}
                }
            }
            if !is_bare && !wt.path.as_os_str().is_empty() {
                out.push(wt);
            }
        }
        Ok(out)
    }
}

/// A worktree in a bare clone's registry ([`Git::worktrees`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Worktree {
    /// Its directory, as Git recorded it (absolute).
    pub path: PathBuf,
    /// The commit its `HEAD` is at (none before its first).
    pub head: Option<String>,
    /// The branch it is on (none: detached).
    pub branch: Option<String>,
    pub locked: bool,
}

impl Worktree {
    /// Whether it is the worktree at `dir`, either spelling of either path
    /// (as given, or canonicalized).
    pub fn is_at(&self, dir: &Path) -> bool {
        let canonical = |p: &Path| std::fs::canonicalize(p).ok();
        self.path == dir
            || canonical(&self.path).is_some_and(|p| p == dir || Some(p) == canonical(dir))
    }
}

/// The bare clones whose Git a job holds now (one job at a time per clone,
/// process-wide: a preparation's clone, fetch and worktree add; a delete's
/// or the expiry's fetch, checks and removal; the pruning of a clone), and
/// what wakes one waiting for its clone.
static HELD: (std::sync::Mutex<Vec<PathBuf>>, std::sync::Condvar) =
    (std::sync::Mutex::new(Vec::new()), std::sync::Condvar::new());

/// A bare clone held ([`hold`]), let go when dropped.
#[derive(Debug)]
pub struct Held(PathBuf);

/// `bare` held by this job, waiting while another holds it: at most one job
/// runs Git on a clone at a time (designs/agent-workspaces.md §3, "At most
/// one clone or fetch job per repo"), and none prunes a clone another uses.
/// Known by its store's canonical path and its name (a worktree's `.git`
/// may name the store by another spelling; the clone itself may not exist
/// yet). Blocking.
pub fn hold(bare: &Path) -> Held {
    let key = match (bare.parent().map(std::fs::canonicalize), bare.file_name()) {
        (Some(Ok(store)), Some(name)) => store.join(name),
        _ => bare.to_path_buf(),
    };
    let (held, freed) = &HELD;
    let mut list = held
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    while list.contains(&key) {
        list = freed
            .wait(list)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
    list.push(key.clone());
    Held(key)
}

impl Drop for Held {
    fn drop(&mut self) {
        let (held, freed) = &HELD;
        let mut list = held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        list.retain(|b| *b != self.0);
        freed.notify_all();
    }
}

/// A bound on how many reads run Git at once, shared by every reader that
/// holds a clone (the list's background reads: one bound for all of
/// them). A slot is held for one read's Git calls, each bounded by its own
/// timeout, so it is never held past them.
#[derive(Clone)]
pub struct Slots {
    taken: std::sync::Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>,
    max: usize,
}

/// A slot of [`Slots`], given back when dropped.
pub struct Slot {
    taken: std::sync::Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>,
}

impl Slots {
    /// At most `max` (at least one) at once.
    pub fn new(max: usize) -> Self {
        Self {
            taken: Default::default(),
            max: max.max(1),
        }
    }

    /// A slot, waiting for one until `deadline`: none then.
    pub fn take(&self, deadline: Instant) -> Option<Slot> {
        let (taken, freed) = &*self.taken;
        let mut n = taken.lock().unwrap_or_else(|e| e.into_inner());
        while *n >= self.max {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            n = freed
                .wait_timeout(n, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        *n += 1;
        Some(Slot {
            taken: self.taken.clone(),
        })
    }

    /// How many are taken now (tests).
    #[cfg(test)]
    pub fn taken(&self) -> usize {
        *self.taken.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let (taken, freed) = &*self.taken;
        let mut n = taken.lock().unwrap_or_else(|e| e.into_inner());
        *n = n.saturating_sub(1);
        freed.notify_all();
    }
}
