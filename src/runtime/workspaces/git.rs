//! Git for workspaces, bounded: every call has a timeout that kills it
//! (and anything it started), its output is bounded, and nothing of the
//! runtime's own environment steers it (`GIT_*` removed, no prompt, no
//! optional locks, no stdin). Blocking: callers run it off the async pass.
use std::ffi::OsStr;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// The most of a call's stdout, and of its stderr, kept (the rest is read
/// and dropped, so the child never blocks on a full pipe).
pub const MAX_OUTPUT: usize = 64 * 1024;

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
}

impl std::fmt::Display for GitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Spawn(e) => write!(f, "git couldn't run: {e}"),
            Self::Timeout => f.write_str("git timed out"),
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

/// `git -C <dir> <args…>`, its stdout on success. In its own process
/// group, so a timeout kills it with anything it started; inherited
/// `GIT_*` variables removed, then `GIT_TERMINAL_PROMPT=0` and
/// `GIT_OPTIONAL_LOCKS=0`; stdin null; stdout and stderr bounded
/// ([`MAX_OUTPUT`]).
pub fn run(dir: &Path, args: &[&str], timeout: Duration) -> Result<String, GitError> {
    let deadline = Instant::now() + timeout;
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(dir).args(args);
    for (key, _) in std::env::vars_os() {
        if key.as_bytes().starts_with(b"GIT_") {
            cmd.env_remove(&key);
        }
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = cmd.spawn().map_err(GitError::Spawn)?;
    let group = child.id() as libc::pid_t;
    let (tx, rx) = mpsc::channel();
    let (mut stdout, mut stderr, mut status) = (None, None, None);
    match child.stdout.take() {
        Some(out) => {
            let tx = tx.clone();
            std::thread::spawn(move || tx.send(Event::Stdout(read_bounded(out, MAX_OUTPUT))));
        }
        None => stdout = Some(Vec::new()),
    }
    match child.stderr.take() {
        Some(err) => {
            let tx = tx.clone();
            std::thread::spawn(move || tx.send(Event::Stderr(read_bounded(err, MAX_OUTPUT))));
        }
        None => stderr = Some(Vec::new()),
    }
    std::thread::spawn(move || tx.send(Event::Exited(child.wait())));
    while stdout.is_none() || stderr.is_none() || status.is_none() {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(Event::Stdout(bytes)) => stdout = Some(bytes),
            Ok(Event::Stderr(bytes)) => stderr = Some(bytes),
            Ok(Event::Exited(exited)) => status = Some(exited.map_err(GitError::Spawn)?),
            Err(_) => {
                // The group: git, and whatever it started that still holds
                // its pipes. The waiter reaps git; the readers end with the
                // pipes.
                unsafe { libc::kill(-group, libc::SIGKILL) };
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

/// `dir`'s last component (`root` for `/`), as `memory::project` names a
/// folder.
pub(super) fn folder_name(dir: &Path) -> String {
    dir.file_name()
        .map(OsStr::to_string_lossy)
        .map(|name| name.into_owned())
        .unwrap_or_else(|| "root".into())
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
        freed.notify_one();
    }
}
