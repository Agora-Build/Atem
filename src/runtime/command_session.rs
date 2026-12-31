//! The processes of a command (`command_runs`): those of the session its shell
//! leads, in whatever process group they are. Only a program that starts a
//! session of its own leaves it. And the mark each running command has on the
//! disk, by which a runtime ends what the one before it couldn't.
use super::adopt::{process_start_time, same_process};
use crate::paths::create_private_dir;
use std::collections::HashSet;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::time::{Instant, sleep};

/// How often is looked whether a session's processes have ended.
const LOOK_EVERY: Duration = Duration::from_millis(20);
/// Looks for processes that started while the others got a signal.
const LOOKS: usize = 20;

/// The session of the process `pid` that started at `started`; `None`: it is
/// gone.
pub fn session_of(pid: u32, started: u64) -> Option<u32> {
    let session = getsid(pid as libc::pid_t);
    same_process(Some(pid), Some(started)).then_some(session?)
}

/// Sends `signal` to every process of `session`, also to one that starts
/// meanwhile.
pub fn signal(session: u32, signal: libc::c_int) {
    let mut told = HashSet::new();
    for _ in 0..LOOKS {
        let mut new = members(session);
        new.retain(|pid| told.insert(*pid));
        if new.is_empty() {
            return;
        }
        for pid in new {
            // SAFETY: plain syscall.
            unsafe { libc::kill(pid, signal) };
        }
    }
}

/// Whether a process of `session` is left. Its id stays taken as long.
pub fn is_there(session: u32) -> bool {
    !members(session).is_empty()
}

/// The processes of `session`: none of one that can't be a command's.
fn members(session: u32) -> Vec<libc::pid_t> {
    let mut pids = Vec::new();
    if session > 1 && getsid(0) != Some(session) {
        pids = all_pids();
        pids.retain(|pid| getsid(*pid) == Some(session));
    }
    pids
}

fn getsid(pid: libc::pid_t) -> Option<u32> {
    // SAFETY: plain syscall.
    u32::try_from(unsafe { libc::getsid(pid) }).ok()
}

#[cfg(target_os = "linux")]
fn all_pids() -> Vec<libc::pid_t> {
    let entries = std::fs::read_dir("/proc").into_iter().flatten().flatten();
    entries
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect()
}

#[cfg(target_os = "macos")]
fn all_pids() -> Vec<libc::pid_t> {
    // SAFETY: without a buffer it only says how many there are.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    // Some may start until the next call.
    let mut pids: Vec<libc::pid_t> = vec![0; count.max(0) as usize + 64];
    let size = std::mem::size_of_val(&pids[..]) as libc::c_int;
    // SAFETY: a buffer of the size passed.
    let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
    pids.truncate(count.max(0) as usize);
    // Pid 0 would be this process to `getsid`.
    pids.retain(|pid| *pid > 0);
    pids
}

/// Marks in `dir` that the command of `shell` runs: an empty file with the
/// name `<pid>-<start time>`.
pub fn mark(dir: &Path, shell: u32) -> Option<PathBuf> {
    let file = dir.join(format!("{shell}-{}", process_start_time(shell)?));
    let made = create_private_dir(dir).and_then(|()| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true).mode(0o600);
        options.open(&file)
    });
    match made {
        Ok(_) => Some(file),
        Err(error) => {
            eprintln!("atem runtime: a command's mark can't be written: {error}");
            None
        }
    }
}

/// Ends the commands that have a mark in `dir`: TERM, and KILL after `grace`.
/// A shell that has ended says nothing of what it left.
pub async fn end_marked(dir: &Path, grace: Duration) {
    let files = std::fs::read_dir(dir).into_iter().flatten().flatten();
    let marks: Vec<PathBuf> = files.map(|file| file.path()).collect();
    let shell = |mark: &PathBuf| {
        let (pid, started) = mark.file_name()?.to_str()?.split_once('-')?;
        let (pid, started) = (pid.parse().ok()?, started.parse().ok()?);
        same_process(Some(pid), Some(started)).then_some(pid)
    };
    let mut left: Vec<u32> = marks.iter().filter_map(shell).collect();
    if !left.is_empty() {
        let count = left.len();
        eprintln!("atem runtime: ending what a runtime that was killed left: {count} command(s)");
    }
    left.iter().for_each(|shell| signal(*shell, libc::SIGTERM));
    let kill = Instant::now() + grace;
    while Instant::now() < kill {
        left.retain(|shell| is_there(*shell));
        if left.is_empty() {
            break;
        }
        sleep(LOOK_EVERY).await;
    }
    left.iter().for_each(|shell| signal(*shell, libc::SIGKILL));
    for mark in marks {
        let _ = std::fs::remove_file(mark);
    }
}
