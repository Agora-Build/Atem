//! PTYs whose descriptors are close-on-exec from the moment they exist, and
//! a command started on one: the agents' terminals (`pty_session`) and the
//! sign-in terminal (`runtime::sign_in`).
//!
//! `portable-pty`'s `openpty` calls openpty(3) and only then sets
//! close-on-exec on the two descriptors. A process another thread of this
//! process spawned in between kept both ends of the PTY open across its
//! `exec`, for its whole life: the PTY outlived its session by as long, and
//! the agent's master copy sat in an unrelated program (seen on Linux in the
//! unit tests: a fake CLI's `sleep 30` holding another test's master). Here
//! `/dev/ptmx` and the slave are opened with `O_CLOEXEC`, so no spawn
//! anywhere in the process can take them, and the command is started as
//! `portable-pty` starts one (its own session with the PTY as its
//! controlling terminal, the same program lookup, `SHELL` and signal
//! state), so an agent's terminal is what it was.
use anyhow::{Result, anyhow, bail};
use std::collections::BTreeMap;
use std::ffi::{CString, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// A PTY: its master and its slave, both close-on-exec.
pub struct Pair {
    pub master: Master,
    pub slave: File,
}

/// A PTY's master (`/dev/ptmx`), close-on-exec.
pub struct Master {
    file: File,
    /// The slave's path (tests).
    #[cfg(test)]
    tty: PathBuf,
}

/// How many times [`open`] tries a PTY while the kernel answers ENXIO.
const TRIES: u32 = 3;

/// Opens a PTY of `rows` × `cols`.
pub fn open(rows: u16, cols: u16) -> io::Result<Pair> {
    again_on_enxio(|| open_once(rows, cols))
}

fn open_once(rows: u16, cols: u16) -> io::Result<Pair> {
    // `std` opens every file with `O_CLOEXEC`.
    let master = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open("/dev/ptmx")?;
    let fd = master.as_raw_fd();
    // SAFETY: plain calls on our own open master.
    if unsafe { libc::grantpt(fd) } != 0 || unsafe { libc::unlockpt(fd) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let tty = slave_path(fd)?;
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(&tty)?;
    set_size(slave.as_raw_fd(), rows, cols)?;
    Ok(Pair {
        master: Master {
            file: master,
            #[cfg(test)]
            tty,
        },
        slave,
    })
}

/// `open_pty`, tried again (up to [`TRIES`] in all, a few milliseconds
/// apart) while it fails with ENXIO, "Device not configured" (each failed
/// try closes what it opened).
///
/// That is macOS's answer when `kern.tty.ptmx_max` (511) PTYs are in use,
/// but it also gives it far below that, at the open of `/dev/ptmx`, while
/// other PTYs open and close: on CI's macOS 15 runner, 16 threads opening
/// and closing PTYs for a minute (never over 138 at once) met it 0 to 4
/// times in 1.4 to 2.4 million opens (ten runs), and the next try opened
/// one each time it was counted (8 of 8). Which kernel path answers it was
/// not found. The unit tests met it once (Intel runner, its PTY count
/// sampled through the whole run: 10 before, at most 28). A Mac really out
/// of PTYs answers ENXIO every time, so that still fails, a few
/// milliseconds later.
fn again_on_enxio<T>(mut open_pty: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut tries = 1;
    loop {
        match open_pty() {
            Err(error) if error.raw_os_error() == Some(libc::ENXIO) && tries < TRIES => {
                std::thread::sleep(std::time::Duration::from_millis(5 * u64::from(tries)));
                tries += 1;
            }
            opened => return opened,
        }
    }
}

/// The slave's path (`/dev/pts/N`, `/dev/ttysN`).
#[cfg(target_os = "macos")]
fn slave_path(master: RawFd) -> io::Result<PathBuf> {
    // What ptsname(3) asks on macOS; the buffer is the size it names.
    let mut name = [0 as libc::c_char; 128];
    // SAFETY: `TIOCPTYGNAME` fills at most 128 bytes, NUL-terminated.
    if unsafe { libc::ioctl(master, libc::TIOCPTYGNAME as _, name.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: NUL-terminated within the buffer (above).
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    Ok(PathBuf::from(OsStr::from_bytes(name.to_bytes())))
}

/// The slave's path (`/dev/pts/N`, `/dev/ttysN`).
#[cfg(not(target_os = "macos"))]
fn slave_path(master: RawFd) -> io::Result<PathBuf> {
    let mut name = [0 as libc::c_char; 128];
    // SAFETY: `ptsname_r` writes at most `name.len()` bytes, NUL-terminated.
    let error = unsafe { libc::ptsname_r(master, name.as_mut_ptr(), name.len()) };
    if error != 0 {
        return Err(io::Error::from_raw_os_error(error));
    }
    // SAFETY: NUL-terminated within the buffer (above).
    let name = unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) };
    Ok(PathBuf::from(OsStr::from_bytes(name.to_bytes())))
}

fn set_size(fd: RawFd, rows: u16, cols: u16) -> io::Result<()> {
    let size = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: a valid winsize for the call to read.
    if unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &size as *const libc::winsize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

impl Master {
    pub fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    /// The slave's path.
    #[cfg(test)]
    pub fn tty_name(&self) -> &Path {
        &self.tty
    }

    /// Another descriptor of the master (close-on-exec).
    pub fn try_clone(&self) -> io::Result<File> {
        self.file.try_clone()
    }

    /// Tells the kernel, and so the child, the terminal's new size.
    pub fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        set_size(self.as_raw_fd(), rows, cols)
            .map_err(|error| anyhow!("failed to ioctl(TIOCSWINSZ): {error:?}"))
    }

    /// A writer on its own descriptor of the master. As `portable-pty`'s, it
    /// sends a newline and the terminal's EOF character when it is dropped.
    pub fn writer(&self) -> io::Result<Writer> {
        Ok(Writer(self.try_clone()?))
    }
}

/// [`Master::writer`].
pub struct Writer(File);

impl Write for Writer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl Drop for Writer {
    fn drop(&mut self) {
        // SAFETY: a zeroed termios is valid for `tcgetattr` to fill.
        let mut termios: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: our own open descriptor, a valid out pointer.
        if unsafe { libc::tcgetattr(self.0.as_raw_fd(), &mut termios) } == 0 {
            // EOF is only read after a newline.
            let eof = termios.c_cc[libc::VEOF];
            if eof != 0 {
                let _ = self.0.write_all(&[b'\n', eof]);
            }
        }
    }
}

/// What runs on a PTY's slave ([`spawn`]): `program` (a bare name is looked
/// up on the command's own `PATH`) with `args`, in `cwd`.
pub struct Command {
    program: OsString,
    args: Vec<OsString>,
    cwd: PathBuf,
    env: BTreeMap<OsString, OsString>,
    /// Tests: the child's sweep by `fcntl` alone, as without `close_range`.
    #[cfg(test)]
    sweep_by_fcntl: bool,
}

impl Command {
    /// With this process's environment (see [`Command::env_clear`]).
    pub fn new(program: impl AsRef<OsStr>, cwd: impl Into<PathBuf>) -> Self {
        Command {
            program: program.as_ref().to_owned(),
            args: Vec::new(),
            cwd: cwd.into(),
            env: std::env::vars_os().collect(),
            #[cfg(test)]
            sweep_by_fcntl: false,
        }
    }

    pub fn args<I, S>(&mut self, args: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|arg| arg.as_ref().to_owned()));
    }

    /// No variable of this process's environment.
    pub fn env_clear(&mut self) {
        self.env.clear();
    }

    pub fn env(&mut self, name: impl AsRef<OsStr>, value: impl AsRef<OsStr>) {
        self.env
            .insert(name.as_ref().to_owned(), value.as_ref().to_owned());
    }
}

/// Starts `command` on `slave` as `portable-pty` does: in a session of its
/// own whose controlling terminal is the PTY (stdin, stdout and stderr), its
/// signal dispositions and mask reset, no other descriptor of this process
/// past its exec, and `SHELL` set (the environment's, else the user's login
/// shell). A `cwd` that isn't a directory fails it (`portable-pty` started
/// it in `HOME`), and so does a program that can't be executed: unlike
/// `portable-pty`, which closed std's exec-error pipe with every other
/// descriptor, so such a spawn "succeeded" and its child aborted on the
/// terminal.
pub fn spawn(slave: &File, command: Command) -> Result<Box<dyn portable_pty::Child + Send + Sync>> {
    let Command {
        program,
        args,
        cwd,
        mut env,
        #[cfg(test)]
        sweep_by_fcntl,
    } = command;
    #[cfg(not(test))]
    let sweep_by_fcntl = false;
    if !cwd.is_dir() {
        bail!("{} is not a directory", cwd.display());
    }
    if !env.contains_key(OsStr::new("SHELL")) {
        env.insert("SHELL".into(), login_shell());
    }
    let resolved = search_path(&program, &cwd, env.get(OsStr::new("PATH")))?;
    // Read before the fork: the child may only make plain syscalls.
    let sweep_to = sweep_bound();
    let mut cmd = std::process::Command::new(resolved);
    cmd.arg0(&program)
        .args(&args)
        .current_dir(&cwd)
        .env_clear()
        .envs(&env)
        .stdin(Stdio::from(slave.try_clone()?))
        .stdout(Stdio::from(slave.try_clone()?))
        .stderr(Stdio::from(slave.try_clone()?));
    // SAFETY: between fork and exec, only async-signal-safe syscalls; no
    // allocation, no lock.
    unsafe {
        cmd.pre_exec(move || {
            own_session()?;
            // The PTY (stdin) is the new session's controlling terminal.
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                return Err(io::Error::last_os_error());
            }
            no_descriptor_past_exec(sweep_to, sweep_by_fcntl);
            Ok(())
        });
    }
    Ok(Box::new(cmd.spawn()?))
}

/// `command`'s program starts as [`spawn`] starts one, but on no terminal:
/// it leads a session, and so a process group, of its own, and holds nothing
/// of this process's but the stdin, stdout and stderr it is given.
pub fn on_no_terminal(command: &mut std::process::Command) {
    let sweep_to = sweep_bound();
    // SAFETY: as in `spawn`.
    unsafe {
        command.pre_exec(move || {
            own_session()?;
            no_descriptor_past_exec(sweep_to, false);
            Ok(())
        });
    }
}

/// In the child, between fork and exec: its signal dispositions and mask are
/// reset, and it leads a session of its own.
///
/// # Safety
///
/// Only between fork and exec, in the child.
unsafe fn own_session() -> io::Result<()> {
    // SAFETY: async-signal-safe syscalls on values of this frame.
    unsafe {
        for signal in [
            libc::SIGCHLD,
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGALRM,
        ] {
            libc::signal(signal, libc::SIG_DFL);
        }
        let mut none: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut none);
        libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
        if libc::setsid() == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Where the child's `fcntl` sweep stops (no `close_range`: macOS, or Linux
/// before 5.11): this process's descriptor limit, at most 65536 (also for
/// an unlimited one), so a huge limit doesn't make every spawn slow.
fn sweep_bound() -> libc::c_int {
    const MOST: libc::c_long = 65_536;
    // SAFETY: plain call.
    let limit = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    (if limit <= 0 { MOST } else { limit.min(MOST) }) as libc::c_int
}

/// In the child, between fork and exec: every descriptor from 3 on is made
/// close-on-exec (0 to 2 are the child's own), so the exec closes whatever this
/// process held without close-on-exec, and std's own exec-error pipe, which
/// is close-on-exec already, still reports a failed exec. Only
/// async-signal-safe calls: a closing sweep that lists `/dev/fd`, as
/// `portable-pty`'s does, allocates after the fork of a multithreaded
/// process, and closes that pipe.
///
/// # Safety
///
/// Only between fork and exec, in the child.
unsafe fn no_descriptor_past_exec(sweep_to: libc::c_int, by_fcntl: bool) {
    #[cfg(not(target_os = "linux"))]
    let _ = by_fcntl;
    #[cfg(target_os = "linux")]
    if !by_fcntl {
        // SAFETY: a plain syscall; it fails (ENOSYS, EINVAL) on a kernel
        // without it, and the loop below does the work.
        let marked = unsafe {
            libc::syscall(
                libc::SYS_close_range,
                3 as libc::c_uint,
                libc::c_uint::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            )
        };
        if marked == 0 {
            return;
        }
    }
    for fd in 3..sweep_to {
        // SAFETY: plain `fcntl`s; EBADF for a descriptor that isn't open.
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 && flags & libc::FD_CLOEXEC == 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
    }
}

/// A user's account, from the password database.
pub struct Account {
    pub name: String,
    pub home: PathBuf,
    pub shell: PathBuf,
    pub uid: u32,
    pub gid: u32,
}

/// `uid`'s account. The one lookup: `getpwuid` answers in a buffer that all
/// threads share.
pub fn account(uid: u32) -> Option<Account> {
    let mut entry: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    let mut found = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call, and the strings read
    // below point into `buffer`, which outlives them.
    let status = unsafe {
        libc::getpwuid_r(
            uid,
            &mut entry,
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut found,
        )
    };
    if status != 0 || found.is_null() {
        return None;
    }
    let text = |at: *const libc::c_char| match at.is_null() {
        true => &[],
        // SAFETY: a string of the entry just read.
        false => unsafe { std::ffi::CStr::from_ptr(at) }.to_bytes(),
    };
    let path = |at| PathBuf::from(OsStr::from_bytes(text(at)));
    Some(Account {
        name: std::str::from_utf8(text(entry.pw_name)).ok()?.to_string(),
        home: path(entry.pw_dir),
        shell: path(entry.pw_shell),
        uid,
        gid: entry.pw_gid,
    })
}

/// The user's login shell if it is executable, else `/bin/sh`
/// (`portable-pty`'s rule for a `SHELL` the environment doesn't set).
pub fn login_shell() -> OsString {
    account(unsafe { libc::getuid() })
        .map(|account| account.shell)
        .filter(|shell| !shell.as_os_str().is_empty() && executable(shell))
        .map_or_else(|| "/bin/sh".into(), |shell| shell.into_os_string())
}

fn access(path: &Path, mode: libc::c_int) -> bool {
    checked_access(path, mode).is_ok()
}

/// access(2), with why it failed.
fn checked_access(path: &Path, mode: libc::c_int) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: a NUL-terminated path.
    if unsafe { libc::access(path.as_ptr(), mode) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn executable(path: &Path) -> bool {
    access(path, libc::X_OK)
}

/// `program` resolved as `portable-pty` resolves it: a path relative to
/// `cwd` (`./x`, `../x`) or absolute is taken as it is, anything else is
/// looked up on `path` (its relative entries against `cwd`); with the same
/// errors.
fn search_path(program: &OsStr, cwd: &Path, path: Option<&OsString>) -> Result<OsString> {
    let exe = Path::new(program);
    if !exe.is_relative() {
        if exe.is_dir() {
            bail!(
                "Unable to spawn {} because it is a directory",
                exe.display()
            );
        }
        if let Err(error) = checked_access(exe, libc::X_OK) {
            if access(exe, libc::F_OK) {
                bail!(
                    "Unable to spawn {} because it is not executable ({error})",
                    exe.display()
                );
            }
            bail!(
                "Unable to spawn {} because it doesn't exist on the filesystem ({error})",
                exe.display()
            );
        }
        return Ok(program.to_owned());
    }
    let cwd_relative = matches!(
        exe.components().next(),
        Some(std::path::Component::CurDir | std::path::Component::ParentDir)
    );
    if cwd_relative {
        let candidate = cwd.join(exe);
        if candidate.is_dir() {
            bail!(
                "Unable to spawn {} because it is a directory",
                candidate.display()
            );
        } else if executable(&candidate) {
            return Ok(candidate.into_os_string());
        } else if access(&candidate, libc::F_OK) {
            bail!(
                "Unable to spawn {} because it is not executable",
                candidate.display()
            );
        }
        bail!(
            "Unable to spawn {} because it does not exist",
            candidate.display()
        );
    }
    let mut errors = Vec::new();
    match path {
        Some(path) => {
            for dir in std::env::split_paths(path) {
                let candidate = cwd.join(dir).join(exe);
                if candidate.is_dir() {
                    errors.push(format!("{} exists but is a directory", candidate.display()));
                } else if executable(&candidate) {
                    return Ok(candidate.into_os_string());
                } else if access(&candidate, libc::F_OK) {
                    errors.push(format!(
                        "{} exists but is not executable",
                        candidate.display()
                    ));
                }
            }
            errors.push(format!("No viable candidates found in PATH {path:?}"));
        }
        None => errors.push("Unable to resolve the PATH".to_string()),
    }
    bail!(
        "Unable to spawn {} because:\n{}",
        exe.display(),
        errors.join(".\n")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    /// Whether these are the `atem` binary's own unit tests. The binary
    /// tests include this file too (`tests/support`): the tests that start
    /// processes run only here, not again in each of them.
    fn atems_own_tests() -> bool {
        env!("CARGO_CRATE_NAME") == "atem"
    }

    /// Whether `fd` is close-on-exec.
    fn cloexec(fd: RawFd) -> bool {
        // SAFETY: plain `fcntl` on an open descriptor.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        flags != -1 && flags & libc::FD_CLOEXEC != 0
    }

    #[test]
    fn both_ends_are_close_on_exec_and_the_size_is_set() {
        let pair = open(31, 97).unwrap();
        assert!(cloexec(pair.master.as_raw_fd()));
        assert!(cloexec(pair.slave.as_raw_fd()));
        assert!(cloexec(pair.master.try_clone().unwrap().as_raw_fd()));
        let size = |fd: RawFd| {
            // SAFETY: a zeroed winsize is valid for the call to fill.
            let mut size: libc::winsize = unsafe { std::mem::zeroed() };
            // SAFETY: a valid out pointer.
            assert_eq!(
                unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut size) },
                0
            );
            (size.ws_row, size.ws_col)
        };
        assert_eq!(size(pair.slave.as_raw_fd()), (31, 97));
        pair.master.resize(12, 34).unwrap();
        assert_eq!(size(pair.slave.as_raw_fd()), (12, 34));
        let name = pair.master.tty_name().to_string_lossy().into_owned();
        assert!(
            name.starts_with("/dev/pts/") || name.starts_with("/dev/ttys"),
            "{name}"
        );
    }

    /// Everything the child wrote on `pair` until its exit, and its status.
    fn output_of(pair: Pair, command: Command) -> (String, portable_pty::ExitStatus) {
        let mut child = spawn(&pair.slave, command).unwrap();
        drop(pair.slave);
        let mut reader = pair.master.try_clone().unwrap();
        let mut out = Vec::new();
        let mut buf = [0; 4096];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => panic!("{e}"),
            }
        }
        let status = child.wait().unwrap();
        (String::from_utf8_lossy(&out).replace('\r', ""), status)
    }

    /// The child leads a process group (its own session's) with the PTY as
    /// its controlling terminal, gets `SHELL` and only the environment it
    /// was given, and runs in `cwd`.
    #[test]
    fn a_command_runs_in_its_own_session_on_the_pty() {
        if !atems_own_tests() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let pair = open(24, 80).unwrap();
        let tty = pair.master.tty_name().to_owned();
        let mut command = Command::new("sh", dir.path());
        command.env_clear();
        command.env("PATH", "/usr/bin:/bin");
        command.env("ONLY", "this");
        // Every line `echo`ed by the shell: what a command prints goes
        // through `$(…)`, which takes its newline or none (uutils' `tty`,
        // Ubuntu 26.04's, printed none until uutils 6515f1f).
        command.args([
            "-c",
            "[ \"$(ps -o pgid= -p $$ | tr -d ' ')\" = \"$$\" ] && echo leader; \
             (: </dev/tty) 2>/dev/null && echo controlling; \
             echo \"tty=$(tty)\"; echo \"pwd=$(pwd -P)\"; \
             echo \"only=$ONLY home=${HOME-unset} shell=${SHELL:+set}\"",
        ]);
        let (out, status) = output_of(pair, command);
        assert!(status.success(), "{status} {out}");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines[..2], ["leader", "controlling"], "{out}");
        assert_eq!(lines[2], format!("tty={}", tty.display()), "{out}");
        assert_eq!(
            lines[3],
            format!("pwd={}", dir.path().canonicalize().unwrap().display()),
            "{out}"
        );
        assert_eq!(lines[4], "only=this home=unset shell=set", "{out}");
    }

    /// The child's descriptors once it runs its program, by number.
    #[cfg(target_os = "linux")]
    fn descriptors_after_exec(by_fcntl: bool) -> (Vec<(String, PathBuf)>, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let pair = open(24, 80).unwrap();
        let tty = pair.master.tty_name().to_owned();
        // Something of this process's that isn't close-on-exec (harmless if
        // a process another test spawns meanwhile takes it too).
        let stray = File::open("/dev/null").unwrap();
        // SAFETY: plain `fcntl` on our own open descriptor.
        assert_eq!(
            unsafe { libc::fcntl(stray.as_raw_fd(), libc::F_SETFD, 0) },
            0
        );
        assert!(!cloexec(stray.as_raw_fd()));
        let mut command = Command::new("sh", dir.path());
        command.args(["-c", "echo up; exec sleep 30"]);
        command.sweep_by_fcntl = by_fcntl;
        let mut child = spawn(&pair.slave, command).unwrap();
        drop(stray);
        let mut reader = pair.master.try_clone().unwrap();
        let mut seen = Vec::new();
        let mut buf = [0; 256];
        while !String::from_utf8_lossy(&seen).contains("up") {
            let n = reader.read(&mut buf).unwrap();
            seen.extend_from_slice(&buf[..n]);
        }
        let pid = child.process_id().unwrap();
        // "up" comes before the shell's exec, and `sleep` itself may open
        // and close files as it starts: read the list until it holds only
        // 0 to 2, or 10 s passed (an inherited descriptor never leaves, so
        // the test still sees it). An entry that closes as it is read is
        // skipped.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        let read = || -> Vec<(String, PathBuf)> {
            std::fs::read_dir(format!("/proc/{pid}/fd"))
                .unwrap()
                .filter_map(Result::ok)
                .filter_map(|fd| {
                    let target = std::fs::read_link(fd.path()).ok()?;
                    Some((fd.file_name().to_string_lossy().into_owned(), target))
                })
                .collect()
        };
        let mut fds = read();
        while (fds.len() != 3
            || std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .map_or(true, |comm| comm.trim() != "sleep"))
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(std::time::Duration::from_millis(5));
            fds = read();
        }
        fds.sort();
        let _ = child.kill();
        let _ = child.wait();
        (fds, tty)
    }

    /// The child holds its three descriptors on the PTY and nothing else,
    /// with the sweep by `close_range` and by `fcntl` alike.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_child_holds_only_its_three_descriptors() {
        if !atems_own_tests() {
            return;
        }
        for by_fcntl in [false, true] {
            let (fds, tty) = descriptors_after_exec(by_fcntl);
            assert_eq!(
                fds,
                [
                    ("0".to_string(), tty.clone()),
                    ("1".to_string(), tty.clone()),
                    ("2".to_string(), tty)
                ],
                "swept by fcntl: {by_fcntl}"
            );
        }
    }

    /// A program that is found but can't be executed (here, its script's
    /// interpreter is gone) is the spawn's error: std's exec-error pipe
    /// survives the sweep. `portable-pty`'s sweep closed it, so such a
    /// spawn "succeeded" and the child aborted on the terminal.
    #[test]
    fn a_program_that_cant_be_executed_is_a_spawn_error() {
        if !atems_own_tests() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("agent");
        std::fs::write(&script, "#!/nonexistent/interpreter\necho ran\n").unwrap();
        std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .unwrap();
        for by_fcntl in [false, true] {
            let pair = open(24, 80).unwrap();
            let mut command = Command::new(&script, dir.path());
            command.sweep_by_fcntl = by_fcntl;
            // The exec's own error (ENOENT on Linux), never a child.
            let spawned = spawn(&pair.slave, command);
            assert!(
                spawned.is_err(),
                "swept by fcntl: {by_fcntl}: the spawn succeeded"
            );
        }
    }

    /// No process another thread spawns while PTYs are opened gets one of
    /// their descriptors. `portable-pty`'s `openpty` set close-on-exec
    /// after openpty(3) returned: a child spawned in between kept the PTY
    /// (measured: 1551 of 6780 children in 10 s), so this fails with it.
    #[cfg(target_os = "linux")]
    #[test]
    fn no_child_spawned_meanwhile_inherits_a_pty() {
        if !atems_own_tests() {
            return;
        }
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        let stop = Arc::new(AtomicBool::new(false));
        let opening = std::thread::spawn({
            let stop = stop.clone();
            move || {
                let mut opened = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    drop(open(24, 80).unwrap());
                    opened += 1;
                }
                opened
            }
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let (mut children, mut inherited) = (0, Vec::new());
        while std::time::Instant::now() < deadline {
            // A plain spawn, with no sweep of its own, that waits for its
            // stdin to close: its descriptors are read from /proc meanwhile
            // (after its exec: std's spawn returns once it ran).
            let mut child = std::process::Command::new("/bin/sh")
                .args(["-c", "read _"])
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            children += 1;
            let held: Vec<PathBuf> = std::fs::read_dir(format!("/proc/{}/fd", child.id()))
                .unwrap()
                .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
                .filter(|target| {
                    target == Path::new("/dev/ptmx") || target.starts_with("/dev/pts/")
                })
                .collect();
            drop(child.stdin.take());
            child.wait().unwrap();
            if !held.is_empty() {
                inherited.push(held);
            }
        }
        stop.store(true, Ordering::SeqCst);
        let opened = opening.join().unwrap();
        assert!(
            opened > 100 && children > 50,
            "{opened} PTYs, {children} children"
        );
        assert!(
            inherited.is_empty(),
            "{} of {children} children inherited a PTY, e.g. {:?}",
            inherited.len(),
            inherited[0]
        );
    }

    #[test]
    fn a_program_is_found_on_the_commands_path_with_portable_ptys_errors() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("plain"), "").unwrap();
        let path = OsString::from(format!("{}:/bin", bin.display()));
        assert_eq!(
            search_path(OsStr::new("sh"), dir.path(), Some(&path)).unwrap(),
            OsString::from("/bin/sh")
        );
        let error = search_path(OsStr::new("plain"), dir.path(), Some(&path))
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("Unable to spawn plain because:\n"),
            "{error}"
        );
        assert!(
            error.contains("plain exists but is not executable"),
            "{error}"
        );
        let error = search_path(OsStr::new("sh"), dir.path(), None)
            .unwrap_err()
            .to_string();
        assert!(error.contains("Unable to resolve the PATH"), "{error}");
        let error = search_path(OsStr::new("/nonexistent/xyz"), dir.path(), Some(&path))
            .unwrap_err()
            .to_string();
        assert!(error.contains("doesn't exist on the filesystem"), "{error}");
        let error = search_path(OsStr::new("./bin"), dir.path(), Some(&path))
            .unwrap_err()
            .to_string();
        assert!(error.contains("because it is a directory"), "{error}");
        // A relative PATH entry is taken against `cwd`.
        let relative = OsString::from("bin");
        std::fs::write(bin.join("tool"), "").unwrap();
        std::fs::set_permissions(
            bin.join("tool"),
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .unwrap();
        assert_eq!(
            search_path(OsStr::new("tool"), dir.path(), Some(&relative)).unwrap(),
            dir.path().join("bin").join("tool").into_os_string()
        );
    }

    /// ENXIO (macOS's PTY slot lost on the way) is tried again, a few
    /// times at most; any other error isn't.
    #[test]
    fn only_enxio_opens_the_pty_again_and_only_a_few_times() {
        let enxio = || io::Error::from_raw_os_error(libc::ENXIO);
        let mut calls = 0;
        let opened = again_on_enxio(|| {
            calls += 1;
            if calls < TRIES {
                Err(enxio())
            } else {
                open(24, 80)
            }
        });
        assert!(opened.is_ok());
        assert_eq!(calls, TRIES);
        let mut calls = 0;
        let error = again_on_enxio(|| -> io::Result<Pair> {
            calls += 1;
            Err(enxio())
        })
        .err()
        .unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::ENXIO));
        assert_eq!(calls, TRIES);
        let mut calls = 0;
        let error = again_on_enxio(|| -> io::Result<Pair> {
            calls += 1;
            Err(io::Error::from_raw_os_error(libc::EMFILE))
        })
        .err()
        .unwrap();
        assert_eq!(error.raw_os_error(), Some(libc::EMFILE));
        assert_eq!(calls, 1);
    }

    #[test]
    fn a_cwd_that_isnt_a_directory_starts_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let pair = open(24, 80).unwrap();
        let command = Command::new("true", dir.path().join("gone"));
        let error = spawn(&pair.slave, command).err().unwrap().to_string();
        assert!(error.contains("is not a directory"), "{error}");
    }
}
