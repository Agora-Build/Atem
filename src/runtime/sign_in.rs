//! The terminal Atem signs a provider CLI in with, for an `oauth` launch that
//! found it signed out (designs/agent-auth.md §4): `claude auth login
//! --claudeai|--console|--sso` or `codex login --device-auth`, in a PTY of its
//! own with exactly the given environment and directory. Its sign-in link is
//! taken from what it prints, and for Claude the page's code is written back.
//!
//! [`SignIn`] is polled: [`SignIn::poll`] moves [`SignInState`] on from the
//! login's output, its exit and the time. Methods can block briefly (a write
//! to the login's terminal, reaping it), so async code drives it from a
//! blocking thread. "One sign-in at a time per provider" is the caller's rule.
//!
//! The output, the link and any code are never logged. The output is kept,
//! bounded, only until the state has what it needs, and `Debug` shows neither
//! the link nor a user code. The login's process group is killed at the end,
//! on `cancel`, at expiry and on drop.

// The launch path and the wire use it in a later step.
#![cfg_attr(not(test), allow(dead_code))]

use crate::runtime::protocol::LaunchEnv;
use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

const ROWS: u16 = 50;
/// The most output kept; the oldest goes first.
const OUTPUT_CAP: usize = 256 * 1024;
const MAX_CODE: usize = 4096;
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Between the code and Enter, so a CLI reading keys sees Enter on its own
/// rather than as part of a paste.
const ENTER_GAP: Duration = Duration::from_millis(100);
/// How long an exited login's output may take to be read to its end.
const DRAIN: Duration = Duration::from_secs(1);
/// How often the reader looks at its stop flag.
const READ_POLL_MS: libc::c_int = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignInProvider {
    Claude,
    Codex,
}

impl SignInProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            _ => None,
        }
    }

    /// The only hosts a sign-in link may name.
    pub fn domains(self) -> &'static [&'static str] {
        match self {
            Self::Claude => &["claude.ai", "console.anthropic.com", "platform.claude.com"],
            Self::Codex => &["auth.openai.com"],
        }
    }

    /// Claude: the page shows a code to paste back. Codex: the device flow
    /// shows a user code to confirm on the page instead.
    pub fn code_required(self) -> bool {
        self == Self::Claude
    }
}

/// Claude's login choices, as its own login menu offers them (wire names
/// `claudeai`, `console`, `sso`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignInKind {
    ClaudeAi,
    Console,
    Sso,
}

impl SignInKind {
    pub const ALL: [SignInKind; 3] = [Self::ClaudeAi, Self::Console, Self::Sso];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::ClaudeAi => "claudeai",
            Self::Console => "console",
            Self::Sso => "sso",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    fn flag(self) -> &'static str {
        match self {
            Self::ClaudeAi => "--claudeai",
            Self::Console => "--console",
            Self::Sso => "--sso",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignInFailure {
    /// The first link named a host off the provider's list; it was dropped.
    LinkRejected,
    /// The login exited, or the link timeout passed, without a link.
    NoLink,
    /// The expiry passed; the login was killed.
    Expired,
    /// [`SignIn::cancel`]; the login was killed.
    Canceled,
}

impl SignInFailure {
    /// The launch report's `refusal` (designs/agent-auth.md §3).
    pub fn refusal(self) -> &'static str {
        match self {
            Self::LinkRejected => "sign_in_link_rejected",
            Self::NoLink => "sign_in_failed",
            Self::Expired => "sign_in_expired",
            Self::Canceled => "sign_in_canceled",
        }
    }
}

/// `Opening` → `Open` → (Claude: [`SignIn::submit_code`]) `Verifying` →
/// `Exited`, or `Failed` from any but the last two. Codex goes from `Open`
/// to `Exited`. `Debug` never shows the link or a user code.
#[derive(Clone, PartialEq, Eq)]
pub enum SignInState {
    /// Started; waiting for its link.
    Opening,
    /// `url` is on `domain`, one of the provider's. `code_required`: waits
    /// for [`SignIn::submit_code`]. `user_code`: Codex's code to confirm on
    /// the page (it can come a poll after the link).
    Open {
        url: String,
        domain: &'static str,
        code_required: bool,
        user_code: Option<String>,
    },
    /// The code and Enter were written; waiting for the login to exit.
    Verifying,
    /// The login exited, `success` with status 0. Signed in or not is for the
    /// status check to say.
    Exited {
        success: bool,
    },
    Failed(SignInFailure),
}

impl SignInState {
    pub fn is_finished(&self) -> bool {
        matches!(self, Self::Exited { .. } | Self::Failed(_))
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Opening => "opening",
            Self::Open { .. } => "open",
            Self::Verifying => "verifying",
            Self::Exited { .. } => "exited",
            Self::Failed(_) => "failed",
        }
    }

    /// Nothing more to take from the output.
    fn has_all_output(&self) -> bool {
        !matches!(
            self,
            Self::Opening
                | Self::Open {
                    code_required: false,
                    user_code: None,
                    ..
                }
        )
    }
}

impl std::fmt::Debug for SignInState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Opening => f.write_str("Opening"),
            Self::Open {
                domain,
                code_required,
                user_code,
                ..
            } => f
                .debug_struct("Open")
                .field("domain", domain)
                .field("code_required", code_required)
                .field("user_code", &user_code.as_ref().map(|_| "<redacted>"))
                .finish_non_exhaustive(),
            Self::Verifying => f.write_str("Verifying"),
            Self::Exited { success } => f.debug_struct("Exited").field("success", success).finish(),
            Self::Failed(reason) => f.debug_tuple("Failed").field(reason).finish(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignInConfig {
    /// From the start to a valid link, else `NoLink`.
    pub link_timeout: Duration,
    /// From the start to the login killed (`Expired`).
    pub expiry: Duration,
    /// The terminal's width, wide enough that a link isn't wrapped.
    pub cols: u16,
}

impl Default for SignInConfig {
    fn default() -> Self {
        Self {
            link_timeout: Duration::from_secs(60),
            expiry: Duration::from_secs(10 * 60),
            cols: 1000,
        }
    }
}

/// A running sign-in. Dropping it kills the login's process group.
pub struct SignIn {
    provider: SignInProvider,
    kind: Option<SignInKind>,
    config: SignInConfig,
    state: SignInState,
    started: Instant,
    expires_at: u64,
    child: Child,
    reaped: bool,
    success: bool,
    master: File,
    shared: Arc<Shared>,
    /// The output's `seq` at the last scan.
    scanned: u64,
}

impl std::fmt::Debug for SignIn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignIn")
            .field("provider", &self.provider)
            .field("kind", &self.kind)
            .field("state", &self.state)
            .field("pid", &self.child.id())
            .finish_non_exhaustive()
    }
}

impl SignIn {
    /// [`SignIn::start_with`] the default timeouts (a link within 60 s,
    /// expiry after 10 minutes) and a 1000-column terminal.
    pub fn start(
        provider: SignInProvider,
        kind: Option<SignInKind>,
        bin: &str,
        env: &LaunchEnv,
        cwd: &Path,
        now_ms: u64,
    ) -> Result<Self> {
        Self::start_with(
            SignInConfig::default(),
            provider,
            kind,
            bin,
            env,
            cwd,
            now_ms,
        )
    }

    /// Runs `bin auth login --<kind>` (Claude, which needs `kind`) or `bin
    /// login --device-auth` (Codex, `kind` ignored) in `cwd` with exactly
    /// `env` (a bare `bin` is found on `env`'s `PATH`). `now_ms`, wall-clock
    /// milliseconds, only dates [`SignIn::expires_at`]; the timeouts run on
    /// the monotonic clock from now.
    pub fn start_with(
        config: SignInConfig,
        provider: SignInProvider,
        kind: Option<SignInKind>,
        bin: &str,
        env: &LaunchEnv,
        cwd: &Path,
        now_ms: u64,
    ) -> Result<Self> {
        let (kind, args) = match provider {
            SignInProvider::Claude => {
                let kind = kind.ok_or_else(|| anyhow!("a Claude sign-in needs a kind"))?;
                (Some(kind), vec!["auth", "login", kind.flag()])
            }
            SignInProvider::Codex => (None, vec!["login", "--device-auth"]),
        };
        if config.cols < 2 {
            bail!("the sign-in terminal needs at least 2 columns");
        }
        if !cwd.is_dir() {
            bail!("{} is not a directory", cwd.display());
        }
        let (master, slave) = open_pty(config.cols).context("opening the sign-in terminal")?;
        let master = File::from(master);
        let reader = master.try_clone()?;
        let mut command = Command::new(bin);
        command
            .args(&args)
            .current_dir(cwd)
            .env_clear()
            .envs(env.0.iter().map(|(name, value)| (name, value)))
            .stdin(Stdio::from(slave.try_clone()?))
            .stdout(Stdio::from(slave.try_clone()?))
            .stderr(Stdio::from(slave.try_clone()?));
        let bound = fd_bound();
        // SAFETY: `controlling_terminal` and `close_inherited` make only
        // async-signal-safe calls.
        unsafe {
            command.pre_exec(move || {
                controlling_terminal()?;
                close_inherited(bound);
                Ok(())
            })
        };
        let child = command
            .spawn()
            .with_context(|| format!("starting {bin} to sign in"))?;
        // The child's copies only: its exit ends the master's output.
        drop(command);
        drop(slave);
        let shared = Arc::new(Shared::default());
        let sign_in = Self {
            provider,
            kind,
            config,
            state: SignInState::Opening,
            started: Instant::now(),
            expires_at: now_ms.saturating_add(config.expiry.as_millis() as u64),
            child,
            reaped: false,
            success: false,
            master,
            shared: shared.clone(),
            scanned: 0,
        };
        // On failure `sign_in` drops, which kills the login.
        std::thread::Builder::new()
            .name("atem-sign-in".into())
            .spawn(move || read_output(reader, &shared))
            .context("starting the sign-in reader")?;
        Ok(sign_in)
    }

    pub fn provider(&self) -> SignInProvider {
        self.provider
    }

    /// Claude's kind; `None` for Codex.
    pub fn kind(&self) -> Option<SignInKind> {
        self.kind
    }

    /// When the login is killed (`Expired`), in wall-clock milliseconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn state(&self) -> &SignInState {
        &self.state
    }

    /// Moves the state on from the output, the login's exit and the time;
    /// call it every few hundred milliseconds until the state is finished.
    /// A login seen exited is reaped after its output was read to its end
    /// (up to a second) and anything left in its process group is killed.
    pub fn poll(&mut self) -> &SignInState {
        if self.state.is_finished() {
            return &self.state;
        }
        if self.started.elapsed() >= self.config.expiry {
            self.fail(SignInFailure::Expired);
            return &self.state;
        }
        let exited = !self.reaped
            && match wait_state(self.child.id()) {
                Wait::Running => false,
                Wait::Exited => {
                    self.reap();
                    true
                }
                Wait::Lost => {
                    self.reaped = true;
                    true
                }
            };
        self.scan(exited);
        if !self.state.is_finished() {
            if exited {
                self.state = match self.state {
                    SignInState::Opening => SignInState::Failed(SignInFailure::NoLink),
                    _ => SignInState::Exited {
                        success: self.success,
                    },
                };
            } else if self.state == SignInState::Opening
                && self.started.elapsed() >= self.config.link_timeout
            {
                self.fail(SignInFailure::NoLink);
            }
        }
        if self.state.has_all_output() {
            self.shared.discard();
        }
        &self.state
    }

    /// Writes `code` (1–4096 bytes, no whitespace or control character) and
    /// then Enter into the login's terminal, and goes to `Verifying`. Only in
    /// `Open` with `code_required`. The code is neither kept nor logged, and
    /// no error names it.
    pub fn submit_code(&mut self, code: &str) -> Result<()> {
        if !matches!(
            self.state,
            SignInState::Open {
                code_required: true,
                ..
            }
        ) {
            bail!("the sign-in is not waiting for a code");
        }
        check_code(code)?;
        write_all_by(
            &self.master,
            code.as_bytes(),
            Instant::now() + WRITE_TIMEOUT,
        )
        .context("writing the sign-in code")?;
        std::thread::sleep(ENTER_GAP);
        write_all_by(&self.master, b"\r", Instant::now() + WRITE_TIMEOUT)
            .context("writing Enter after the sign-in code")?;
        self.state = SignInState::Verifying;
        Ok(())
    }

    /// Kills the login's process group: `Failed(Canceled)`. An error once
    /// the state is finished.
    pub fn cancel(&mut self) -> Result<()> {
        if self.state.is_finished() {
            bail!("the sign-in has already ended");
        }
        self.fail(SignInFailure::Canceled);
        Ok(())
    }

    #[cfg(test)]
    fn process_id(&self) -> u32 {
        self.child.id()
    }

    fn fail(&mut self, reason: SignInFailure) {
        self.kill();
        self.state = SignInState::Failed(reason);
        self.shared.discard();
    }

    /// The whole group, then the login reaped. Signalled only while it is
    /// unreaped: until then its pid, the group's id, can't be reused.
    fn kill(&mut self) {
        if self.reaped {
            return;
        }
        if !matches!(wait_state(self.child.id()), Wait::Lost) {
            kill_group(self.child.id());
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
        self.reaped = true;
        self.success = false;
    }

    /// After the login exited (a zombie, keeping the group's id): anything
    /// left in its group killed, its output read to the end, then reaped.
    fn reap(&mut self) {
        kill_group(self.child.id());
        let deadline = Instant::now() + DRAIN;
        while !self.shared.done.load(Ordering::SeqCst) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        self.success = self.child.wait().is_ok_and(|status| status.success());
        self.reaped = true;
    }

    /// Looks for what the state still needs: the link while `Opening`,
    /// Codex's user code while `Open` without one. `last`: the output is
    /// complete, so text at its end is taken as finished.
    fn scan(&mut self, last: bool) {
        let wants_link = self.state == SignInState::Opening;
        let wants_code = matches!(
            self.state,
            SignInState::Open {
                code_required: false,
                user_code: None,
                ..
            }
        );
        if !wants_link && !wants_code {
            return;
        }
        let clean = {
            let output = self.shared.output();
            if output.seq == self.scanned && !last {
                return;
            }
            self.scanned = output.seq;
            clean(&output.bytes)
        };
        let cols = usize::from(self.config.cols);
        if wants_link {
            match first_url(&clean, cols, last) {
                None => {}
                Some((url, after)) => match allowed_domain(&url, self.provider.domains()) {
                    None => self.fail(SignInFailure::LinkRejected),
                    Some(domain) => {
                        let code_required = self.provider.code_required();
                        let user_code = if code_required {
                            None
                        } else {
                            find_user_code(&clean.text, after, last)
                        };
                        self.state = SignInState::Open {
                            url,
                            domain,
                            code_required,
                            user_code,
                        };
                    }
                },
            }
        } else if let Some((_, after)) = first_url(&clean, cols, true)
            && let Some(code) = find_user_code(&clean.text, after, last)
            && let SignInState::Open { user_code, .. } = &mut self.state
        {
            *user_code = Some(code);
        }
    }
}

impl Drop for SignIn {
    fn drop(&mut self) {
        self.kill();
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.discard();
    }
}

#[derive(Default)]
struct Shared {
    output: Mutex<Output>,
    /// The reader stops at its next look.
    stop: AtomicBool,
    /// The reader ended: the output is complete.
    done: AtomicBool,
}

impl Shared {
    fn output(&self) -> MutexGuard<'_, Output> {
        self.output.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Drops what was kept and anything read from now on.
    fn discard(&self) {
        let mut output = self.output();
        output.discard = true;
        output.bytes.zeroize();
    }
}

#[derive(Default)]
struct Output {
    bytes: Vec<u8>,
    /// Bumped with every read kept.
    seq: u64,
    discard: bool,
}

impl Output {
    fn append(&mut self, data: &[u8], cap: usize) {
        if self.discard {
            return;
        }
        self.bytes.extend_from_slice(data);
        if self.bytes.len() > cap {
            let excess = self.bytes.len() - cap;
            self.bytes.drain(..excess);
        }
        self.seq += 1;
    }
}

impl Drop for Output {
    fn drop(&mut self) {
        self.bytes.zeroize();
    }
}

/// Reads the master into `shared` until the terminal ends (every holder of
/// the slave gone) or `stop`.
fn read_output(mut master: File, shared: &Shared) {
    let mut buf = [0u8; 4096];
    while !shared.stop.load(Ordering::SeqCst) {
        let mut fd = libc::pollfd {
            fd: master.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd for the call.
        let ready = unsafe { libc::poll(&mut fd, 1, READ_POLL_MS) };
        if ready < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if ready == 0 {
            continue;
        }
        match master.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => shared.output().append(&buf[..n], OUTPUT_CAP),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0 => {}
            // EIO (Linux) once the slave is gone, or anything else.
            Err(_) => break,
        }
    }
    buf.zeroize();
    shared.done.store(true, Ordering::SeqCst);
}

/// A PTY `cols` wide, both ends close-on-exec, the master non-blocking (its
/// writes have a deadline; its reader polls).
fn open_pty(cols: u16) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut master: RawFd = -1;
    let mut slave: RawFd = -1;
    let mut size = libc::winsize {
        ws_row: ROWS,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: valid out pointers; null name and termios ask for defaults.
    // (macOS takes `winp` as `*mut`.)
    #[allow(clippy::unnecessary_mut_passed)]
    let opened = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut size,
        )
    };
    if opened != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `openpty` returned two descriptors this process now owns.
    let (master, slave) = unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) };
    for fd in [master.as_raw_fd(), slave.as_raw_fd()] {
        // SAFETY: `fd` is open, owned above.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    let fd = master.as_raw_fd();
    // SAFETY: `fd` is open, owned above.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    // SAFETY: as above.
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        return Err(io::Error::last_os_error());
    }
    Ok((master, slave))
}

/// In the child before exec: default signal dispositions, a session (and
/// process group) of its own, and the PTY on stdin as its controlling
/// terminal.
#[allow(clippy::unnecessary_cast)] // the ioctl request's type differs by platform
fn controlling_terminal() -> io::Result<()> {
    // SAFETY: async-signal-safe calls between fork and exec.
    unsafe {
        for signal in [
            libc::SIGCHLD,
            libc::SIGHUP,
            libc::SIGINT,
            libc::SIGQUIT,
            libc::SIGTERM,
            libc::SIGALRM,
            libc::SIGPIPE,
        ] {
            libc::signal(signal, libc::SIG_DFL);
        }
        if libc::setsid() == -1 {
            return Err(io::Error::last_os_error());
        }
        if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// One past the highest descriptor this process may hold: its open-file
/// limit (at most 2^16), or past the highest one open now if higher.
fn fd_bound() -> libc::c_int {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: a valid out pointer.
    let soft = if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } == 0 {
        limit.rlim_cur.min(1 << 16) as libc::c_int
    } else {
        1 << 16
    };
    let dir = if cfg!(target_os = "linux") {
        "/proc/self/fd"
    } else {
        "/dev/fd"
    };
    let open = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            entry
                .ok()?
                .file_name()
                .to_str()?
                .parse::<libc::c_int>()
                .ok()
        })
        .max()
        .map_or(0, |fd| fd.saturating_add(1));
    soft.max(open)
}

/// In the child before exec: every descriptor from 3 that would outlive the
/// exec is closed. One another thread made without close-on-exec (an agent
/// session's PTY, say) would otherwise be held for the login's whole life.
/// Those closing at exec anyway (std's own error pipe among them) stay.
fn close_inherited(bound: libc::c_int) {
    // SAFETY: async-signal-safe calls on descriptor numbers only.
    unsafe {
        // Linux 5.11 and later: all of them close-on-exec at once.
        #[cfg(target_os = "linux")]
        if libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            libc::c_uint::MAX,
            libc::CLOSE_RANGE_CLOEXEC,
        ) == 0
        {
            return;
        }
        for fd in 3..bound {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags != -1 && flags & libc::FD_CLOEXEC == 0 {
                libc::close(fd);
            }
        }
    }
}

enum Wait {
    Running,
    /// A zombie, left for `Child::wait`.
    Exited,
    /// Not ours to wait for (reaped elsewhere): its pid may be reused, so it
    /// is never signalled.
    Lost,
}

fn wait_state(pid: u32) -> Wait {
    loop {
        // SAFETY: a zeroed `siginfo_t` is valid for `waitid` to fill.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        // SAFETY: our own unreaped child; `WNOWAIT` leaves it to `Child::wait`.
        let waited = unsafe {
            libc::waitid(
                libc::P_PID,
                pid as libc::id_t,
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        };
        if waited == 0 {
            // SAFETY: `waitid` filled `info` (or left it zeroed: no change).
            return match unsafe { info.si_pid() } {
                0 => Wait::Running,
                _ => Wait::Exited,
            };
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Wait::Lost;
        }
    }
}

/// The login's session leader is its process group's leader (`setsid`).
fn kill_group(pid: u32) {
    // SAFETY: plain syscall; the caller keeps `pid` unreaped.
    unsafe { libc::killpg(pid as libc::pid_t, libc::SIGKILL) };
}

fn write_all_by(mut file: &File, mut data: &[u8], deadline: Instant) -> io::Result<()> {
    while !data.is_empty() {
        match file.write(data) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    return Err(io::ErrorKind::TimedOut.into());
                }
                let mut fd = libc::pollfd {
                    fd: file.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                };
                // SAFETY: one valid pollfd for the call.
                unsafe { libc::poll(&mut fd, 1, left.as_millis().clamp(1, 60_000) as i32) };
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn check_code(code: &str) -> Result<()> {
    if code.is_empty()
        || code.len() > MAX_CODE
        || code.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("a sign-in code is 1-{MAX_CODE} bytes with no whitespace or control characters");
    }
    Ok(())
}

/// What a terminal shows of some output: escape sequences gone, CR LF and a
/// lone CR read as a line break, control characters but newline and tab
/// dropped. `links`: each OSC 8 hyperlink's target, at the offset in `text`
/// of the text it links. An unfinished sequence at the end is dropped.
struct Clean {
    text: Vec<u8>,
    links: Vec<(usize, Vec<u8>)>,
}

impl Drop for Clean {
    fn drop(&mut self) {
        self.text.zeroize();
        for (_, target) in &mut self.links {
            target.zeroize();
        }
    }
}

fn clean(raw: &[u8]) -> Clean {
    let mut text = Vec::with_capacity(raw.len());
    let mut links = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        match raw[i] {
            0x1b => {
                let Some((next, osc)) = escape(raw, i) else {
                    break;
                };
                if let Some(target) = osc.and_then(hyperlink_target) {
                    links.push((text.len(), target.to_vec()));
                }
                i = next;
            }
            b'\r' => {
                let mut j = i;
                while raw.get(j) == Some(&b'\r') {
                    j += 1;
                }
                match raw.get(j) {
                    Some(b'\n') | None => {}
                    Some(_) => text.push(b'\n'),
                }
                i = j;
            }
            b @ (b'\n' | b'\t') => {
                text.push(b);
                i += 1;
            }
            0x00..=0x1f | 0x7f => i += 1,
            b => {
                text.push(b);
                i += 1;
            }
        }
    }
    Clean { text, links }
}

/// The escape sequence whose ESC is `raw[at]`: where the text goes on, and
/// an OSC's content. `None`: unfinished.
fn escape(raw: &[u8], at: usize) -> Option<(usize, Option<&[u8]>)> {
    let kind = *raw.get(at + 1)?;
    match kind {
        b'[' => {
            let mut j = at + 2;
            loop {
                match *raw.get(j)? {
                    0x40..=0x7e => return Some((j + 1, None)),
                    // A new sequence cuts this one short.
                    0x1b => return Some((j, None)),
                    _ => j += 1,
                }
            }
        }
        // OSC, DCS, SOS, PM, APC: a string up to ST (or BEL for an OSC).
        b']' | b'P' | b'X' | b'^' | b'_' => {
            let start = at + 2;
            let osc = kind == b']';
            let mut j = start;
            loop {
                match *raw.get(j)? {
                    0x07 if osc => return Some((j + 1, Some(&raw[start..j]))),
                    0x1b => {
                        return match *raw.get(j + 1)? {
                            b'\\' => Some((j + 2, osc.then(|| &raw[start..j]))),
                            _ => Some((j, None)),
                        };
                    }
                    _ => j += 1,
                }
            }
        }
        0x1b => Some((at + 1, None)),
        // Intermediates, then a final byte.
        0x20..=0x2f => {
            let mut j = at + 2;
            while (0x20..=0x2f).contains(raw.get(j)?) {
                j += 1;
            }
            Some((j + 1, None))
        }
        _ => Some((at + 2, None)),
    }
}

/// `8;params;URI`: the URI, when there is one.
fn hyperlink_target(osc: &[u8]) -> Option<&[u8]> {
    let rest = osc.strip_prefix(b"8;")?;
    let uri = &rest[rest.iter().position(|&b| b == b';')? + 1..];
    (!uri.is_empty()).then_some(uri)
}

fn is_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=%".contains(&b)
}

/// The first `https://` URL: a hyperlink's target, or text up to a byte that
/// can't be in a URL. A URL running to the end of a line exactly `cols`
/// wide goes on at the start of the next. With the offset in `text` just
/// after it. `None` too while it may still be growing (unless `last`).
fn first_url(clean: &Clean, cols: usize, last: bool) -> Option<(String, usize)> {
    const SCHEME: &[u8] = b"https://";
    let text = &clean.text;
    let in_text = text.windows(SCHEME.len()).position(|w| w == SCHEME);
    let link = clean
        .links
        .iter()
        .find(|(_, target)| target.starts_with(SCHEME));
    if let Some((at, target)) = link
        && in_text.is_none_or(|start| *at <= start)
    {
        let end = target
            .iter()
            .position(|&b| !is_url_byte(b))
            .unwrap_or(target.len());
        return Some((trimmed_url(&target[..end]), *at));
    }
    let mut i = in_text?;
    let mut url = Vec::new();
    loop {
        let end = i + text[i..]
            .iter()
            .position(|&b| !is_url_byte(b))
            .unwrap_or(text.len() - i);
        url.extend_from_slice(&text[i..end]);
        i = end;
        if end == text.len() {
            if last {
                break;
            }
            return None;
        }
        if text[end] != b'\n' {
            break;
        }
        let line_start = text[..end]
            .iter()
            .rposition(|&b| b == b'\n')
            .map_or(0, |n| n + 1);
        let width = text[line_start..end]
            .iter()
            .filter(|&&b| b & 0xc0 != 0x80)
            .count();
        if width != cols {
            break;
        }
        // Wrapped: its continuation may not have come yet.
        if end + 1 == text.len() && !last {
            return None;
        }
        i = end + 1;
    }
    let trimmed = trimmed_url(&url);
    url.zeroize();
    Some((trimmed, i))
}

/// Without punctuation a sentence may end it with.
fn trimmed_url(url: &[u8]) -> String {
    let end = url
        .iter()
        .rposition(|b| !b".,;:!?')".contains(b))
        .map_or(0, |n| n + 1);
    // Only ASCII URL bytes.
    String::from_utf8_lossy(&url[..end]).into_owned()
}

/// The provider's domain `url`'s host is, compared without case. A port,
/// user info or any other host isn't one.
fn allowed_domain(url: &str, domains: &[&'static str]) -> Option<&'static str> {
    let rest = url.strip_prefix("https://")?;
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    domains
        .iter()
        .copied()
        .find(|domain| authority.eq_ignore_ascii_case(domain))
}

/// Codex's device user code: the first word from `from` that is two groups
/// of 4–5 capitals or digits joined by `-`. A word at the end may still be
/// growing (unless `last`).
fn find_user_code(text: &[u8], from: usize, last: bool) -> Option<String> {
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'-';
    let text = &text[from.min(text.len())..];
    let mut i = 0;
    while i < text.len() {
        if !is_word(text[i]) {
            i += 1;
            continue;
        }
        let end = i + text[i..]
            .iter()
            .position(|&b| !is_word(b))
            .unwrap_or(text.len() - i);
        if end == text.len() && !last {
            return None;
        }
        if is_user_code(&text[i..end]) {
            return Some(String::from_utf8_lossy(&text[i..end]).into_owned());
        }
        i = end;
    }
    None
}

fn is_user_code(word: &[u8]) -> bool {
    let group = |part: Option<&[u8]>| {
        part.is_some_and(|part| {
            (4..=5).contains(&part.len())
                && part
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
    };
    let mut parts = word.split(|&b| b == b'-');
    group(parts.next()) && group(parts.next()) && parts.next().is_none()
}

#[cfg(test)]
#[path = "sign_in_tests.rs"]
mod tests;
