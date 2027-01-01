//! A frontend's connection to `atem runtime`: JSON lines over the same-user
//! socket, started detached when no runtime answers.

use super::protocol::{
    ClientMsg, PROTOCOL, RuntimeMsg, RuntimeStatus, SessionSummary, decode_runtime, encode_client,
};
pub use super::server::{BUSY_RESTART, RESTARTING};
use anyhow::{Context, Result, anyhow, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};

/// How long a client waits for a runtime it started. launchd leaves 10 s
/// between two starts of a job, so a start soon after another takes that long.
pub const START_WAIT: Duration = Duration::from_secs(15);
/// How long after a runtime is gone the client that restarts it may take to
/// write that down.
const RECORD_WAIT: Duration = Duration::from_secs(1);

/// The runtime's `welcome`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Welcome {
    pub protocol: u32,
    pub build: String,
    pub pid: u32,
    /// The runtime's link to the Station was up when it greeted.
    pub station: bool,
    /// Why remote sessions are off in this runtime, if they are.
    pub host_error: Option<String>,
    /// The worker protocol its workers speak.
    pub worker_protocol: u32,
    /// Its r9 device list, when it has one.
    pub device_list: Option<super::protocol::DeviceListStatus>,
}

/// Where a runtime listens and logs.
#[derive(Clone, Debug)]
pub struct Locator {
    /// The socket this session's runtime dir implies.
    pub socket: PathBuf,
    /// The running runtime's own record of its socket, tried first (it may
    /// have been started from a session with another runtime dir).
    pub record: PathBuf,
    pub log: PathBuf,
    /// `runtime.lock`: held (with its pid) while a runtime runs.
    pub lock: PathBuf,
    /// `runtime.replaced`: the last time a client replaced the runtime by
    /// its own build (the guard against two builds replacing each other).
    pub replaced: PathBuf,
}

impl Locator {
    /// This user's runtime (`~/.config/atem`, `$XDG_RUNTIME_DIR`).
    pub fn default_paths() -> Self {
        Self::in_config(
            &crate::config::AtemConfig::config_dir(),
            std::env::var_os("XDG_RUNTIME_DIR"),
        )
    }

    /// The runtime of `config_dir`, as seen from a session whose runtime
    /// dir is `runtime_dir`.
    pub fn in_config(config_dir: &Path, runtime_dir: Option<OsString>) -> Self {
        let files = super::files(config_dir, runtime_dir);
        Self {
            socket: files.socket,
            record: files.record,
            log: files.log,
            lock: files.lock,
            replaced: config_dir.join("runtime.replaced"),
        }
    }

    /// Files in `dir` (tests).
    #[cfg(test)]
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            socket: dir.join("rt.sock"),
            record: dir.join("runtime.socket"),
            log: dir.join("runtime.log"),
            lock: dir.join("runtime.lock"),
            replaced: dir.join("runtime.replaced"),
        }
    }
}

pub struct RuntimeClient {
    reader: BufReader<OwnedReadHalf>,
    writer: OwnedWriteHalf,
    line: Vec<u8>,
    pub welcome: Welcome,
}

/// The environment `atem runtime` is started with: what it needs to find its
/// files and settings plus the variables `runtime.toml`'s profiles name
/// (`env_names`), never the user's whole environment. Local sessions get their
/// launching frontend's environment instead. `ATEM_TEST_*` hooks are never
/// forwarded, even when named in a profile.
pub fn runtime_env_from(
    vars: impl Iterator<Item = (OsString, OsString)>,
    approved: &[&str],
) -> Vec<(OsString, OsString)> {
    vars.filter(|(key, _)| {
        let key = key.to_string_lossy();
        !key.starts_with("ATEM_TEST_")
            && (matches!(
                key.as_ref(),
                "PATH" | "HOME" | "XDG_RUNTIME_DIR" | "RUST_LOG"
            ) || key.starts_with("ATEM_")
                || key.starts_with("ASTATION_")
                || approved.contains(&key.as_ref()))
    })
    .collect()
}

/// Starts `atem runtime` detached, in `$HOME`, logging to `log`.
fn start_runtime(log: &Path) -> Result<()> {
    let exe = std::env::current_exe().context("could not find the atem executable")?;
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let config = super::host_work::Config::load(&crate::config::AtemConfig::config_dir()).config;
    let approved: Vec<&str> = config
        .profiles
        .iter()
        .flat_map(|p| p.env_names.iter().map(String::as_str))
        .collect();
    let envs = runtime_env_from(std::env::vars_os(), &approved);
    crate::daemon::spawn_detached_clean(&exe, "runtime", &home, log, &envs)
        .context("could not start the atem runtime")?;
    Ok(())
}

/// Starts the runtime through its installed service, as `how` says, else
/// detached, as when the service manager refuses.
fn start_by_service(log: &Path, how: crate::service::Start) -> Result<()> {
    let service = crate::service::find();
    match crate::service::start(service.as_ref(), &crate::service::System, how) {
        Some(Ok(())) => Ok(()),
        Some(Err(error)) => {
            crate::diagnostics::warn(format!(
                "Couldn't start the runtime through its service ({error}); starting it directly."
            ));
            start_runtime(log)
        }
        None => start_runtime(log),
    }
}

/// Why connecting failed.
enum Failure {
    /// Nothing answers: start one. Also a runtime that went away while we
    /// connected or greeted it (`gone`).
    Absent,
    /// The runtime is restarting for another protocol: start one once it's gone.
    Restarting,
    Other(anyhow::Error),
}

impl RuntimeClient {
    /// The running runtime, else a new one started detached
    /// (waits up to `START_WAIT`).
    /// A runtime of another atem build is replaced by this build first
    /// (`replace_other_build`); what happened is one warning line.
    pub async fn connect_or_start() -> Result<Self> {
        let locator = Locator::default_paths();
        let log = locator.log.clone();
        let start = || start_by_service(&log, crate::service::Start::ThisBuild);
        let client = Self::connect_or_start_with(&locator, start, START_WAIT).await?;
        let own = crate::memory::cred_agent::build_id();
        let restart = || start_by_service(&log, crate::service::Start::Restart);
        replace_other_build(client, &locator, own, &restart, START_WAIT, |line| {
            crate::diagnostics::warn(line)
        })
        .await
    }

    /// The runtime already running, for commands an agent runs inside it
    /// (`atem message …`): never starts one and never
    /// replaces a runtime of another build, which would restart it in the
    /// middle of the agent's own task. Another build of the same protocol is
    /// used as it is.
    pub async fn connect_existing() -> Result<Self> {
        Self::connect_existing_at(&Locator::default_paths()).await
    }

    pub(crate) async fn connect_existing_at(locator: &Locator) -> Result<Self> {
        match Self::connect(locator).await {
            Ok(client) if client.welcome.protocol != PROTOCOL => bail!(
                "the Atem runtime speaks protocol {}, this atem speaks protocol {PROTOCOL}; use the atem that started the runtime",
                client.welcome.protocol
            ),
            Ok(client) => Ok(client),
            Err(Failure::Absent) => bail!("no Atem runtime is running; agents run inside one"),
            Err(Failure::Restarting) => {
                bail!("the Atem runtime is restarting; try again in a moment")
            }
            Err(Failure::Other(error)) => Err(error),
        }
    }

    /// The way to the runtime of `atem cred`, which agents run inside it:
    /// the one running, never replacing it. When there is none, the service
    /// as installed is started, its unit neither rewritten nor restarted (a
    /// client of an older build would otherwise stop the newer runtime);
    /// with no service, this build's runtime.
    pub async fn reconnect() -> Result<Self> {
        let locator = Locator::default_paths();
        let log = locator.log.clone();
        let start = || start_by_service(&log, crate::service::Start::Installed);
        Self::connect_or_start_with(&locator, start, START_WAIT).await
    }

    /// The next runtime, for a window whose runtime went away. It leaves the
    /// start to others for `START_WAIT`: after a restart a client starts one,
    /// after a crash the service does. A second start would race that one:
    /// systemd's `restart` and a rewritten plist's `bootout` stop the first
    /// of the two. Then, when it was `restarting`, as [`Self::reconnect`];
    /// else `None`: someone stopped it.
    pub async fn next(restarting: bool) -> Result<Option<Self>> {
        match Self::next_at(&Locator::default_paths(), START_WAIT).await? {
            None if restarting => Self::reconnect().await.map(Some),
            next => Ok(next),
        }
    }

    /// The runtime someone else starts at `locator` within `wait`.
    pub(crate) async fn next_at(locator: &Locator, wait: Duration) -> Result<Option<Self>> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            if let Some(client) = Self::existing_at(locator, false).await? {
                return Ok(Some(client));
            }
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The runtime at `locator`, if one answers; `passive`: a client that
    /// never keeps an idle runtime running (the menu's look at the sessions).
    pub(crate) async fn existing_at(locator: &Locator, passive: bool) -> Result<Option<Self>> {
        match Self::connect_as(locator, passive).await {
            Ok(client) => Ok(Some(client)),
            Err(Failure::Absent | Failure::Restarting) => Ok(None),
            Err(Failure::Other(error)) => Err(error),
        }
    }

    /// The runtime that a restart is for: the one at `locator`, or the next one
    /// while another client restarts it (`true`). `None`: there is none.
    pub(crate) async fn to_restart(
        locator: &Locator,
        wait: Duration,
    ) -> Result<Option<(Self, bool)>> {
        use tokio::time::Instant;
        let since = Instant::now();
        let (mut next, mut left) = (false, None);
        loop {
            match Self::connect_as(locator, true).await {
                Ok(client) => return Ok(Some((client, next))),
                Err(Failure::Other(error)) => return Err(error),
                Err(Failure::Restarting) => next = true,
                Err(Failure::Absent) => {
                    // Its client writes this down once the old one is gone,
                    // then starts the next one.
                    let wrote = last_replacement(&locator.replaced);
                    next |= wrote.is_some_and(|(at_ms, _)| {
                        now_ms().saturating_sub(at_ms) < START_WAIT.as_millis() as u64
                    });
                    if crate::daemon::lock_is_held(&locator.lock) == Some(true) {
                        left = Some(Instant::now());
                    } else if !next && left.is_none_or(|at| at.elapsed() > RECORD_WAIT) {
                        return Ok(None);
                    }
                }
            }
            if since.elapsed() >= wait {
                return Ok(None);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub(crate) async fn connect_or_start_with(
        locator: &Locator,
        start: impl FnOnce() -> Result<()>,
        wait: Duration,
    ) -> Result<Self> {
        match Self::connect(locator).await {
            Ok(client) => return Ok(client),
            Err(Failure::Other(error)) => return Err(error),
            Err(Failure::Restarting) => {
                // Wait for it to go before starting this build's runtime.
                let deadline = tokio::time::Instant::now() + wait;
                while tokio::time::Instant::now() < deadline && dial(locator).await.is_ok() {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
            Err(Failure::Absent) => {}
        }
        // A runtime still exiting (its connection reset or refused) can
        // still hold `runtime.lock`: one started now would find it held and
        // exit at once. Wait for the lock first, or for an answer after all
        // (a runtime between taking its lock and listening).
        // One budget for this wait and the start's below.
        let deadline = tokio::time::Instant::now() + wait;
        while crate::daemon::lock_is_held(&locator.lock) == Some(true) {
            match Self::connect(locator).await {
                Ok(client) => return Ok(client),
                Err(Failure::Other(error)) => return Err(error),
                Err(_) if tokio::time::Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(_) => return Err(not_started(locator)),
            }
        }
        start()?;
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            match Self::connect(locator).await {
                Ok(client) => return Ok(client),
                Err(Failure::Other(error)) => return Err(error),
                Err(_) if tokio::time::Instant::now() < deadline => {}
                Err(_) => return Err(not_started(locator)),
            }
        }
    }

    /// A passive client of the runtime at `socket`.
    #[cfg(test)]
    pub async fn connect_passive_at(socket: &Path) -> Result<Self> {
        let stream = dial_at(socket).await?;
        match Self::greet(stream, true).await {
            Ok(client) => Ok(client),
            Err(Failure::Other(error)) => Err(error),
            Err(_) => bail!("the atem runtime at {} is restarting", socket.display()),
        }
    }

    /// Connects to the runtime at `socket` and greets it.
    #[cfg(test)]
    pub async fn connect_at(socket: &Path) -> Result<Self> {
        let stream = dial_at(socket)
            .await
            .with_context(|| format!("no atem runtime at {}", socket.display()))?;
        match Self::greet(stream, false).await {
            Ok(client) => Ok(client),
            Err(Failure::Other(error)) => Err(error),
            Err(_) => bail!("the atem runtime at {} is restarting", socket.display()),
        }
    }

    async fn connect(locator: &Locator) -> Result<Self, Failure> {
        Self::connect_as(locator, false).await
    }

    async fn connect_as(locator: &Locator, passive: bool) -> Result<Self, Failure> {
        match dial(locator).await {
            Ok(stream) => Self::greet(stream, passive).await,
            // Reset at the connect: queued on a dying runtime's socket.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) || gone(error.kind()) =>
            {
                Err(Failure::Absent)
            }
            Err(error) => Err(Failure::Other(anyhow!(error).context(format!(
                "could not reach the atem runtime at {}",
                locator.socket.display()
            )))),
        }
    }

    async fn greet(stream: UnixStream, passive: bool) -> Result<Self, Failure> {
        let (read, writer) = stream.into_split();
        let mut client = Self {
            reader: BufReader::new(read),
            writer,
            line: Vec::new(),
            welcome: Welcome {
                protocol: 0,
                build: String::new(),
                pid: 0,
                station: false,
                host_error: None,
                worker_protocol: 0,
                device_list: None,
            },
        };
        let hello = ClientMsg::Hello {
            protocol: PROTOCOL,
            build: crate::memory::cred_agent::build_id().to_string(),
            passive,
        };
        let reply = tokio::time::timeout(Duration::from_secs(10), async {
            client.send(&hello).await?;
            client.recv().await
        })
        .await
        .map_err(|_| Failure::Other(anyhow!("the atem runtime didn't answer")))?;
        match reply {
            Ok(Some(RuntimeMsg::Welcome {
                protocol,
                build,
                pid,
                station,
                host_error,
                worker_protocol,
                device_list,
            })) => {
                client.welcome = Welcome {
                    protocol,
                    build,
                    pid,
                    station,
                    host_error,
                    worker_protocol,
                    device_list,
                };
                Ok(client)
            }
            Ok(Some(RuntimeMsg::Error { text, .. })) if text.starts_with(RESTARTING) => {
                Err(Failure::Restarting)
            }
            Ok(Some(RuntimeMsg::Error { text, .. })) => Err(Failure::Other(anyhow!(text))),
            Ok(Some(other)) => Err(Failure::Other(anyhow!(
                "unexpected reply from the atem runtime: {other:?}"
            ))),
            // Closed without a word: it was going away.
            Ok(None) => Err(Failure::Absent),
            // Reset, or closed before the hello was written: it died with
            // the hello unread (a dying runtime's socket still takes a
            // connection until its last thread closes it), as absent as a
            // refused connect.
            Err(error) if went_away(&error) => Err(Failure::Absent),
            Err(error) => Err(Failure::Other(error)),
        }
    }

    pub async fn send(&mut self, message: &ClientMsg) -> Result<()> {
        self.writer
            .write_all(encode_client(message).as_bytes())
            .await
            .context("the atem runtime closed the connection")
    }

    /// The next message; `None` once the runtime closed the connection.
    /// `welcome` follows the link's and the device list's changes, which
    /// come at any time: a frontend starts from it.
    pub async fn recv(&mut self) -> Result<Option<RuntimeMsg>> {
        if !super::server::read_line(&mut self.reader, &mut self.line).await? {
            return Ok(None);
        }
        let text = std::str::from_utf8(&self.line).context("the runtime sent invalid text")?;
        let message = decode_runtime(text)
            .map_err(|error| anyhow!("the runtime sent an invalid message: {error}"))?;
        match &message {
            RuntimeMsg::Station { connected } => self.welcome.station = *connected,
            RuntimeMsg::DeviceList { status } => self.welcome.device_list = status.clone(),
            _ => {}
        }
        Ok(Some(message))
    }
}

/// The receiving half of a split client.
pub struct RuntimeReader {
    reader: BufReader<OwnedReadHalf>,
    line: Vec<u8>,
}

/// The sending half of a split client.
pub struct RuntimeWriter {
    writer: OwnedWriteHalf,
}

impl RuntimeClient {
    /// Halves that receive and send independently (a frontend reads on its
    /// own task: `recv` isn't cancel-safe).
    pub fn split(self) -> (RuntimeReader, RuntimeWriter) {
        (
            RuntimeReader {
                reader: self.reader,
                line: self.line,
            },
            RuntimeWriter {
                writer: self.writer,
            },
        )
    }
}

impl RuntimeReader {
    /// The next message; `None` once the runtime closed the connection.
    pub async fn recv(&mut self) -> Result<Option<RuntimeMsg>> {
        if !super::server::read_line(&mut self.reader, &mut self.line).await? {
            return Ok(None);
        }
        let text = std::str::from_utf8(&self.line).context("the runtime sent invalid text")?;
        decode_runtime(text)
            .map(Some)
            .map_err(|error| anyhow!("the runtime sent an invalid message: {error}"))
    }
}

impl RuntimeWriter {
    pub async fn send(&mut self, message: &ClientMsg) -> Result<()> {
        self.writer
            .write_all(encode_client(message).as_bytes())
            .await
            .context("the atem runtime closed the connection")
    }
}

/// Why no runtime answers after a start: one whose `runtime.lock` is still
/// held (by a runtime that neither answers nor exits) is named, as the
/// started one found it held and exited.
fn not_started(locator: &Locator) -> anyhow::Error {
    if crate::daemon::lock_is_held(&locator.lock) == Some(true) {
        let holder = crate::daemon::read_lock_pid(&locator.lock)
            .map_or_else(|| "another process".to_string(), |pid| format!("pid {pid}"));
        return anyhow!(
            "the atem runtime didn't start: {} is held by {holder}, which doesn't answer at {}; see {}",
            locator.lock.display(),
            locator.socket.display(),
            locator.log.display()
        );
    }
    anyhow!(
        "the atem runtime didn't start; see {}",
        locator.log.display()
    )
}

/// A connection the runtime's end dropped with our bytes unread
/// (`ECONNRESET`) or before we wrote (`EPIPE`): the runtime went away.
fn gone(kind: std::io::ErrorKind) -> bool {
    matches!(
        kind,
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
    )
}

/// [`gone`] anywhere in `error`'s chain.
pub(crate) fn went_away(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| gone(e.kind()))
    })
}

/// The recorded socket, else the derived one.
async fn dial(locator: &Locator) -> std::io::Result<UnixStream> {
    if let Some(recorded) = crate::daemon::recorded_socket(&locator.record)
        && recorded != locator.socket
        && let Ok(stream) = dial_at(&recorded).await
    {
        return Ok(stream);
    }
    dial_at(&locator.socket).await
}

/// Connects to `socket`, refusing a listener of another user.
async fn dial_at(socket: &Path) -> std::io::Result<UnixStream> {
    let stream = UnixStream::connect(socket).await?;
    let peer = stream.peer_cred()?.uid();
    let own = unsafe { libc::getuid() };
    if peer != own {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "the socket at {} is served by another user (uid {peer}); refusing to talk to it",
                socket.display()
            ),
        ));
    }
    Ok(stream)
}

// ── Replacing a runtime of another build ──

/// No second replacement within this long: two atem builds in use would
/// otherwise keep replacing each other's runtime.
pub const REPLACE_WINDOW: Duration = Duration::from_secs(60);
/// How long a client waits for the old runtime to go, and on macOS then for
/// launchd to collect its process.
const GONE_WAIT: Duration = Duration::from_secs(5);

/// The version part of a build id (`0.7.1+…` → `0.7.1`).
pub fn version_of(build: &str) -> &str {
    build.split('+').next().unwrap_or(build)
}

/// Why a runtime of another build is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kept {
    /// Its workers speak another worker protocol: this build couldn't adopt
    /// the sessions it lists.
    Incompatible {
        worker_protocol: u32,
        sessions: Vec<String>,
    },
    /// It was replaced less than `REPLACE_WINDOW` ago.
    Flapping { build: String },
    /// An Astation operation runs in it.
    Busy,
}

/// What `kept` means for the user, about the runtime of build `theirs`.
pub fn kept_message(kept: &Kept, theirs: &str, own: &str) -> String {
    let head = format!("Atem's runtime is build {theirs}, not this atem's {own}");
    match kept {
        Kept::Incompatible {
            worker_protocol,
            sessions,
        } => format!(
            "{head}; it is kept because this build can't adopt its sessions (worker protocol {worker_protocol}, this build speaks {}): {}. Stop them (`atem agent stop <id>`), then run `atem runtime restart`.",
            super::worker_protocol::WORKER_PROTOCOL,
            sessions.join(", ")
        ),
        Kept::Flapping { build } => format!(
            "{head}; it was replaced by build {build} less than a minute ago, so it is kept: two atem builds seem to be in use. Use one atem, or run `atem runtime restart`."
        ),
        Kept::Busy => format!(
            "{head}; it is kept while it is busy (an Astation operation runs, or a session is starting). Run `atem runtime restart` when that ends."
        ),
    }
}

/// The last replacement recorded in `path`: (Unix ms, the build it started).
fn last_replacement(path: &Path) -> Option<(u64, String)> {
    let value: serde_json::Value = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    Some((value["at_ms"].as_u64()?, value["to"].as_str()?.to_string()))
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub(crate) fn record_replacement(path: &Path, from: &str, to: &str) {
    let value = serde_json::json!({"at_ms": now_ms(), "from": from, "to": to});
    let _ = crate::daemon::write_private(path, value.to_string().as_bytes());
}

/// Whether `client`'s runtime can be replaced by build `own` now: `Err`
/// says why it is kept. `flap_guard`: refuse within `REPLACE_WINDOW` of
/// the last replacement (an explicit `atem runtime restart` skips it).
/// Whatever `runtime.toml` says: one mistake in it keeps no runtime.
async fn may_replace(
    client: &mut RuntimeClient,
    locator: &Locator,
    flap_guard: bool,
) -> Result<(), Kept> {
    let theirs = client.welcome.worker_protocol;
    if theirs != super::worker_protocol::WORKER_PROTOCOL {
        let sessions = super::commands::sessions(client)
            .await
            .unwrap_or_default()
            .into_iter()
            .filter(|s| s.state == "running")
            .map(|s| s.id)
            .collect();
        return Err(Kept::Incompatible {
            worker_protocol: theirs,
            sessions,
        });
    }
    if flap_guard
        && let Some((at_ms, build)) = last_replacement(&locator.replaced)
        && now_ms().saturating_sub(at_ms) < REPLACE_WINDOW.as_millis() as u64
    {
        return Err(Kept::Flapping { build });
    }
    Ok(())
}

/// Asks `client`'s runtime to exit for a restart, then waits for it to go.
async fn stop_for_restart(
    mut client: RuntimeClient,
    locator: &Locator,
) -> Result<Result<(), Kept>> {
    client.send(&ClientMsg::Restart).await?;
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match client.recv().await {
                Ok(Some(RuntimeMsg::Restarting)) | Ok(None) | Err(_) => return Ok(()),
                Ok(Some(RuntimeMsg::Error { text, op })) => {
                    if op.as_deref() == Some("restart") || op.is_none() {
                        return Err(text);
                    }
                }
                Ok(Some(_)) => {}
            }
        }
    })
    .await
    .map_err(|_| anyhow!("the atem runtime didn't answer the restart"))?;
    match reply {
        Ok(()) => {}
        Err(text) if text.starts_with(BUSY_RESTART) => return Ok(Err(Kept::Busy)),
        // Already on its way out (another client asked first): just wait for it.
        Err(text) if text == crate::runtime::server::RESTARTING_NOW => {}
        Err(text) => bail!("the atem runtime refused to restart: {text}"),
    }
    let old = client.welcome.pid;
    drop(client);
    let deadline = tokio::time::Instant::now() + GONE_WAIT;
    while !old_runtime_gone(locator, old).await {
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "the old atem runtime didn't exit; see {}",
                locator.log.display()
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // launchd ignores a start of a job whose process it hasn't collected;
    // after `GONE_WAIT` the start is tried anyway.
    if cfg!(target_os = "macos") {
        reaped(old, GONE_WAIT).await;
    }
    Ok(Ok(()))
}

/// Waits until process `pid` is gone, collected by its parent, or `limit`
/// is over. Whether it is gone.
async fn reaped(pid: u32, limit: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    // Signal 0 still reaches a process that ended and wasn't collected.
    while unsafe { libc::kill(pid as libc::pid_t, 0) } == 0 {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    true
}

/// Whether the runtime of pid `old` no longer serves `locator`: nothing
/// answers and nobody holds `runtime.lock`, or another runtime already does
/// (another client of this build replaced it first): the caller connects
/// to that one.
async fn old_runtime_gone(locator: &Locator, old: u32) -> bool {
    let held = crate::daemon::lock_is_held(&locator.lock) == Some(true);
    if held && crate::daemon::read_lock_pid(&locator.lock).is_some_and(|pid| pid != old) {
        return true;
    }
    if dial(locator).await.is_err() {
        return !held;
    }
    matches!(
        RuntimeClient::existing_at(locator, true).await,
        Ok(Some(client)) if client.welcome.pid != old
    )
}

/// Replaces a runtime of another build by this one, keeping its sessions.
///
/// When: every non-passive client (`connect_or_start`: `atem agent …`, the
/// menu's launches, `atem pair …`, `atem cred …`) whose build `own` differs
/// from the runtime's. Passive clients (`atem status`, `atem --version`, the
/// menu's background look) never replace.
///
/// How: `restart`, wait until the old one is gone, `start` this build,
/// which adopts the workers; `note` gets "Atem's runtime updated to <new>
/// (was <old>); sessions kept.". Only ever toward the client's own build.
///
/// It refuses, keeping the runtime and telling `note` why
/// (`kept_message`), when:
/// - its workers speak another worker protocol (this build couldn't adopt
///   them; the running sessions that block it are named);
/// - an Astation operation (pairing, verification, unlock) runs in it;
/// - it was replaced less than `REPLACE_WINDOW` ago (`runtime.replaced`):
///   two atem builds in use would otherwise keep replacing each other.
///
/// `atem runtime restart` (`restart_runtime`) applies it on request,
/// without the anti-flap guard.
pub(crate) async fn replace_other_build(
    mut client: RuntimeClient,
    locator: &Locator,
    own: &str,
    start: &impl Fn() -> Result<()>,
    wait: Duration,
    mut note: impl FnMut(String),
) -> Result<RuntimeClient> {
    let theirs = client.welcome.build.clone();
    if theirs == own {
        return Ok(client);
    }
    if let Err(kept) = may_replace(&mut client, locator, true).await {
        note(kept_message(&kept, &theirs, own));
        return Ok(client);
    }
    match stop_for_restart(client, locator).await? {
        Ok(()) => {}
        Err(kept) => {
            note(kept_message(&kept, &theirs, own));
            return RuntimeClient::connect_or_start_with(locator, start, wait).await;
        }
    }
    record_replacement(&locator.replaced, &theirs, own);
    let client = RuntimeClient::connect_or_start_with(locator, start, wait).await?;
    note(format!(
        "Atem's runtime updated to {} (was {theirs}); sessions kept.",
        client.welcome.build
    ));
    Ok(client)
}

/// `atem runtime restart`: the runtime `found` ([`RuntimeClient::to_restart`])
/// is restarted as this build (`start`); its sessions keep running and the new
/// one adopts them. One that another client just started as this build stays.
/// What to print, or why it couldn't.
pub(crate) async fn restart_runtime(
    found: Option<(RuntimeClient, bool)>,
    locator: &Locator,
    own: &str,
    start: &impl Fn() -> Result<()>,
    wait: Duration,
) -> Result<String> {
    let Some((mut client, next)) = found else {
        return Ok(
            "Atem's runtime isn't running; the next atem command that needs it starts this build."
                .into(),
        );
    };
    let theirs = client.welcome.build.clone();
    let mut was = String::new();
    if !next || theirs != own {
        if let Err(kept) = may_replace(&mut client, locator, false).await {
            bail!(kept_message(&kept, &theirs, own));
        }
        if let Err(kept) = stop_for_restart(client, locator).await? {
            bail!(kept_message(&kept, &theirs, own));
        }
        record_replacement(&locator.replaced, &theirs, own);
        client = RuntimeClient::connect_or_start_with(locator, start, wait).await?;
        was = format!(" (was {theirs})");
    }
    let sessions = super::commands::sessions(&mut client).await?;
    let running = sessions.iter().filter(|s| s.state == "running").count();
    Ok(format!(
        "Atem's runtime restarted as build {}{was}; sessions kept: {running} running.",
        client.welcome.build
    ))
}

/// What `atem runtime restart` prints when no runtime was running and
/// moving the service to this build started one (`service::follow`).
const STARTED_BY_SERVICE: &str =
    "Atem's runtime wasn't running; the Atem service now runs this build and started it.";

/// `atem runtime restart` for this user's runtime.
pub async fn restart() -> Result<()> {
    let locator = Locator::default_paths();
    let log = locator.log.clone();
    let start = move || start_by_service(&log, crate::service::Start::Restart);
    let own = crate::memory::cred_agent::build_id();
    // With nothing to restart, the service still moves to this build.
    let found = RuntimeClient::to_restart(&locator, START_WAIT).await?;
    if found.is_none() {
        let service = crate::service::find();
        match crate::service::follow(service.as_ref(), &crate::service::System) {
            // The service manager started one as it read the new file.
            Ok(true) => {
                say(STARTED_BY_SERVICE);
                return Ok(());
            }
            Ok(false) => {}
            Err(error) => {
                crate::diagnostics::warn(format!("Couldn't update the Atem service ({error})."))
            }
        }
    }
    say(&restart_runtime(found, &locator, own, &start, START_WAIT).await?);
    Ok(())
}

/// Prints `line`. Typed as a command from Astation, the restart ended the
/// runtime that read its output: that is no failure.
fn say(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout(), "{line}");
}

// ── A passive, synchronous look (`atem status`, `atem --version`) ──

/// What a passive look at the runtime found.
#[derive(Debug, Clone, PartialEq, Eq)]
// One short-lived value per look: boxing the welcome buys nothing.
#[allow(clippy::large_enum_variant)]
pub enum Look {
    NotRunning,
    /// Something answers but couldn't be asked (or didn't answer in time).
    Unreachable(String),
    Running {
        welcome: Welcome,
        status: RuntimeStatus,
        /// Which session this process is in; `None`: it didn't say in time.
        caller: Option<crate::runtime::session_group::Caller>,
    },
}

impl Look {
    /// The sessions it reported.
    pub fn sessions(&self) -> &[SessionSummary] {
        match self {
            Look::Running { status, .. } => &status.sessions,
            _ => &[],
        }
    }
}

/// How long a passive look may take.
pub const LOOK_TIMEOUT: Duration = Duration::from_millis(500);

/// Asks the runtime at `locator` for its status as a passive client: never
/// starts one, never keeps one running, never writes a file; within
/// `timeout` (blocking socket I/O).
pub fn look(locator: &Locator, timeout: Duration) -> Look {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream as StdStream;
    let deadline = std::time::Instant::now() + timeout;
    let connect = |socket: &Path| -> std::io::Result<StdStream> {
        let stream = StdStream::connect(socket)?;
        let peer = crate::daemon::peer_uid(&stream)?;
        if peer != unsafe { libc::getuid() } {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                format!(
                    "{} is served by another user (uid {peer})",
                    socket.display()
                ),
            ));
        }
        Ok(stream)
    };
    let recorded = crate::daemon::recorded_socket(&locator.record)
        .filter(|recorded| *recorded != locator.socket)
        .and_then(|recorded| connect(&recorded).ok());
    let stream = match recorded.map_or_else(|| connect(&locator.socket), Ok) {
        Ok(stream) => stream,
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) || gone(error.kind()) =>
        {
            return Look::NotRunning;
        }
        Err(error) => return Look::Unreachable(error.to_string()),
    };
    let mut reader = match stream.try_clone() {
        Ok(read) => BufReader::new(read),
        Err(error) => return Look::Unreachable(error.to_string()),
    };
    let mut writer = stream;
    /// What one read of the look got (one short-lived value per read:
    /// boxing the message buys nothing).
    #[allow(clippy::large_enum_variant)]
    enum Read {
        Message(RuntimeMsg),
        /// Closed, or reset (`gone`): the runtime went away.
        Gone,
    }
    let next = |reader: &mut BufReader<StdStream>| -> Result<Read, String> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err("it didn't answer in time".into());
        }
        // macOS refuses this (EINVAL) once the runtime has closed the
        // connection; the read below then returns at once.
        let _ = reader.get_ref().set_read_timeout(Some(left));
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => Ok(Read::Gone),
            Ok(_) => decode_runtime(&line)
                .map(Read::Message)
                .map_err(|e| e.to_string()),
            Err(error) if gone(error.kind()) => Ok(Read::Gone),
            Err(_) => Err("it didn't answer in time".into()),
        }
    };
    let _ = writer.set_write_timeout(Some(timeout));
    let hello = ClientMsg::Hello {
        protocol: PROTOCOL,
        build: crate::memory::cred_agent::build_id().to_string(),
        passive: true,
    };
    if let Err(error) = writer.write_all(encode_client(&hello).as_bytes()) {
        // A runtime that went away before the hello (`gone`) runs no more.
        return if gone(error.kind()) {
            Look::NotRunning
        } else {
            Look::Unreachable(error.to_string())
        };
    }
    let welcome = match next(&mut reader) {
        Ok(Read::Message(RuntimeMsg::Welcome {
            protocol,
            build,
            pid,
            station,
            host_error,
            worker_protocol,
            device_list,
        })) => Welcome {
            protocol,
            build,
            pid,
            station,
            host_error,
            worker_protocol,
            device_list,
        },
        Ok(Read::Message(RuntimeMsg::Error { text, .. })) => return Look::Unreachable(text),
        Ok(Read::Message(other)) => {
            return Look::Unreachable(format!("unexpected reply {}", other_op(&other)));
        }
        Ok(Read::Gone) => return Look::NotRunning,
        Err(error) => return Look::Unreachable(error),
    };
    if let Err(error) = writer.write_all(encode_client(&ClientMsg::Status).as_bytes()) {
        // Gone after its welcome: it runs no more.
        return if gone(error.kind()) {
            Look::NotRunning
        } else {
            Look::Unreachable(error.to_string())
        };
    }
    let status = loop {
        match next(&mut reader) {
            Ok(Read::Message(RuntimeMsg::Status { status })) => break status,
            Ok(Read::Message(RuntimeMsg::Error { text, .. })) => return Look::Unreachable(text),
            Ok(Read::Gone) => return Look::NotRunning,
            Ok(Read::Message(_)) => {}
            Err(error) => return Look::Unreachable(error),
        }
    };
    let mut caller = None;
    if writer
        .write_all(encode_client(&ClientMsg::Caller).as_bytes())
        .is_ok()
    {
        while let Ok(Read::Message(message)) = next(&mut reader) {
            match message {
                RuntimeMsg::Caller(answer) => {
                    caller = Some(answer);
                    break;
                }
                RuntimeMsg::Error { .. } => break,
                _ => {}
            }
        }
    }
    Look::Running {
        welcome,
        status,
        caller,
    }
}

fn other_op(message: &RuntimeMsg) -> String {
    serde_json::to_value(message)
        .ok()
        .and_then(|v| v["op"].as_str().map(str::to_string))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{reaped, went_away};
    use std::io::{Error, ErrorKind};
    use std::time::Duration;

    /// A restart on macOS waits for this: launchd ignores a start while it
    /// still counts the old process.
    #[tokio::test]
    async fn a_process_is_gone_once_its_parent_collected_it() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        // Ended or not, nobody has collected it yet.
        assert!(!reaped(pid, Duration::from_millis(100)).await);
        child.wait().unwrap();
        assert!(reaped(pid, Duration::from_millis(100)).await);
    }

    /// A runtime that welcomes a passive look and then dies with its
    /// `status` request unread resets the look (on macOS it only closes):
    /// no runtime answers.
    #[test]
    fn a_runtime_gone_after_its_welcome_is_not_running() {
        use super::super::protocol::{PROTOCOL, RuntimeMsg, encode_runtime};
        use super::{Locator, Look, look};
        use std::io::{BufRead, Write};
        use std::os::unix::io::AsRawFd;
        let dir = tempfile::Builder::new()
            .prefix("atem-look")
            .tempdir_in("/tmp")
            .unwrap();
        let locator = Locator::in_dir(dir.path());
        let listener = std::os::unix::net::UnixListener::bind(&locator.socket).unwrap();
        let runtime = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
            let mut hello = String::new();
            reader.read_line(&mut hello).unwrap();
            let welcome = RuntimeMsg::Welcome {
                protocol: PROTOCOL,
                build: "a build".into(),
                pid: 1,
                station: false,
                host_error: None,
                worker_protocol: 1,
                device_list: None,
            };
            (&stream)
                .write_all(encode_runtime(&welcome).as_bytes())
                .unwrap();
            // The `status` request is in, unread: closing now resets it.
            let mut poll = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            assert_eq!(unsafe { libc::poll(&mut poll, 1, 5_000) }, 1);
        });
        let seen = look(&locator, std::time::Duration::from_secs(5));
        runtime.join().unwrap();
        assert_eq!(seen, Look::NotRunning);
    }

    /// The link can come up between the welcome and a frontend's attach.
    #[tokio::test]
    async fn the_welcome_follows_what_changes_before_the_attach() {
        use super::super::protocol::{PROTOCOL, RuntimeMsg, encode_runtime};
        use tokio::io::AsyncWriteExt;
        let dir = tempfile::Builder::new()
            .prefix("atem-welcome")
            .tempdir_in("/tmp")
            .unwrap();
        let socket = dir.path().join("s");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let runtime = async {
            let (mut stream, _) = listener.accept().await.unwrap();
            for message in [
                RuntimeMsg::Welcome {
                    protocol: PROTOCOL,
                    build: "a build".into(),
                    pid: 1,
                    station: false,
                    host_error: None,
                    worker_protocol: 1,
                    device_list: None,
                },
                RuntimeMsg::Station { connected: true },
            ] {
                let line = encode_runtime(&message);
                stream.write_all(line.as_bytes()).await.unwrap();
            }
            stream
        };
        let (client, _stream) =
            tokio::join!(super::RuntimeClient::connect_passive_at(&socket), runtime);
        let mut client = client.unwrap();
        assert!(!client.welcome.station);
        client.recv().await.unwrap();
        assert!(client.welcome.station);
    }

    #[test]
    fn a_reset_or_a_broken_pipe_is_a_runtime_gone() {
        for kind in [ErrorKind::ConnectionReset, ErrorKind::BrokenPipe] {
            let error = anyhow::Error::from(Error::from(kind))
                .context("the atem runtime closed the connection");
            assert!(went_away(&error), "{kind:?}");
        }
        for kind in [
            ErrorKind::PermissionDenied,
            ErrorKind::InvalidData,
            ErrorKind::TimedOut,
        ] {
            assert!(
                !went_away(&anyhow::Error::from(Error::from(kind))),
                "{kind:?}"
            );
        }
        assert!(!went_away(&anyhow::anyhow!(
            "the runtime sent invalid text"
        )));
    }
}
