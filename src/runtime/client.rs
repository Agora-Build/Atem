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

/// How long a client waits for a runtime it started.
pub const START_WAIT: Duration = Duration::from_secs(5);

/// The runtime's `welcome`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Welcome {
    pub protocol: u32,
    pub build: String,
    pub pid: u32,
    /// The runtime's Astation link was up when it greeted.
    pub astation: bool,
    /// Why remote sessions are off in this runtime, if they are.
    pub host_error: Option<String>,
    /// The worker protocol its workers speak (`None`: from before the
    /// field, i.e. worker protocol 1).
    pub worker_protocol: Option<u32>,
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
    /// The config dir, whose `runtime.toml` must pass `atem runtime check`
    /// before the runtime is replaced.
    pub config: PathBuf,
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
            config: config_dir.to_path_buf(),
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
            config: dir.to_path_buf(),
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
/// files and settings plus variables explicitly approved in enabled launch
/// profiles, never the user's whole environment. Local sessions get their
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
    let config = super::host_work::Config::load(&crate::config::AtemConfig::config_dir())
        .unwrap_or_default();
    let approved: Vec<&str> = config
        .profiles
        .iter()
        .filter(|_| config.enabled)
        .flat_map(|p| p.env_names.iter().map(String::as_str))
        .collect();
    let envs = runtime_env_from(std::env::vars_os(), &approved);
    crate::daemon::spawn_detached_clean(&exe, "runtime", &home, log, &envs)
        .context("could not start the atem runtime")?;
    Ok(())
}

/// Starts the runtime through its installed service (`restart`: after one
/// was stopped to be replaced), else detached, as when the service manager
/// refuses.
fn start_by_service(log: &Path, restart: bool) -> Result<()> {
    let service = crate::service::find();
    match crate::service::start(service.as_ref(), &crate::service::System, restart) {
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
    /// The running runtime, else a new one started detached (waits up to 5 s).
    /// A runtime of another atem build is replaced by this build first
    /// (`replace_other_build`); what happened is one warning line.
    pub async fn connect_or_start() -> Result<Self> {
        let locator = Locator::default_paths();
        let log = locator.log.clone();
        let start = || start_by_service(&log, false);
        let client = Self::connect_or_start_with(&locator, start, START_WAIT).await?;
        let own = crate::memory::cred_agent::build_id();
        let restart = || start_by_service(&log, true);
        replace_other_build(client, &locator, own, &restart, START_WAIT, |line| {
            crate::diagnostics::warn(line)
        })
        .await
    }

    /// The runtime already running, for commands an agent runs inside it
    /// (`atem message …`, `atem agent tag …`): never starts one and never
    /// replaces a runtime of another build, which would restart it in the
    /// middle of the agent's own task. Another build of the same protocol is
    /// used as it is.
    pub async fn connect_existing() -> Result<Self> {
        Self::connect_existing_at(&Locator::default_paths()).await
    }

    /// [`RuntimeClient::connect_existing`] for the owner's own commands
    /// (`atem task …`): `absent` says why none answering is an error.
    pub async fn connect_existing_with(absent: &str) -> Result<Self> {
        Self::connect_existing_as(&Locator::default_paths(), absent).await
    }

    pub(crate) async fn connect_existing_at(locator: &Locator) -> Result<Self> {
        Self::connect_existing_as(locator, "no Atem runtime is running; agents run inside one")
            .await
    }

    async fn connect_existing_as(locator: &Locator, absent: &str) -> Result<Self> {
        match Self::connect(locator).await {
            Ok(client) if client.welcome.protocol != PROTOCOL => bail!(
                "the Atem runtime speaks protocol {}, this atem speaks protocol {PROTOCOL}; use the atem that started the runtime",
                client.welcome.protocol
            ),
            Ok(client) => Ok(client),
            Err(Failure::Absent) => bail!("{absent}"),
            Err(Failure::Restarting) => {
                bail!("the Atem runtime is restarting; try again in a moment")
            }
            Err(Failure::Other(error)) => Err(error),
        }
    }

    /// A frontend's way back after its runtime restarted: the next runtime
    /// (started by the client that asked for the restart; this build's when
    /// none comes up), never replacing it.
    pub async fn reconnect() -> Result<Self> {
        let locator = Locator::default_paths();
        let log = locator.log.clone();
        Self::connect_or_start_with(&locator, &move || start_by_service(&log, false), START_WAIT)
            .await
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
                astation: false,
                host_error: None,
                worker_protocol: None,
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
                astation,
                host_error,
                worker_protocol,
                device_list,
            })) => {
                client.welcome = Welcome {
                    protocol,
                    build,
                    pid,
                    astation,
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
fn went_away(error: &anyhow::Error) -> bool {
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
/// How long a client waits for the old runtime to go.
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
    /// It doesn't know `restart` and its process can't be confirmed for a
    /// signal.
    Unconfirmed,
    /// `runtime.toml` doesn't pass `atem runtime check` as this build reads
    /// it: the new runtime would start without hosting.
    HostConfig { problem: String },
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
        Kept::Unconfirmed => format!(
            "{head} and can't be restarted from here. Stop it (`atem agent list` shows its pid), then retry; its sessions keep running."
        ),
        Kept::HostConfig { problem } => {
            let fix =
                "Fix it (`atem runtime check` shows the problem), then run `atem runtime restart`.";
            if theirs == own {
                format!("Atem's runtime wasn't restarted: runtime.toml: {problem}. {fix}")
            } else {
                format!(
                    "{head}; it is kept because runtime.toml doesn't pass this build's check: {problem}. {fix}"
                )
            }
        }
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

fn record_replacement(path: &Path, from: &str, to: &str) {
    let value = serde_json::json!({"at_ms": now_ms(), "from": from, "to": to});
    let _ = crate::daemon::write_private(path, value.to_string().as_bytes());
}

/// Whether `client`'s runtime can be replaced by build `own` now: `Err`
/// says why it is kept. `flap_guard`: refuse within `REPLACE_WINDOW` of
/// the last replacement (an explicit `atem runtime restart` skips it).
/// `runtime.toml` must pass `atem runtime check` either way.
async fn may_replace(
    client: &mut RuntimeClient,
    locator: &Locator,
    flap_guard: bool,
) -> Result<(), Kept> {
    let theirs = client.welcome.worker_protocol.unwrap_or(1);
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
    if let Err(problem) = super::host_work::validate(&locator.config) {
        return Err(Kept::HostConfig {
            problem: format!("{problem:#}"),
        });
    }
    Ok(())
}

/// Asks `client`'s runtime to exit for a restart (an older runtime that
/// doesn't know `restart` gets SIGTERM, only when `runtime.lock` names its
/// pid and that pid is confirmed as this user's `atem runtime`), then waits
/// for it to go.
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
        Err(_) => {
            // A runtime from before `restart`: a confirmed SIGTERM ends it
            // as cleanly (workers survive; the journal is closed).
            let pid = client.welcome.pid;
            if crate::daemon::read_lock_pid(&locator.lock) != Some(pid)
                || !crate::daemon::confirmed_atem_pid(pid, "runtime")
            {
                return Ok(Err(Kept::Unconfirmed));
            }
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
        }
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
    Ok(Ok(()))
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
/// How: `restart` (a runtime from before it gets SIGTERM, only when
/// `runtime.lock` names its pid and that pid is confirmed as this user's
/// `atem runtime`), wait until the old one is gone, `start` this build,
/// which adopts the workers; `note` gets "Atem's runtime updated to <new>
/// (was <old>); sessions kept.". Only ever toward the client's own build.
///
/// It refuses, keeping the runtime and telling `note` why
/// (`kept_message`), when:
/// - its workers speak another worker protocol (this build couldn't adopt
///   them; the running sessions that block it are named);
/// - an Astation operation (pairing, verification, unlock) runs in it;
/// - it was replaced less than `REPLACE_WINDOW` ago (`runtime.replaced`):
///   two atem builds in use would otherwise keep replacing each other;
/// - `runtime.toml` doesn't pass `atem runtime check` as this build reads
///   it (`host_work::validate`): the new runtime would start without hosting.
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

/// `atem runtime restart`: the running runtime is restarted as this build
/// (`start`); its sessions keep running and the new one adopts them. What
/// to print, or why it couldn't.
pub(crate) async fn restart_runtime(
    locator: &Locator,
    own: &str,
    start: &impl Fn() -> Result<()>,
    wait: Duration,
) -> Result<String> {
    let Some(mut client) = RuntimeClient::existing_at(locator, true).await? else {
        return Ok(
            "Atem's runtime isn't running; the next atem command that needs it starts this build."
                .into(),
        );
    };
    let theirs = client.welcome.build.clone();
    if let Err(kept) = may_replace(&mut client, locator, false).await {
        bail!(kept_message(&kept, &theirs, own));
    }
    if let Err(kept) = stop_for_restart(client, locator).await? {
        bail!(kept_message(&kept, &theirs, own));
    }
    record_replacement(&locator.replaced, &theirs, own);
    let mut client = RuntimeClient::connect_or_start_with(locator, start, wait).await?;
    let sessions = super::commands::sessions(&mut client).await?;
    let running = sessions.iter().filter(|s| s.state == "running").count();
    Ok(format!(
        "Atem's runtime restarted as build {} (was {theirs}); sessions kept: {running} running.",
        client.welcome.build
    ))
}

/// `atem runtime start`: initialize the disabled configuration if missing,
/// then start or reuse this profile's runtime without replacing another build.
pub async fn start() -> Result<()> {
    let dir = crate::config::AtemConfig::config_dir();
    let created = super::host_work::ensure_config(&dir)?;
    let config = super::host_work::Config::load(&dir)?;
    let locator = Locator::default_paths();
    let existing = RuntimeClient::existing_at(&locator, true).await?;
    let was_running = existing.is_some();
    let client = match existing {
        Some(client) => client,
        None => {
            let log = locator.log.clone();
            RuntimeClient::connect_or_start_with(&locator, move || start_runtime(&log), START_WAIT)
                .await?
        }
    };
    println!(
        "Atem's runtime is {} (pid {}, protocol {}, build {}).",
        if was_running {
            "already running"
        } else {
            "running"
        },
        client.welcome.pid,
        client.welcome.protocol,
        client.welcome.build
    );
    if created {
        println!(
            "Created {} (hosting disabled).",
            dir.join(super::host_work::CONFIG_FILE).display()
        );
    }
    println!(
        "Remote launch and notification configuration: {} ({}).",
        if config.enabled {
            "enabled"
        } else {
            "disabled"
        },
        dir.join(super::host_work::CONFIG_FILE).display()
    );
    if !config.enabled {
        println!(
            "The on-demand idle timeout still applies. Configure profiles/routes, then run `atem runtime check`."
        );
    }
    if let Some(error) = &client.welcome.host_error {
        println!("{error}");
    }
    if client.welcome.build != crate::memory::cred_agent::build_id() {
        println!("Another build is running; use `atem runtime restart` to switch builds.");
    }
    println!("Runtime log: {}", locator.log.display());
    Ok(())
}

/// `atem runtime restart` for this user's runtime.
pub async fn restart() -> Result<()> {
    let locator = Locator::default_paths();
    let log = locator.log.clone();
    let start = move || start_by_service(&log, true);
    let own = crate::memory::cred_agent::build_id();
    // With nothing to restart, the service still moves to this build.
    if RuntimeClient::existing_at(&locator, true).await?.is_none() {
        let service = crate::service::find();
        if let Err(error) = crate::service::follow(service.as_ref(), &crate::service::System) {
            crate::diagnostics::warn(format!("Couldn't update the Atem service ({error})."));
        }
    }
    println!(
        "{}",
        restart_runtime(&locator, own, &start, START_WAIT).await?
    );
    Ok(())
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
        /// `None`: a runtime from before `status`.
        status: Option<RuntimeStatus>,
    },
}

impl Look {
    /// The sessions it reported.
    pub fn sessions(&self) -> &[SessionSummary] {
        match self {
            Look::Running {
                status: Some(status),
                ..
            } => &status.sessions,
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
        /// Closed without a word.
        Closed,
        /// Reset (`gone`): the runtime went away with our bytes unread.
        Gone,
    }
    let next = |reader: &mut BufReader<StdStream>| -> Result<Read, String> {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return Err("it didn't answer in time".into());
        }
        reader
            .get_ref()
            .set_read_timeout(Some(left))
            .map_err(|e| e.to_string())?;
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => Ok(Read::Closed),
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
            astation,
            host_error,
            worker_protocol,
            device_list,
        })) => Welcome {
            protocol,
            build,
            pid,
            astation,
            host_error,
            worker_protocol,
            device_list,
        },
        Ok(Read::Message(RuntimeMsg::Error { text, .. })) => return Look::Unreachable(text),
        Ok(Read::Message(other)) => {
            return Look::Unreachable(format!("unexpected reply {}", other_op(&other)));
        }
        // Closed without a word, or reset: it was going away.
        Ok(Read::Closed | Read::Gone) => return Look::NotRunning,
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
    loop {
        match next(&mut reader) {
            Ok(Read::Message(RuntimeMsg::Status { status })) => {
                return Look::Running {
                    welcome,
                    status: Some(status),
                };
            }
            // A runtime from before `status` refuses the unknown op.
            Ok(Read::Message(RuntimeMsg::Error { .. }) | Read::Closed) => {
                return Look::Running {
                    welcome,
                    status: None,
                };
            }
            // Reset after its welcome: it went away while we looked, no
            // runtime of an older build.
            Ok(Read::Gone) => return Look::NotRunning,
            Ok(Read::Message(_)) => {}
            Err(error) => return Look::Unreachable(error),
        }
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
    use super::went_away;
    use std::io::{Error, ErrorKind};

    /// A runtime that welcomes a passive look and then dies with its
    /// `status` request unread resets the look: no runtime answers, not "a
    /// runtime from before `status`" (cleanup review, minor 4).
    // Linux only: a macOS AF_UNIX peer closing with unread data gives EOF,
    // not a reset, so there a dying runtime reads as one from before `status`.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_runtime_reset_after_its_welcome_is_not_running() {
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
                astation: false,
                host_error: None,
                worker_protocol: None,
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
        let what = match seen {
            Look::NotRunning => "not running",
            Look::Unreachable(_) => "unreachable",
            Look::Running { status: None, .. } => "running, from before status",
            Look::Running { .. } => "running",
        };
        assert_eq!(what, "not running");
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
