//! `atem worker --state <dir> --session <id>` (hidden): owns one agent
//! session — the agent process in its PTY, the canonical screen, the chat
//! adapter (Claude's, or Codex's when Atem's Codex hooks are on) and the
//! output stream — and outlives the broker that started
//! it. It serves one broker connection at a time on its socket
//! (`<runtime dir>/atem/workers/<session_id>.sock`, 0600, directory 0700,
//! same-user peers); when that broker goes away the agent keeps running and a
//! new broker can adopt the worker (`adopt.rs`).
//!
//! The broker is the only writer authority: every `write`/`paste` carries the
//! input epoch it was granted under, and the worker drops one whose epoch is
//! older than its current epoch — checked again at the PTY's write boundary,
//! so bytes queued before a `set_input_epoch` are dropped too.
//!
//! The agent normally dies with its worker: the worker holds the PTY master,
//! and its close hangs the agent up (SIGHUP). An agent that survives its
//! worker anyway can't be driven by anyone; adoption reports that session
//! `recovery_required` (the record names the agent's pid and start time).
//!
//! Files (the broker's state dir): `<state>/workers/<sid>.spec.json` (the
//! broker's request, removed once read), `<sid>.json` (the worker record),
//! `<sid>.lock` (one worker per session), `<sid>.log` (its output),
//! `<sid>.mcp` (Claude Code's MCP servers, while it runs) and `<sid>.tags`
//! and `<sid>.pause` (the broker's: the framing tags of the prompts it
//! pasted, and the terminal pauses of their turns).

use super::adopt::process_start_time;
use super::mcp_servers::Servers;
use super::session_model::SignInWatch;
use super::typed::Typed;
use super::worker_approvals::{Approvals, Event as ApprovalEvent};
use super::worker_aside::{self, Aside, Do, Input, Seen};
use super::worker_codex_asks::Asks;
use super::worker_command::{CLEAR_KEYS, Close, Commands, Looked};
use super::worker_protocol::{
    APPROVAL_HANDED, APPROVAL_IN_DIALOG, Activity, AsideStep, BrokerMsg, Draft, Held, MAX_LINE,
    MAX_OUTPUT, WorkerMsg, WorkerRecord, WorkerSpec, b64, decode_broker, encode_worker,
    write_bytes,
};
use super::worker_shell::{self, InBox};
use crate::chat::adapter::{AgentAdapter, AgentEvent, Capabilities, LogItem, Outcome};
use crate::chat::approvals::Agent;
use crate::chat::session::{COMMAND_ID, ChatSession, State};
use crate::pty_session::{FencedOutcome, PtyEvent, PtyHandle, PtyInput, SpawnSpec};
use crate::session::{Provider, SessionId};
use crate::session_protocol::host::{
    DETAIL_AGENT_BUSY, DETAIL_COMMAND_NOT_TAKEN, DETAIL_ENDS_IN_BACKSLASH, DETAIL_MENU_NOT_CLOSED,
    DETAIL_MENU_OPEN, DETAIL_UNKNOWN_COMMAND, DETAIL_UNSENT_INPUT,
};
use crate::terminal_share::SharedTerminal;
use anyhow::{Context, Result, anyhow, bail};
use atem_client::commands::is_chat_command;
use std::ffi::OsString;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::mpsc;

/// Unsent output to the broker before the worker stops sending it and sends
/// a fresh `screen` once the broker caught up.
pub const OUTPUT_BACKLOG: usize = 1024 * 1024;
/// How long a new connection has to send `start` before the first broker
/// is awaited on the next one.
const HANDSHAKE: Duration = Duration::from_secs(2);
/// The refusal a second broker gets while one is connected.
pub const ANOTHER_BROKER: &str = "another broker is connected to this worker";
/// How often the chat adapter is read.
const CHAT_POLL: Duration = Duration::from_millis(200);
/// How often a Send Anyway is looked at while the agent draws nothing.
const ASIDE_POLL: Duration = Duration::from_millis(20);
/// Input after the one that released a waiting hook (which is consumed) is
/// consumed too while the released hooks still run, at most this long (they
/// notice within ~100 ms): the user saw only Codex's hook wait, never its
/// dialog, so those keys must not answer it.
const CONSUME_INPUT: Duration = Duration::from_millis(500);

/// `<state>/workers`.
pub fn workers_dir(state: &Path) -> PathBuf {
    state.join("workers")
}

pub fn spec_path(state: &Path, session_id: &str) -> PathBuf {
    workers_dir(state).join(format!("{session_id}.spec.json"))
}

pub fn record_path(state: &Path, session_id: &str) -> PathBuf {
    workers_dir(state).join(format!("{session_id}.json"))
}

pub fn lock_path(state: &Path, session_id: &str) -> PathBuf {
    workers_dir(state).join(format!("{session_id}.lock"))
}

pub fn log_path(state: &Path, session_id: &str) -> PathBuf {
    workers_dir(state).join(format!("{session_id}.log"))
}

/// The framing tags of the prompts pasted into the session
/// (`prompt_tags`).
pub fn tags_path(state: &Path, session_id: &str) -> PathBuf {
    workers_dir(state).join(format!("{session_id}.tags"))
}

/// The terminal pauses of the session's framed prompts (`prompt_tags`).
pub fn pause_path(state: &Path, session_id: &str) -> PathBuf {
    workers_dir(state).join(format!("{session_id}.pause"))
}

/// Where a Claude Code session is told of its MCP servers
/// (`mcp_servers::Servers`), while its agent runs.
fn mcp_path(state: &Path, session_id: &str) -> PathBuf {
    workers_dir(state).join(format!("{session_id}.mcp"))
}

/// Removes a released worker's lock, log, prompt tags, terminal pauses and
/// MCP servers (its record is gone).
pub fn remove_leftovers(state: &Path, session_id: &str) {
    let _ = std::fs::remove_file(lock_path(state, session_id));
    let _ = std::fs::remove_file(log_path(state, session_id));
    let _ = std::fs::remove_file(tags_path(state, session_id));
    let _ = std::fs::remove_file(pause_path(state, session_id));
    let _ = std::fs::remove_file(mcp_path(state, session_id));
}

/// Where worker sockets live: `$XDG_RUNTIME_DIR/atem/workers` when the
/// runtime dir is an absolute, safe directory, else `<state>/workers`.
/// Session logs: `logs/` next to the state dir (`<config>/logs`).
pub fn logs_dir(state: &Path) -> PathBuf {
    state
        .parent()
        .map(|config| config.join("logs"))
        .unwrap_or_default()
}

pub fn socket_dir(state: &Path, runtime_dir: Option<OsString>) -> PathBuf {
    let uid = unsafe { libc::getuid() };
    runtime_dir
        .filter(|dir| {
            !dir.is_empty()
                && Path::new(dir).is_absolute()
                && crate::daemon::check_parent_dir(Path::new(dir), uid).is_ok()
        })
        .map(|dir| PathBuf::from(dir).join("atem").join("workers"))
        .unwrap_or_else(|| workers_dir(state))
}

/// A private directory (0700, this user's, never a symlink), created if missing.
pub fn private_dir(dir: &Path) -> std::io::Result<()> {
    let uid = unsafe { libc::getuid() };
    match std::fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(std::io::Error::other(format!(
                    "{} is not a directory (a symlink is refused)",
                    dir.display()
                )));
            }
            if meta.uid() != uid {
                return Err(std::io::Error::other(format!(
                    "{} is owned by another user",
                    dir.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::DirBuilder::new().mode(0o700).create(dir)?;
        }
        Err(error) => return Err(error),
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Reads a small private JSON file: a regular file of this user, never
/// through a symlink.
pub(super) fn read_private(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != unsafe { libc::getuid() } {
        return Err(std::io::Error::other(format!(
            "{} is not this user's regular file",
            path.display()
        )));
    }
    let mut bytes = Vec::new();
    file.take(1024 * 1024).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Replaces `path` with `bytes` (0600) through a temporary file, fsync and rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let result = (|| {
        let _ = std::fs::remove_file(&tmp);
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)?;
        if let Some(dir) = path.parent()
            && let Ok(dir) = std::fs::File::open(dir)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

pub fn write_spec(state: &Path, spec: &WorkerSpec) -> std::io::Result<()> {
    private_dir(&workers_dir(state))?;
    let bytes = serde_json::to_vec(spec).map_err(std::io::Error::other)?;
    write_atomic(&spec_path(state, &spec.session_id), &bytes)
}

pub fn read_spec(state: &Path, session_id: &str) -> Result<WorkerSpec> {
    let path = spec_path(state, session_id);
    let bytes = read_private(&path).with_context(|| format!("reading {}", path.display()))?;
    let spec: WorkerSpec = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not a worker spec", path.display()))?;
    if spec.session_id != session_id {
        bail!("{} names another session", path.display());
    }
    Ok(spec)
}

pub fn write_record(state: &Path, record: &WorkerRecord) -> std::io::Result<()> {
    private_dir(&workers_dir(state))?;
    let bytes = serde_json::to_vec(record).map_err(std::io::Error::other)?;
    write_atomic(&record_path(state, &record.session_id), &bytes)
}

pub fn read_record(path: &Path) -> Result<WorkerRecord> {
    let bytes = read_private(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not a worker record", path.display()))
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// The session's chat adapter. Each owns its session directory (removed
/// when it is dropped), which the approvals watch too.
enum ChatAdapter {
    Claude(Box<crate::chat::claude::ClaudeAdapter>),
    Codex(Box<crate::chat::codex::adapter::CodexAdapter>),
}

impl ChatAdapter {
    fn get(&mut self) -> &mut dyn AgentAdapter {
        match self {
            ChatAdapter::Claude(a) => a.as_mut(),
            ChatAdapter::Codex(a) => a.as_mut(),
        }
    }
}

/// What `agent_command` starts.
struct Launch {
    binary: String,
    args: Vec<String>,
    adapter: Option<ChatAdapter>,
    /// The session directory the approval hook writes to, and for which agent.
    approvals: Option<(PathBuf, Agent)>,
    /// Told to the session's frontends once the broker is connected.
    notice: Option<String>,
}

/// The Codex home of a launch: `CODEX_HOME` in the launch environment
/// (else the worker's own), else `$HOME/.codex`.
fn launch_codex_home(env: Option<&[(OsString, OsString)]>) -> PathBuf {
    let var = |name: &str| -> Option<OsString> {
        match env {
            Some(vars) => vars.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone()),
            #[cfg(not(test))]
            None => std::env::var_os(name),
            // Tests never fall back to the real profile.
            #[cfg(test)]
            None => None,
        }
        .filter(|v| !v.is_empty())
    };
    if let Some(home) = var("CODEX_HOME") {
        return PathBuf::from(home);
    }
    match var("HOME") {
        Some(home) => PathBuf::from(home).join(".codex"),
        #[cfg(not(test))]
        None => crate::chat::codex::codex_home(),
        #[cfg(test)]
        None => PathBuf::from("/nonexistent/codex-home"),
    }
}

/// Claude Code's flags for a clone whose own agent configuration stays out
/// (Claude Code 2.1.302's `--help`): `--setting-sources user` loads the
/// user's settings only, not the project's or the local ones (their hooks
/// and permissions with them); `--strict-mcp-config` takes MCP servers
/// only from `--mcp-config`, by which it gets the account's
/// (`mcp_servers`), so neither the repo's `.mcp.json` nor any other source
/// starts one. Atem's own hooks still load: they come with `--settings`,
/// which no setting source governs.
pub const NO_REPO_CONFIG_CLAUDE: [&str; 3] = ["--setting-sources", "user", "--strict-mcp-config"];

/// The binary, arguments and chat adapter for `spec`, exactly as the App
/// launches a session: `CLAUDE_CLI_*`/`CODEX_CLI_*` from the launch
/// environment (else the worker's own), the spec's arguments after them,
/// and for Claude its chat hooks first (approvals included unless
/// `claude_approvals` is off; `files`, the session's folder of files sent
/// beside its prompts, is Claude's to read). With Atem's Codex hooks on (`script`), a
/// Codex session gets the Codex chat adapter and its session directory
/// (`approvals/` for the PermissionRequest hook, `events/` for the other
/// events) for the hooks in `~/.codex/hooks.json` (`chat::codex`), whose
/// stable script `script` is refreshed here. With the spec's
/// `no_repo_config` (a clone Atem made of a repo whose agent configuration
/// stays out, designs/agent-workspaces.md §5), Claude Code loads only the
/// user's settings and none of the MCP servers named in files
/// ([`NO_REPO_CONFIG_CLAUDE`]); Codex is refused (its CLI has no flag that
/// keeps a project's configuration out: owner decision 2026-12-12). A Codex `credentials` session gets
/// `proxy_args` last (`--no-daemon` and its model provider through the key
/// proxy, [`crate::codex_client::proxy_provider_args`]), and none starts
/// without them.
fn agent_command(
    spec: &WorkerSpec,
    env: Option<&[(OsString, OsString)]>,
    chat_root: &Path,
    files: Option<&Path>,
    claude_approvals: bool,
    script: Option<&Path>,
    proxy_args: Option<&[String]>,
) -> Result<Launch> {
    let provider = Provider::from_alias(&spec.provider)
        .ok_or_else(|| anyhow!("unknown provider {:?}", spec.provider))?;
    Ok(match provider {
        Provider::Claude => {
            let client = env
                .map(crate::claude_client::ClaudeClient::from_env)
                .unwrap_or_else(crate::claude_client::ClaudeClient::new);
            let launch_args = [client.launch_args(), &spec.args[..]].concat();
            let (adapter, chat_args) = match crate::chat::claude::prepare_chat(
                chat_root,
                &launch_args,
                claude_approvals,
                files,
            ) {
                Ok((adapter, args)) => (Some(adapter), args),
                Err(error) => {
                    eprintln!("atem worker: chat is off for Claude: {error}");
                    (None, Vec::new())
                }
            };
            let approvals = adapter
                .as_ref()
                .filter(|_| claude_approvals)
                .and_then(|a| a.dir())
                .map(|d| (d.to_path_buf(), Agent::Claude));
            let repo_config: Vec<String> = if spec.no_repo_config {
                NO_REPO_CONFIG_CLAUDE.map(str::to_string).to_vec()
            } else {
                Vec::new()
            };
            Launch {
                binary: client.binary().to_string(),
                args: [chat_args, repo_config, launch_args].concat(),
                adapter: adapter.map(|a| ChatAdapter::Claude(Box::new(a))),
                approvals,
                notice: None,
            }
        }
        // The last word at the spawn: Codex has no flag that keeps a
        // project's configuration out (owner decision 2026-12-12).
        Provider::Codex if spec.no_repo_config => {
            bail!("{}", super::workspace_launch::CODEX_REPO_CONFIG_OFF)
        }
        Provider::Codex => {
            if spec.credentials && proxy_args.is_none() {
                bail!("a credentials launch of Codex without its key proxy's provider");
            }
            let client = env
                .map(crate::codex_client::CodexClient::from_env)
                .unwrap_or_else(crate::codex_client::CodexClient::new);
            let launch_args = [client.launch_args(), &spec.args[..]].concat();
            let codex_home = launch_codex_home(env);
            let mut notice = None;
            let adapter = script.and_then(|script| {
                if let Err(error) = crate::chat::approvals::install_script(script) {
                    eprintln!("atem worker: could not write {}: {error}", script.display());
                }
                // `[codex] hooks = true` (consent given): the idempotent merge,
                // so a session launched from the menu gets every hook too.
                // Never asks; a failure is a notice and Codex starts anyway.
                if let Err(error) = crate::chat::codex::install(&codex_home, script) {
                    let text = format!(
                        "Atem's Codex hooks could not be merged into {}: {error:#}",
                        codex_home.join("hooks.json").display()
                    );
                    eprintln!("atem worker: {text}");
                    notice = Some(text);
                }
                match crate::chat::codex::adapter::prepare_chat(
                    chat_root,
                    codex_home.clone(),
                    &launch_args,
                ) {
                    Ok((adapter, _)) => Some(adapter),
                    Err(error) => {
                        eprintln!("atem worker: Codex hooks are off: {error}");
                        None
                    }
                }
            });
            let approvals = adapter
                .as_ref()
                .and_then(|a| a.dir())
                .map(|d| (d.to_path_buf(), Agent::Codex));
            // Its questions come to the apps, so Codex may ask them outside Plan
            // mode too. First, so that the person's own arguments win.
            let asks: &[&str] = match &adapter {
                Some(_) => &crate::chat::codex::questions::MAY_ASK,
                None => &[],
            };
            let asks: Vec<String> = asks.iter().map(|arg| arg.to_string()).collect();
            Launch {
                binary: client.binary().to_string(),
                // Atem's model provider last: a later `-c` wins.
                args: [asks, launch_args, proxy_args.unwrap_or_default().to_vec()].concat(),
                adapter: adapter.map(|a| ChatAdapter::Codex(Box::new(a))),
                approvals,
                notice,
            }
        }
    })
}

/// The agent's environment: never an outer session's `ATEM_APPROVAL_DIR`;
/// a Codex session's own (`dir`), which its stable hook command reads.
/// Claude's hook command names its directory itself.
fn approval_env(
    env: Option<Vec<(OsString, OsString)>>,
    dir: Option<&Path>,
) -> Option<Vec<(OsString, OsString)>> {
    let name = OsString::from(crate::chat::approvals::ENV);
    if env.is_none() && dir.is_none() && std::env::var_os(&name).is_none() {
        return None;
    }
    let mut vars = env.unwrap_or_else(|| std::env::vars_os().collect());
    vars.retain(|(k, _)| *k != name);
    if let Some(dir) = dir {
        vars.push((name, dir.as_os_str().to_owned()));
    }
    Some(vars)
}

/// How a worker runs; `run_worker` fills it for the real process, tests run
/// `serve` in-process with their own.
pub struct WorkerOptions {
    pub state: PathBuf,
    /// The worker's pid and OS start time (recorded, sent in `hello`).
    pub pid: u32,
    pub start_time: u64,
    /// Root of the chat session directories (Claude's and Codex's).
    pub chat_root: PathBuf,
    /// Where session logs go (`<logs>/<session_id>/`).
    pub logs: PathBuf,
    /// Peers must run as this user.
    pub uid: u32,
    /// How long to wait for the broker that started the worker.
    pub first_connect: Duration,
    /// After the agent exited with no broker to tell, how long to wait for one.
    pub linger: Duration,
    /// Claude sessions register the approval hook (`[claude] approvals_hook`,
    /// default on).
    pub claude_approvals: bool,
    /// The stable hook script Codex's hooks.json names, when Atem's Codex
    /// hooks are on (`[codex] hooks = true`).
    pub approval_script: Option<PathBuf>,
    /// This program, by which an agent starts an MCP server's
    /// (`atem mcp-server`).
    pub atem: PathBuf,
    /// A `credentials` session's windows and how the worker asks the cred
    /// agent itself (`worker_creds::WorkerCreds`).
    pub creds: super::worker_creds::WorkerCreds,
}

/// One broker connection.
struct Conn {
    tx: mpsc::UnboundedSender<String>,
    /// Bytes queued and not yet written.
    pending: Arc<AtomicUsize>,
    rx: mpsc::Receiver<Result<BrokerMsg, String>>,
    /// Output was skipped: send a fresh `screen` once the broker caught up.
    resync: bool,
}

impl Conn {
    fn open(stream: UnixStream) -> Self {
        let (read, mut write) = stream.into_split();
        let (tx, mut out) = mpsc::unbounded_channel::<String>();
        let (in_tx, rx) = mpsc::channel(64);
        let pending = Arc::new(AtomicUsize::new(0));
        let written = pending.clone();
        tokio::spawn(async move {
            while let Some(line) = out.recv().await {
                let ok = write.write_all(line.as_bytes()).await.is_ok();
                written.fetch_sub(line.len(), Ordering::SeqCst);
                if !ok {
                    break;
                }
            }
            let _ = write.shutdown().await;
        });
        tokio::spawn(async move {
            let mut reader = BufReader::new(read);
            // Wiped when the reader ends, however it ends (the end of the
            // stream, a line over `MAX_LINE`, an I/O error).
            let mut line = zeroize::Zeroizing::new(Vec::with_capacity(LINE_RESERVE));
            loop {
                let (message, last) = match read_line_wiping(&mut reader, &mut line).await {
                    Ok(true) => (decode_wiping(&mut line), false),
                    Ok(false) => break,
                    Err(error) => (Err(error.to_string()), true),
                };
                if in_tx.send(message).await.is_err() || last {
                    break;
                }
            }
        });
        Self {
            tx,
            pending,
            rx,
            resync: false,
        }
    }

    fn send(&self, message: &WorkerMsg) {
        let line = encode_worker(message);
        self.pending.fetch_add(line.len(), Ordering::SeqCst);
        if self.tx.send(line.clone()).is_err() {
            self.pending.fetch_sub(line.len(), Ordering::SeqCst);
        }
    }

    fn backlog(&self) -> usize {
        self.pending.load(Ordering::SeqCst)
    }

    /// Waits until everything queued was written (or the writer gave up).
    async fn flush(&self) {
        for _ in 0..200 {
            if self.backlog() == 0 || self.tx.is_closed() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// The broker's lines are read into a buffer this large first, so a line
/// holding a credential (a `start` with its environment, a `credential`)
/// rarely has it grow at all.
const LINE_RESERVE: usize = 64 * 1024;

/// One broker line into `line` (up to and including its newline; `false`
/// at the end), at most `MAX_LINE` bytes: `server::read_line_max`, but a
/// buffer that must grow is copied into a larger one and the old one wiped
/// first, so no copy of a line (a credential's) is freed unwiped; a line
/// cut short (the end of the stream, `MAX_LINE`, an I/O error) is wiped
/// before the result goes back.
async fn read_line_wiping(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> std::io::Result<bool> {
    let read = read_line_growing(reader, line).await;
    if !matches!(read, Ok(true)) {
        zeroize::Zeroize::zeroize(&mut line[..]);
        line.clear();
    }
    read
}

async fn read_line_growing(
    reader: &mut (impl tokio::io::AsyncBufRead + Unpin),
    line: &mut Vec<u8>,
) -> std::io::Result<bool> {
    use tokio::io::AsyncBufReadExt;
    zeroize::Zeroize::zeroize(&mut line[..]);
    line.clear();
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(false);
        }
        let (take, done) = match available.iter().position(|b| *b == b'\n') {
            Some(end) => (end + 1, true),
            None => (available.len(), false),
        };
        if line.len() + take > line.capacity() {
            let mut grown = Vec::with_capacity((line.len() + take).max(line.capacity() * 2));
            grown.extend_from_slice(line);
            zeroize::Zeroize::zeroize(line);
            *line = grown;
        }
        line.extend_from_slice(&available[..take]);
        reader.consume(take);
        if line.len() > MAX_LINE {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "message too long",
            ));
        }
        if done {
            return Ok(true);
        }
    }
}

/// A broker line decoded, then wiped whatever its outcome (a credential's
/// line that fails to decode included); the reader's own buffer and the
/// parser's scratch keep copies nobody wipes (the key proxy's residuals).
fn decode_wiping(line: &mut [u8]) -> Result<BrokerMsg, String> {
    let message = match std::str::from_utf8(line) {
        Ok(text) => decode_broker(text),
        Err(_) => Err("message isn't UTF-8".to_string()),
    };
    zeroize::Zeroize::zeroize(line);
    message
}

/// The peer runs as `uid`.
fn same_user(stream: &UnixStream, uid: u32) -> bool {
    stream.peer_cred().is_ok_and(|cred| cred.uid() == uid)
}

/// Sends `text` as an `error` and closes `stream`.
async fn refuse(mut stream: UnixStream, text: &str) {
    let line = encode_worker(&WorkerMsg::Error { text: text.into() });
    let _ = tokio::time::timeout(Duration::from_secs(1), stream.write_all(line.as_bytes())).await;
    let _ = stream.shutdown().await;
}

struct Worker {
    spec: WorkerSpec,
    options: WorkerOptions,
    record: WorkerRecord,
    input: PtyInput,
    handle: PtyHandle,
    events: Option<mpsc::Receiver<PtyEvent>>,
    parser: vt100::Parser,
    /// The agent's own approval dialog is on the canonical screen
    /// (`chat::codex::dialog_on_screen`, `chat::claude::dialog_on_screen`):
    /// chat prompts are held. Claude Code's box is never there with a dialog or a
    /// question: with the box, the words are the conversation's.
    dialog_on_screen: bool,
    /// The agent asks a question on the canonical screen
    /// (`chat::claude::question_on_screen`, `chat::codex::question_on_screen`):
    /// mid-turn messages are held (an Enter would pick an answer).
    question_on_screen: bool,
    /// Whose dialog or question Claude Code's screen shows.
    claudes_dialog: Option<crate::chat::claude::Dialog>,
    /// Claude Code's input box is on the screen.
    box_on_screen: bool,
    /// The agent asks one while it may read ready
    /// (`chat::codex::ready_question_on_screen`): every chat prompt and
    /// `model` switch is held.
    ready_question_on_screen: bool,
    /// What the keys typed left in the agent's input.
    typed: Typed,
    /// The input count before the first of the keys a dialog or a question
    /// takes now.
    answer_from: Option<u64>,
    /// The last key went into its input: no mouse, no scrolling, no other
    /// view (Ctrl+O, Ctrl+R).
    typing: bool,
    /// Why chat prompts are held, and whether every one is, as last told to
    /// the broker (`WorkerMsg::PromptsHeld`).
    held: (Option<Held>, bool),
    /// The commands typed from the chat, and the menu one opened.
    commands: Commands,
    /// The terminal input count when that menu opened, until the input box is
    /// back.
    menu_from: Option<u64>,
    /// A Send Anyway that runs.
    aside: Option<Aside>,
    /// The `!` command from the chat being typed, until it is known what became
    /// of it.
    sign: Option<Sign>,
    /// One that the agent runs.
    run: Option<worker_shell::Run>,
    /// One that the agent didn't take is taken out of its input box: the paste
    /// to answer then, unless its broker is gone.
    untaken: Option<(Option<u64>, worker_shell::Clear)>,
    /// The last Escape or Ctrl+C typed at Claude Code's terminal
    /// (`may_come_back`).
    escaped: Option<Instant>,
    /// The input box holds text that can be set aside, as last told to the
    /// broker.
    aside_offered: bool,
    /// Claude Code holds a draft that was set aside, by a Send Anyway or by a
    /// Ctrl+S typed at the terminal: true until its screen says otherwise.
    stashed: bool,
    /// `stashed`, as last told to the broker.
    stash_told: bool,
    /// A text that went in while a draft was set aside: the box says whether
    /// that is back only after this.
    entered: Option<Entered>,
    /// A Send Anyway asked for the next message, and the broker didn't answer
    /// yet.
    next_asked: bool,
    /// What the input box shows, and since when.
    seen: Option<(Seen, Instant)>,
    /// Text typed during a Send Anyway, until the box takes it.
    kept_text: Vec<KeptText>,
    /// When the last key went to the agent's input, typed at the terminal or
    /// the worker's own.
    typed_at: Option<Instant>,
    /// When the agent drew last.
    drawn_at: Option<Instant>,
    /// The last write with text for the agent's input, while the agent drew
    /// nothing since: its box shows what was there before.
    undrawn: Option<u64>,
    /// Mid-turn messages written to the agent (`paste` with `mid_turn`): seq →
    /// (text, when), until their write's outcome.
    mid_turn_pastes: std::collections::HashMap<u64, (String, i64)>,
    share: SharedTerminal,
    /// The agent's output for the session log.
    log: super::session_log::SessionLog,
    offset: u64,
    dropped: u64,
    adapter: Option<ChatAdapter>,
    /// The session has a chat adapter (from its launch; told in `hello`).
    has_chat: bool,
    /// Approvals reported open: the only source of Codex's waiting status.
    /// Claude's stay while their dialog may be up (`Approvals::stands`). `true`: a
    /// question or a plan.
    open_approvals: std::collections::HashMap<String, bool>,
    /// The agent's waiting permission prompts (`worker_approvals`).
    approvals: Option<Approvals>,
    /// Codex's questions, and the answer that is being typed to one.
    asks: Asks,
    /// What the chat adapter saw that may end a waiting prompt.
    approval_evidence: Vec<super::worker_approvals::Evidence>,
    /// After input released waiting hooks (that input was consumed): input
    /// is consumed (never written) until they exited or the deadline passed,
    /// so a key typed at Codex's hook wait never answers its dialog.
    consume: Option<Consume>,
    chat: ChatSession,
    capabilities: Capabilities,
    /// Chat read and not yet sent (no broker connected).
    chat_backlog: super::worker_chat::ChatBacklog,
    activity: Activity,
    exited: Option<String>,
    exit_deadline: Option<Instant>,
    conn: Option<Conn>,
    /// A `claude` session's output, for its signed-out line
    /// (designs/agent-auth.md §4); none for other providers.
    sign_in_watch: Option<SignInWatch>,
    /// `model` switches written and not yet answered: seq → model, and the
    /// request of a `/model` from the chat.
    model_writes: std::collections::HashMap<u64, (String, Option<String>)>,
    /// A `credentials` session's key proxy and its credential's refreshes
    /// (`worker_creds`); the proxy lives as long as the worker, so after
    /// the agent's process group.
    cred: Option<WorkerCred>,
    /// The MCP servers its agent has, until it ends.
    mcp: Servers,
}

/// A text that goes in, with its Enter, while a draft is set aside.
struct Entered {
    write: u64,
    /// When it went in: the agent's first drawing after it, if that is later.
    /// None: it is on its way.
    at: Option<Instant>,
}

/// A `!` command whose `!` was written.
struct Sign {
    typing: worker_shell::Typing,
    /// What follows it, until that is written or never will be.
    rest: Option<Rest>,
    /// An Escape since then, and whether it was the app's Stop and nobody typed
    /// after it: for the command that runs (`worker_shell::Run`).
    escaped: Option<bool>,
}

/// A `!` command's paste, as the broker sent it.
struct Rest {
    /// The paste to answer, unless its broker is gone.
    seq: Option<u64>,
    text: String,
    request_id: String,
    input_epoch: u64,
    not_after: Option<u64>,
}

/// Text typed during a Send Anyway that the agent's input couldn't take yet.
struct KeptText {
    text: Vec<u8>,
    /// Of a remote controller: its input epoch and its lease's deadline.
    fence: Option<(u64, u64)>,
}

/// A `credentials` session's key proxy, its credential's refreshes, and a
/// probe of the cred agent under way.
struct WorkerCred {
    /// Held: dropped with the worker.
    _proxy: super::key_proxy::KeyProxy,
    refreshes: super::worker_creds::Refreshes,
    probe: Option<tokio::sync::oneshot::Receiver<super::worker_creds::AgentState>>,
}

/// What the first broker's `start` carried: the agent's environment
/// (`None`: the worker's own), a `credentials` launch's credential and the
/// agent's MCP servers.
type Started = (
    Option<Vec<(OsString, OsString)>>,
    Option<super::worker_protocol::WireCredential>,
    Vec<super::worker_protocol::McpServer>,
);

/// Waits for the broker that started this worker: its first message must be
/// `start`. Other connections in the meantime are refused.
async fn first_broker(listener: &UnixListener, options: &WorkerOptions) -> Result<(Conn, Started)> {
    let deadline = tokio::time::Instant::now() + options.first_connect;
    loop {
        let (stream, _) = tokio::time::timeout_at(deadline, listener.accept())
            .await
            .map_err(|_| anyhow!("no broker connected"))??;
        if !same_user(&stream, options.uid) {
            continue;
        }
        let mut conn = Conn::open(stream);
        // A silent peer gets `HANDSHAKE`, not the whole window.
        let handshake = deadline.min(tokio::time::Instant::now() + HANDSHAKE);
        match tokio::time::timeout_at(handshake, conn.rx.recv()).await {
            Ok(Some(Ok(BrokerMsg::Start {
                env,
                credential,
                mcp,
            }))) => {
                return Ok((conn, (env.map(|env| env.to_os()), credential, mcp)));
            }
            Ok(Some(Ok(_))) => conn.send(&WorkerMsg::Error {
                text: "the agent hasn't started: send start first".into(),
            }),
            Ok(Some(Err(text))) => conn.send(&WorkerMsg::Error { text }),
            Ok(None) => {}
            Err(_) if tokio::time::Instant::now() >= deadline => {
                bail!("no broker started the agent")
            }
            Err(_) => conn.send(&WorkerMsg::Error {
                text: "no start within the handshake time".into(),
            }),
        }
        conn.flush().await;
    }
}

/// Whether `spec.cwd` is still the directory its launch resolved
/// (`spec.dir_id`, compared by identity, not followed through a symlink):
/// an error says it isn't. Nothing to compare without a workspace.
fn workspace_dir_unchanged(spec: &WorkerSpec) -> Result<()> {
    let Some(expected) = spec.dir_id else {
        return Ok(());
    };
    let meta = std::fs::symlink_metadata(&spec.cwd)
        .map_err(|_| anyhow!("the workspace directory is gone"))?;
    if meta.file_type().is_symlink()
        || !meta.is_dir()
        || !super::workspaces::DirId::of(&meta).same(&expected)
    {
        bail!("the workspace directory changed since the launch resolved it");
    }
    Ok(())
}

/// How long an agent's start waits for [`write_memory`], the read of the
/// agent tools in it, well within the broker's wait for the worker's `hello`.
const MEMORY_WAIT: Duration = Duration::from_secs(5);

/// The agents' files for the agent about to start in `cwd`, written from what
/// this host holds (designs/atem-memory.md "When a sync runs"); only the
/// user's own when Git didn't tell the launch what `cwd` is (`told`). It
/// starts whatever comes of it.
async fn write_memory(state: &Path, cwd: &Path, told: bool) {
    let Some(profile) = state.parent().map(Path::to_path_buf) else {
        return;
    };
    let folder = told.then(|| cwd.to_path_buf());
    // A thread of its own: the worker doesn't wait for it to end either.
    let (tx, written) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(crate::memory::sync::apply_for_start(
            &profile,
            folder.as_deref(),
            crate::creds::cmd::read_tools_for_start,
        ));
    });
    let failed = match tokio::time::timeout(MEMORY_WAIT, written).await {
        Ok(Ok(Ok(()))) => return,
        Ok(Ok(Err(error))) => format!("{error:#}"),
        Ok(Err(_)) => "the writing ended early".into(),
        Err(_) => "it took too long".into(),
    };
    eprintln!("atem worker: memory: the agents' files may be old: {failed}");
}

/// Serves the session in `spec` on `listener` until the agent exited and a
/// broker heard it (or `linger` passed without one). The worker record is
/// removed when a broker heard the exit, else it stays with the exit status.
pub async fn serve(spec: WorkerSpec, listener: UnixListener, options: WorkerOptions) -> Result<()> {
    if SessionId::parse(&spec.session_id).is_none() {
        bail!("{:?} is not a session id", spec.session_id);
    }
    let (conn, (env, credential, mcp)) = first_broker(&listener, &options).await?;
    let (rows, cols) = (spec.rows.clamp(2, 200), spec.cols.clamp(2, 400));
    // The `credentials` launch mode: the session's key proxy first, its
    // address and token in the agent's environment in place of any key
    // (Codex: its token, and its address in a model provider of Atem's own
    // among the arguments; designs/agent-auth.md §2). Nothing starts
    // without both.
    let started = async {
        let provider = Provider::from_alias(&spec.provider)
            .ok_or_else(|| anyhow!("unknown provider {:?}", spec.provider))?;
        let proxy = key_proxy_for(&spec, env, credential, &options).await?;
        anyhow::Ok((provider, proxy))
    };
    let (provider, (env, cred, proxy_args)) = match started.await {
        Ok(started) => started,
        Err(error) => {
            conn.send(&WorkerMsg::Error {
                text: format!("could not start {}: {error}", spec.provider),
            });
            conn.flush().await;
            return Err(error);
        }
    };
    if workspace_dir_unchanged(&spec).is_ok() {
        write_memory(&options.state, &spec.cwd, spec.repo_key.is_some()).await;
    }
    let (mut mcp, mcp_missing) = Servers::start(mcp).await;
    let env = mcp.env(provider, env);
    // A workspace's directory as its launch resolved it (by identity), or
    // nothing starts: never the agent somewhere else (`portable-pty` started
    // it in `$HOME` for a directory that's gone; `pty_open` refuses one).
    let launched = workspace_dir_unchanged(&spec)
        .and_then(|()| {
            agent_command(
                &spec,
                env.as_deref(),
                &options.chat_root,
                Some(&super::chat_files::folder(&options.state, &spec.session_id)),
                options.claude_approvals,
                options.approval_script.as_deref(),
                proxy_args.as_deref(),
            )
        })
        .and_then(|mut launch| {
            let file = mcp_path(&options.state, &spec.session_id);
            launch.args = mcp.args(provider, launch.args, &options.atem, file)?;
            let codex_dir = launch
                .approvals
                .as_ref()
                .filter(|(_, agent)| *agent == Agent::Codex)
                .map(|(dir, _)| dir.as_path());
            let spawned = crate::pty_session::spawn_spec(SpawnSpec {
                binary: launch.binary.clone(),
                args: launch.args.clone(),
                cwd: spec.cwd.clone(),
                env: approval_env(env, codex_dir),
                rows,
                cols,
            });
            // Not started: the adapter's directory goes with it.
            spawned.map(|pty| (pty, launch))
        });
    let (pty, launch) = match launched {
        Ok(launched) => launched,
        Err(error) => {
            conn.send(&WorkerMsg::Error {
                text: format!("could not start {}: {error}", spec.provider),
            });
            conn.flush().await;
            return Err(error);
        }
    };
    let agent_pid = pty.resize_handle.process_id();
    let Launch {
        mut adapter,
        approvals,
        notice,
        ..
    } = launch;
    if let Some(ChatAdapter::Codex(codex)) = adapter.as_mut() {
        codex.set_agent_pid(agent_pid);
    }
    let record = WorkerRecord {
        session_id: spec.session_id.clone(),
        process_gen: spec.process_gen.clone(),
        provider: spec.provider.clone(),
        cwd: spec.cwd.clone(),
        created_at_ms: now_ms() as u64,
        socket: spec.socket.clone(),
        worker_pid: options.pid,
        start_time: options.start_time,
        agent_pid,
        agent_start_time: agent_pid.and_then(process_start_time),
        exited: None,
        repo_key: spec.repo_key.clone(),
        group_id: spec.group_id.clone(),
        workspace_id: spec.workspace_id.clone(),
        model: spec.model.clone(),
        models: spec.models.clone(),
        sign_in: false,
        credentials: spec.credentials,
        profile_id: spec.profile_id.clone(),
    };
    while super::test_hooks::record_held() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    if let Err(error) = write_record(&options.state, &record) {
        let _ = pty.resize_handle.stop();
        drop(adapter);
        conn.send(&WorkerMsg::Error {
            text: format!("could not write the worker record: {error}"),
        });
        conn.flush().await;
        bail!("could not write the worker record: {error}");
    }
    let sign_in_watch = (spec.provider == Provider::Claude.as_str()).then(SignInWatch::default);
    let mut worker = Worker {
        share: SharedTerminal::new(),
        log: Default::default(),
        spec,
        record,
        input: pty.sender,
        handle: pty.resize_handle,
        events: Some(pty.receiver),
        parser: vt100::Parser::new(rows, cols, crate::pty_session::SCROLLBACK_ROWS),
        dialog_on_screen: false,
        question_on_screen: false,
        claudes_dialog: None,
        box_on_screen: false,
        ready_question_on_screen: false,
        typed: Typed::default(),
        answer_from: None,
        typing: false,
        held: (None, false),
        commands: Commands::default(),
        menu_from: None,
        aside: None,
        sign: None,
        run: None,
        untaken: None,
        escaped: None,
        aside_offered: false,
        stashed: false,
        stash_told: false,
        entered: None,
        next_asked: false,
        seen: None,
        kept_text: Vec::new(),
        typed_at: None,
        drawn_at: None,
        undrawn: None,
        mid_turn_pastes: Default::default(),
        offset: 0,
        dropped: 0,
        has_chat: adapter.is_some(),
        // The first `chat_snapshot` already names what the chat offers.
        capabilities: adapter
            .as_mut()
            .map(|a| a.get().capabilities())
            .unwrap_or_default(),
        open_approvals: Default::default(),
        adapter,
        approvals: approvals.map(|(dir, agent)| Approvals::new(&dir, agent, agent_pid)),
        asks: Asks::default(),
        approval_evidence: Vec::new(),
        consume: None,
        chat: ChatSession::new(uuid::Uuid::new_v4().to_string(), now_ms()),
        chat_backlog: Default::default(),
        activity: Activity::Unknown,
        exited: None,
        exit_deadline: None,
        conn: None,
        options,
        sign_in_watch,
        model_writes: Default::default(),
        cred,
        mcp,
    };
    worker.connected(conn);
    for text in notice.into_iter().chain(mcp_missing) {
        worker.send(&WorkerMsg::Notice { text });
    }
    let delivered = worker.run(&listener).await;
    if delivered {
        let _ = std::fs::remove_file(record_path(&worker.options.state, &worker.spec.session_id));
    }
    Ok(())
}

/// What [`key_proxy_for`] starts: the agent's environment, a
/// `credentials` session's proxy and refreshes, and Codex's arguments for
/// its model provider (put last, [`crate::codex_client::proxy_provider_args`]).
type Proxied = (
    Option<Vec<(OsString, OsString)>>,
    Option<WorkerCred>,
    Option<Vec<String>>,
);

/// A `credentials` session's key proxy, started before its agent
/// (`spec.credentials`) for its provider's API, and the agent's environment
/// with the proxy's entries (Claude Code: its base URL and token,
/// [`super::worker_creds::agent_env`]; Codex: its token,
/// [`super::worker_creds::codex_env`], the base URL going in its model
/// provider's arguments); any other session's environment as it came.
/// Either both a credentials spec and a credential of its provider's kind
/// ([`super::worker_protocol::CredentialKind::for_provider`]), or neither.
async fn key_proxy_for(
    spec: &WorkerSpec,
    env: Option<Vec<(OsString, OsString)>>,
    credential: Option<super::worker_protocol::WireCredential>,
    options: &WorkerOptions,
) -> Result<Proxied> {
    use super::key_proxy::Api;
    use super::worker_creds::{CredSource, Refreshes, agent_env, codex_env, proxy_limits};
    match (spec.credentials, credential) {
        (false, None) => Ok((env, None, None)),
        (false, Some(_)) => bail!("a credential for a session that isn't in the credentials mode"),
        (true, None) => bail!("the credentials launch carried no credential"),
        (true, Some(credential)) => {
            let provider = Provider::from_alias(&spec.provider)
                .ok_or_else(|| anyhow!("unknown provider {:?}", spec.provider))?;
            // A key only ever reaches its own provider's API.
            if !credential.kind.for_provider(provider) {
                bail!("the credential isn't one {} takes", spec.provider);
            }
            let api = match provider {
                Provider::Claude => Api::Anthropic,
                Provider::Codex => Api::OpenAi,
            };
            let limits = proxy_limits(api, &credential.upstream);
            let times = options.creds.times;
            let source = CredSource::keeping(credential, times.keep);
            let proxy = super::key_proxy::start(source.clone(), limits)
                .await
                .context("starting the key proxy")?;
            let vars = env.unwrap_or_else(|| std::env::vars_os().collect());
            let (vars, args) = match provider {
                Provider::Claude => (agent_env(vars, super::key_proxy::agent_env(&proxy)), None),
                Provider::Codex => {
                    let client = crate::codex_client::CodexClient::from_env(&vars);
                    let given = [client.launch_args(), &spec.args[..]].concat();
                    let args = crate::codex_client::proxy_provider_args(
                        &given,
                        &crate::codex_client::proxy_provider_id(),
                        &super::key_proxy::codex_base_url(&proxy),
                        super::key_proxy::CODEX_TOKEN_ENV,
                    );
                    (
                        codex_env(vars, super::key_proxy::codex_env(&proxy)),
                        Some(args),
                    )
                }
            };
            Ok((
                Some(vars),
                Some(WorkerCred {
                    _proxy: proxy,
                    refreshes: Refreshes::new(source, times).for_provider(provider),
                    probe: None,
                }),
                args,
            ))
        }
    }
}

impl Worker {
    /// A `credentials` session asks the broker for its credential again
    /// when a refresh is due, or, with no broker to ask or its answer not
    /// come, the cred agent itself (`worker_creds::Refreshes::due`); a
    /// probe's answer is taken here.
    fn refresh_credential(&mut self) {
        use super::worker_creds::{AgentState, Due};
        use tokio::sync::oneshot::error::TryRecvError;
        let connected = self.conn.as_ref().is_some_and(|c| !c.tx.is_closed());
        let agent = self.options.creds.agent.clone();
        let Some(cred) = self.cred.as_mut() else {
            return;
        };
        if let Some(probe) = cred.probe.as_mut() {
            let answer = match probe.try_recv() {
                Ok(state) => Some(state),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Closed) => Some(AgentState::Unknown),
            };
            if let Some(state) = answer {
                cred.probe = None;
                if cred.refreshes.probed(state) {
                    eprintln!(
                        "atem worker: the cred agent is locked or not running: the credential was dropped (cred_locked)"
                    );
                }
            }
        }
        match cred.refreshes.due(connected) {
            Due::Ask(seq) => self.send(&WorkerMsg::CredentialRefresh { seq }),
            Due::Probe => {
                let (tx, rx) = tokio::sync::oneshot::channel();
                tokio::task::spawn_blocking(move || {
                    let _ = tx.send(agent());
                });
                cred.probe = Some(rx);
            }
            Due::Nothing => {}
        }
    }

    fn send(&mut self, message: &WorkerMsg) {
        if let WorkerMsg::WriteResult { seq, ok: false, .. } = message
            && (self.entered.as_ref()).is_some_and(|e| e.write == *seq && e.at.is_none())
        {
            self.entered = None;
            self.typed_at = Some(Instant::now());
        }
        if let WorkerMsg::WriteResult { seq, ok: false, .. } = message {
            self.not_typed(*seq);
        }
        if let Some(conn) = &self.conn {
            conn.send(message);
        }
    }

    fn hello(&self) -> WorkerMsg {
        WorkerMsg::Hello {
            session_id: self.spec.session_id.clone(),
            process_gen: self.spec.process_gen.clone(),
            pid: self.options.pid,
            start_time: self.options.start_time,
            agent_pid: self.record.agent_pid,
            agent_start_time: self.record.agent_start_time,
            offset: self.offset,
            input_epoch: self.input.input_epoch(),
            dropped: self.dropped,
            exited: self.exited.clone(),
            chat: self.has_chat,
            build: crate::memory::cred_agent::build_id().to_string(),
            model: self.record.model.clone(),
            models: self.record.models.clone(),
            sign_in: self.record.sign_in,
            credentials: self.cred.is_some(),
            commands: true,
            shell: true,
        }
    }

    /// A broker connected: `hello`, the current activity, chat held back
    /// meanwhile, and the exit when the agent already exited.
    fn connected(&mut self, conn: Conn) {
        conn.send(&self.hello());
        conn.send(&WorkerMsg::Activity {
            state: self.activity,
        });
        self.held = self.holds_now();
        conn.send(&self.prompts_held());
        self.conn = Some(conn);
        if self.adapter.is_some() || !self.chat_backlog.is_empty() {
            // The snapshot covers what the backlog held (the worker's chat
            // session read it already), so the backlog is not sent too.
            self.chat_backlog.take();
            let messages = snapshot_messages(
                &self.chat,
                self.input.input_count(),
                self.capabilities.chat_v1,
                self.capabilities.reason.clone(),
                self.unavailable(),
                self.waiting_approvals(),
            );
            for message in &messages {
                self.send(message);
            }
        }
        // The session rules outlive a broker (the worker owns them), but
        // allow nothing until this broker confirms them.
        if let Some(a) = self.approvals.as_mut() {
            a.unconfirm_rules();
        }
        let rules = self.approvals.as_ref().map(Approvals::rules);
        if let Some(rules) = rules.filter(|r| !r.is_empty()) {
            self.send(&WorkerMsg::ApprovalRules { rules });
        }
        // The dialogs of Claude Code's and the questions of Codex's that are
        // still up: this broker opens them again.
        self.send_approval_events(self.approvals_again());
        if let Some(status) = self.exited.clone() {
            self.send(&WorkerMsg::Exited { status });
        }
    }

    fn screen(&self) -> WorkerMsg {
        let screen = self.parser.screen();
        let (rows, cols) = screen.size();
        WorkerMsg::Screen {
            restore: b64(&crate::terminal_share::restore_bytes(screen)),
            offset: self.offset,
            rows,
            cols,
        }
    }

    /// Runs until done; true when a broker heard the agent's exit.
    async fn run(&mut self, listener: &UnixListener) -> bool {
        let mut poll = tokio::time::interval(CHAT_POLL);
        poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let has_events = self.events.is_some();
            let has_conn = self.conn.is_some();
            let events = self.events.as_mut();
            let conn_rx = self.conn.as_mut().map(|c| &mut c.rx);
            tokio::select! {
                event = async { events.unwrap().recv().await }, if has_events => {
                    self.pty_event(event);
                }
                message = async { conn_rx.unwrap().recv().await }, if has_conn => {
                    match message {
                        Some(Ok(message)) => {
                            if self.broker_message(message) {
                                self.flush_conn().await;
                                return self.exited.is_some();
                            }
                        }
                        Some(Err(text)) => self.send(&WorkerMsg::Error { text }),
                        None => {
                            // The broker went away; the agent keeps running.
                            self.broker_gone();
                        }
                    }
                }
                accepted = listener.accept() => {
                    if let Ok((stream, _)) = accepted {
                        if !same_user(&stream, self.options.uid) {
                            continue;
                        }
                        // What the current broker already sent (or its close) first.
                        if self.drain_conn() {
                            self.flush_conn().await;
                            return true;
                        }
                        if self.conn.as_ref().is_some_and(|c| !c.tx.is_closed()) {
                            tokio::spawn(refuse(stream, ANOTHER_BROKER));
                        } else {
                            self.connected(Conn::open(stream));
                        }
                    }
                }
                _ = tokio::time::sleep(ASIDE_POLL),
                    if self.aside.is_some() || self.asks.typing() => {}
                _ = poll.tick() => {
                    self.poll_chat();
                    if self.aside.is_none() {
                        self.follow_draft();
                    }
                    self.follow_commands();
                    self.poll_approvals();
                    self.refresh_credential();
                    if self.exit_deadline.is_some_and(|at| Instant::now() >= at) && self.conn.is_none() {
                        eprintln!("atem worker: no broker heard the agent's exit; leaving the record");
                        return false;
                    }
                }
            }
            self.follow_aside();
            self.follow_asks();
            self.resync();
        }
    }

    /// Handles what the current broker already sent and forgets it once it
    /// closed. True when the worker should end (its exit was heard).
    fn drain_conn(&mut self) -> bool {
        use tokio::sync::mpsc::error::TryRecvError;
        loop {
            let Some(conn) = &mut self.conn else {
                return false;
            };
            match conn.rx.try_recv() {
                Ok(Ok(message)) => {
                    if self.broker_message(message) {
                        return true;
                    }
                }
                Ok(Err(text)) => self.send(&WorkerMsg::Error { text }),
                Err(TryRecvError::Empty) => return false,
                Err(TryRecvError::Disconnected) => {
                    self.broker_gone();
                    return false;
                }
            }
        }
    }

    /// What it sent went with it, and Codex's approvals (Codex asks). Claude
    /// Code shows its dialogs all the time: their hooks wait on for the next
    /// broker (`connected`).
    fn broker_gone(&mut self) {
        if !matches!(self.adapter, Some(ChatAdapter::Claude(_))) {
            self.release_approvals();
        }
        self.consume = None;
        self.commands.broker_gone();
        if let Some((seq, _)) = &mut self.untaken {
            *seq = None;
        }
        if let Some(Sign {
            typing,
            rest: Some(rest),
            ..
        }) = &mut self.sign
        {
            typing.end(false);
            rest.seq = None;
        }
        self.next_asked = false;
        if let Some(entered) = &mut self.entered
            && entered.at.is_none()
        {
            // The message itself may not come any more.
            let now = Some(Instant::now());
            (entered.at, self.typed_at) = (now, now);
        }
        if let Some(aside) = &mut self.aside {
            aside.broker_gone();
            for keys in &mut aside.keys {
                // Counted now, for the next broker, which nobody of these
                // tells what became of them.
                if let BrokerMsg::Write { seq, bytes, .. } = keys
                    && counts(std::mem::replace(seq, OWN_KEYS), bytes)
                {
                    self.input.count_input();
                }
            }
        }
        if let Some(cred) = self.cred.as_mut() {
            cred.refreshes.disconnected();
        }
        self.conn = None;
    }

    async fn flush_conn(&self) {
        if let Some(conn) = &self.conn {
            conn.flush().await;
        }
    }

    /// After output was skipped, a fresh screen once the broker caught up.
    fn resync(&mut self) {
        let due = self
            .conn
            .as_ref()
            .is_some_and(|c| c.resync && c.backlog() < OUTPUT_BACKLOG / 2);
        if due {
            let screen = self.screen();
            if let Some(conn) = &mut self.conn {
                conn.resync = false;
                conn.send(&screen);
            }
        }
    }

    fn pty_event(&mut self, event: Option<PtyEvent>) {
        match event {
            Some(PtyEvent::Output(bytes)) => {
                let start = self.offset;
                let text = self.share.process(&mut self.parser, &self.input, &bytes);
                self.drawn_at = Some(Instant::now());
                if self.undrawn.take().is_some()
                    && let Some(Entered { at: Some(at), .. }) = &mut self.entered
                {
                    *at = Instant::now();
                }
                self.log.append(&text);
                type Check = fn(&str) -> bool;
                type InputBox = fn(&str) -> Option<&str>;
                let on_screen: Option<(Check, Check, Check, InputBox)> = match &self.adapter {
                    Some(ChatAdapter::Codex(_)) => Some((
                        crate::chat::codex::dialog_on_screen,
                        crate::chat::codex::question_on_screen,
                        crate::chat::codex::ready_question_on_screen,
                        crate::chat::codex::input_box,
                    )),
                    // Claude asks only during a turn (`AskUserQuestion`,
                    // `ExitPlanMode`).
                    Some(ChatAdapter::Claude(_)) => Some((
                        crate::chat::claude::dialog_on_screen,
                        crate::chat::claude::question_on_screen,
                        |_| false,
                        crate::chat::claude::input_box,
                    )),
                    None => None,
                };
                if on_screen.is_some() || self.sign_in_watch.is_some() {
                    let contents = self.parser.screen().contents();
                    if let Some((dialog, question, ready_question, input_box)) = on_screen {
                        let seen = input_box(&contents);
                        self.box_on_screen = seen.is_some();
                        self.commands.on_screen(seen, Instant::now());
                        let claude = matches!(self.adapter, Some(ChatAdapter::Claude(_)));
                        if claude {
                            self.claude_works(&contents);
                        }
                        let boxed = claude && self.box_on_screen;
                        self.dialog_on_screen = !boxed && dialog(&contents);
                        if let Some(ChatAdapter::Codex(codex)) = self.adapter.as_mut() {
                            codex.screen(self.dialog_on_screen, now_ms());
                        }
                        self.question_on_screen = !boxed && question(&contents);
                        self.ready_question_on_screen = ready_question(&contents);
                        if self.asks.comes(&contents) {
                            self.poll_chat();
                        }
                        let asked = self.asks_look(&contents);
                        self.tell_of_asks(asked);
                        self.claudes_dialog = (claude && self.asks_on_screen())
                            .then(|| crate::chat::claude::whose_dialog(&contents));
                        self.hold_prompts();
                        self.follow_draft();
                        self.follow_a_shell_command();
                    }
                    if self
                        .sign_in_watch
                        .as_mut()
                        .is_some_and(|w| w.screen(&contents))
                    {
                        self.set_sign_in(true);
                    }
                }
                self.offset += bytes.len() as u64;
                if let Some(conn) = &mut self.conn {
                    if conn.resync || conn.backlog() > OUTPUT_BACKLOG {
                        conn.resync = true;
                    } else {
                        for (i, chunk) in bytes.chunks(MAX_OUTPUT).enumerate() {
                            conn.send(&WorkerMsg::output(chunk, start + (i * MAX_OUTPUT) as u64));
                        }
                    }
                }
            }
            // The worker's own keys: nobody waits for their outcome.
            Some(PtyEvent::Fenced {
                sequence: OWN_KEYS,
                outcome,
            }) => {
                if !matches!(outcome, FencedOutcome::Written(_)) {
                    self.not_typed(OWN_KEYS);
                }
            }
            Some(PtyEvent::Fenced {
                sequence: SIGN,
                outcome: FencedOutcome::Written(_),
            }) => {}
            Some(PtyEvent::Fenced {
                mut sequence,
                outcome,
            }) => {
                if sequence == SIGN {
                    // Nothing of the command was typed.
                    let rest = self.sign.take().and_then(|sign| sign.rest);
                    let Some(seq) = rest.and_then(|rest| rest.seq) else {
                        return;
                    };
                    sequence = seq;
                }
                if let Some(entered) = &mut self.entered
                    && entered.write == sequence
                    && matches!(outcome, FencedOutcome::Written(_))
                {
                    let now = Some(Instant::now());
                    (entered.at, self.typed_at) = (now, now);
                    self.undrawn = Some(sequence);
                }
                if let Some(aside) = &mut self.aside {
                    let ok = matches!(outcome, FencedOutcome::Written(_));
                    aside.written(sequence, ok, Instant::now());
                }
                if !matches!(outcome, FencedOutcome::Written(_)) {
                    let command = self.commands.not_written(sequence);
                    if let Some(command) = command.filter(|c| is_chat_command(&c.text)) {
                        // Its `!` is in the box. How much of it, nobody knows, when
                        // the write failed.
                        let failed = matches!(outcome, FencedOutcome::Failed(_));
                        self.not_taken(command.answers().filter(|_| !failed));
                        if !failed {
                            return;
                        }
                    }
                } else if self.commands.written(sequence, Instant::now()) {
                    // Answered once it is known what became of it.
                    return;
                }
                if let Some((text, at_ms)) = self.mid_turn_pastes.remove(&sequence)
                    && !matches!(outcome, FencedOutcome::Written(_))
                {
                    // Not written after all: nothing of the agent's is it.
                    self.chat.delivered_write_failed(&text, at_ms);
                }
                if let Some((model, command)) = self.model_writes.remove(&sequence) {
                    match &outcome {
                        FencedOutcome::Written(_) => {
                            if let Some(request_id) = command {
                                self.command_ran(request_id, format!("/model {model}"), now_ms());
                            }
                            self.model_switched(model);
                        }
                        // Typed, its Enter not written: the keys sit in the
                        // agent's input, a draft (designs/agent-auth.md §5).
                        FencedOutcome::Failed(error)
                            if error == crate::pty_session::KEYS_WITHOUT_ENTER =>
                        {
                            let count = self.input.count_input();
                            let keys = format!("/model {model}");
                            self.typed.on_input(keys.as_bytes(), count, false);
                            self.types(OWN_KEYS, keys.as_bytes());
                        }
                        _ => {}
                    }
                }
                let message = match outcome {
                    FencedOutcome::Written(n) => written(sequence, n),
                    FencedOutcome::Dropped => {
                        self.dropped += 1;
                        dropped(sequence)
                    }
                    // A chat prompt reached the writer while the agent
                    // waited for an approval or asked a question: nothing
                    // written.
                    FencedOutcome::Held => consumed(
                        sequence,
                        match self.held_why() {
                            Some(why) => why.consumed_text(),
                            None if self.chat.status().menu => DETAIL_MENU_OPEN,
                            None => APPROVAL_IN_DIALOG,
                        },
                    ),
                    FencedOutcome::Failed(error) => WorkerMsg::WriteResult {
                        seq: sequence,
                        ok: false,
                        bytes_written: 0,
                        dropped: false,
                        no_effect: false,
                        consumed: false,
                        error: Some(error),
                    },
                };
                self.send(&message);
            }
            Some(PtyEvent::Error(error)) => eprintln!("atem worker: {error}"),
            Some(PtyEvent::Exit(status)) => self.agent_exited(status),
            None => self.agent_exited("PTY transport closed".into()),
        }
    }

    fn agent_exited(&mut self, status: String) {
        self.events = None;
        self.commands.exited();
        self.aside = None;
        self.run = None;
        let untaken = self.untaken.take().and_then(|(seq, _)| seq);
        let rest = self.sign.take().and_then(|sign| sign.rest);
        if let Some(seq) = untaken.or(rest.and_then(|rest| rest.seq)) {
            self.send(&consumed(seq, DETAIL_COMMAND_NOT_TAKEN));
        }
        self.entered = None;
        self.kept_text.clear();
        self.poll_chat();
        if let Some(mut approvals) = self.approvals.take() {
            let events = approvals.process_ended();
            for id in approvals.take_gone() {
                self.approval_over(&id);
            }
            self.send_approval_events(events);
        }
        let asked = self.asks.ended();
        self.tell_of_asks(asked);
        // The approvals are done with the session directory: the adapter
        // removes it.
        self.chat.on_process_exit(now_ms());
        self.commands = Commands::default();
        self.menu_from = None;
        self.adapter = None;
        // Its MCP servers' tokens are good for nothing now.
        self.mcp = Servers::default();
        self.set_activity(Activity::Unknown);
        if let Some(provider) = crate::session::Provider::from_alias(&self.spec.provider) {
            let notice = self.log.finish(
                &self.options.logs,
                &self.spec.session_id,
                provider,
                self.parser.screen(),
            );
            self.send(&WorkerMsg::Notice { text: notice });
        }
        self.exited = Some(status.clone());
        self.exit_deadline = Some(Instant::now() + self.options.linger);
        self.record.exited = Some(status.clone());
        if let Err(error) = write_record(&self.options.state, &self.record) {
            eprintln!("atem worker: could not record the exit: {error}");
        }
        self.send(&WorkerMsg::Exited { status });
    }

    /// Handles one broker message; true when the worker should end now. A
    /// message for the agent waits while it isn't known what a command just
    /// typed does (at most 2 s, `follow_commands`). While a typed text is set
    /// aside, keys wait until it is back, and only the message that was asked
    /// for goes. An Esc, the app's Stop, waits for nothing: it ends that.
    fn broker_message(&mut self, message: BrokerMsg) -> bool {
        if let BrokerMsg::Write { bytes, .. } = &message
            && write_bytes(bytes).is_ok_and(|bytes| bytes == b"\x1b")
            && let Some(aside) = &self.aside
        {
            let draft = aside.stopped();
            self.aside_over(draft);
        }
        let answer = matches!(
            message,
            BrokerMsg::Paste { .. } | BrokerMsg::NoMessage { .. }
        ) && std::mem::take(&mut self.next_asked);
        match (&mut self.aside, &message) {
            (Some(aside), BrokerMsg::Write { .. }) => {
                aside.keys.push(message);
                return false;
            }
            (Some(aside), BrokerMsg::Paste { seq, .. }) if aside.takes() => {
                aside.writes(*seq, Instant::now());
            }
            // Too late: the typed text may be back in the box.
            (aside, BrokerMsg::Paste { seq, .. } | BrokerMsg::Model { seq, .. })
                if aside.is_some() || answer =>
            {
                self.send(&consumed(*seq, DETAIL_UNSENT_INPUT));
                return false;
            }
            _ => {}
        }
        if let BrokerMsg::Write { seq, bytes, .. } = &message
            && !self.kept_text.is_empty()
            && counts(*seq, bytes)
        {
            // It was typed before these keys.
            self.write_kept_text();
        }
        let held = self.held_why().is_some();
        if matches!(message, BrokerMsg::Paste { .. } | BrokerMsg::Model { .. })
            && (self.commands.waits(Instant::now(), held)
                || self.clears_a_command()
                || self.may_come_back())
        {
            self.commands.wait(message, self.input.input_count());
            return false;
        }
        self.handle(message)
    }

    fn handle(&mut self, message: BrokerMsg) -> bool {
        // Counted as the broker counted it, whether it is written or not:
        // the marks compare the two counts.
        let mut counted = false;
        if let BrokerMsg::Write { seq, bytes, .. } = &message
            && counts(*seq, bytes)
        {
            let bytes = write_bytes(bytes).unwrap_or_default();
            self.chat.on_input(&bytes, self.input.count_input());
            counted = true;
        }
        if let BrokerMsg::Write {
            seq,
            release_approvals,
            ..
        }
        | BrokerMsg::Paste {
            seq,
            release_approvals,
            ..
        } = &message
            && ((*release_approvals && self.release_for_input()) || self.consuming())
        {
            if counted {
                self.typed_nothing(self.input.input_count() - 1);
            }
            self.send(&consumed(*seq, APPROVAL_HANDED));
            return false;
        }
        // A chat prompt never reaches Codex's own approval dialog: its
        // Enter would answer it (a release or a hook's end not yet passed
        // on is latched first).
        self.latch_dialogs();
        let mid_turn = matches!(&message, BrokerMsg::Paste { mid_turn: true, .. });
        let shell = matches!(&message, BrokerMsg::Paste { text, command: true, .. }
            if is_chat_command(text));
        if (mid_turn || shell) && matches!(self.adapter, Some(ChatAdapter::Codex(_))) {
            // Codex waits for its hook, then asks: a question that comes on the
            // screen while the message is on its way is known now.
            self.poll_chat();
        }
        if let BrokerMsg::Paste { seq, .. } | BrokerMsg::Model { seq, .. } = &message
            && let (Some(why), all) = self.holds_now()
            && (all || mid_turn || shell)
        {
            self.send(&consumed(*seq, why.consumed_text()));
            return false;
        }
        if let BrokerMsg::Paste { seq, .. } | BrokerMsg::Model { seq, .. } = &message
            && self.chat.status().menu
        {
            self.send(&consumed(*seq, DETAIL_MENU_OPEN));
            return false;
        }
        if let BrokerMsg::Paste { seq, text, .. } = &message
            && shell
            && let Some(why) = self.takes_no_shell_command(text)
        {
            self.send(&consumed(*seq, why));
            return false;
        }
        if let BrokerMsg::Paste { seq, .. } | BrokerMsg::Model { seq, .. } = &message
            && !shell
        {
            // Or what the broker may not have heard of yet stands in the box.
            let put_back = self.aside.is_none() && self.chat.has_put_back();
            if self.box_in_shell_mode() || put_back {
                self.send(&consumed(*seq, DETAIL_UNSENT_INPUT));
                return false;
            }
            if let Some(run) = &mut self.run {
                run.message();
            }
        }
        match message {
            BrokerMsg::Start { .. } => self.send(&WorkerMsg::Error {
                text: "the agent already started".into(),
            }),
            BrokerMsg::Credential { seq, credential } => {
                if let Some(cred) = self.cred.as_mut()
                    && cred.refreshes.credential(seq, credential)
                {
                    eprintln!(
                        "atem worker: a refreshed credential isn't one {} takes: dropped (cred_unavailable)",
                        self.spec.provider
                    );
                }
            }
            BrokerMsg::CredentialRefused { seq, refusal, drop } => {
                if let Some(cred) = self.cred.as_mut()
                    && cred.refreshes.refused(seq, refusal, drop)
                {
                    // The code only: what the proxy answers now.
                    eprintln!(
                        "atem worker: the credential was dropped ({}{})",
                        refusal.as_str(),
                        match (seq, drop) {
                            (None, _) => ": the keys were locked",
                            (Some(_), true) => ": the session may no longer hold one",
                            _ => "",
                        }
                    );
                }
            }
            BrokerMsg::Write {
                seq,
                bytes,
                input_epoch,
                not_after,
                interrupt,
                ..
            } => {
                let result = write_bytes(&bytes)
                    .map_err(|e| anyhow!(e))
                    .and_then(|bytes| self.admit(input_epoch).map(|_| bytes));
                match result {
                    Ok(bytes) => {
                        self.typed_at_the_terminal(seq, &bytes, interrupt);
                        match self.input.write_fenced(bytes, input_epoch, seq, not_after) {
                            Ok(()) => self.input_sent(),
                            Err(error) => self.send(&failed(seq, error.to_string())),
                        }
                    }
                    Err(error) => self.refused(seq, error),
                }
            }
            BrokerMsg::Paste {
                seq,
                text,
                input_epoch,
                not_after,
                mid_turn,
                request_id,
                message,
                command,
                ..
            } => match self.admit(if message { OWN_EPOCH } else { input_epoch }) {
                Ok(input_epoch) if shell => self.type_a_sign(Rest {
                    seq: Some(seq),
                    text,
                    request_id: request_id.unwrap_or_default(),
                    input_epoch,
                    not_after,
                }),
                Ok(epoch) => {
                    // Claude Code reads a `\` before the Enter as a new line; the
                    // chat shows the text without this blank (`user_message`).
                    let claude = self.program() == Some(Provider::Claude);
                    let blank = claude && text.ends_with('\\');
                    let typed = format!("{text}{}", if blank { " " } else { "" });
                    // Before the write: the agent may record it at once.
                    let at_ms = now_ms();
                    let sent = if mid_turn {
                        self.input
                            .paste_fenced_mid_turn(&typed, epoch, seq, not_after)
                    } else {
                        self.input.paste_fenced(&typed, epoch, seq, not_after)
                    };
                    match sent {
                        Ok(()) => {
                            if command {
                                let request_id = request_id.unwrap_or_default();
                                self.commands.typed(seq, request_id, text, at_ms);
                            } else if mid_turn {
                                // Written while the agent works: its records
                                // pair with it here as at the broker.
                                self.chat
                                    .delivered_write(&text, at_ms, Instant::now(), request_id);
                                self.mid_turn_pastes.insert(seq, (text, at_ms));
                            }
                            self.input_sent()
                        }
                        Err(error) => self.send(&failed(seq, error.to_string())),
                    }
                }
                Err(error) => self.refused(seq, error),
            },
            BrokerMsg::Model {
                seq,
                model,
                input_epoch,
                not_after,
                command,
            } => self.switch_model(seq, model, input_epoch, not_after, command),
            BrokerMsg::CloseMenu { seq } => {
                self.commands.close(seq, Instant::now());
                self.close_menu();
            }
            BrokerMsg::SetAside { seq, messages } => self.set_aside(seq, messages),
            BrokerMsg::BesideADraft { seq } => self.enters_beside_a_draft(seq),
            BrokerMsg::NoMessage { seq } => {
                if let Some(aside) = self.aside.as_mut().filter(|a| a.seq == seq) {
                    aside.no_more();
                }
            }
            BrokerMsg::SetInputEpoch { epoch } => {
                self.input.raise_input_epoch(epoch);
            }
            BrokerMsg::Resize { rows, cols } => {
                if self.exited.is_none() {
                    match self.handle.resize(rows, cols) {
                        Ok(()) => self.parser.set_size(rows, cols),
                        Err(error) => self.send(&WorkerMsg::Error {
                            text: error.to_string(),
                        }),
                    }
                }
            }
            BrokerMsg::Stop => {
                if self.exited.is_some() {
                    // The broker heard the exit and releases the worker. One
                    // that closed without this didn't: the next one hears it.
                    return true;
                }
                let _ = self.handle.stop();
            }
            BrokerMsg::RequestScreen => {
                let screen = self.screen();
                if let Some(conn) = &mut self.conn {
                    // The screen covers everything skipped so far.
                    conn.resync = false;
                    conn.send(&screen);
                }
            }
            BrokerMsg::ApprovalDecision {
                request_id,
                decision,
                rule_id,
                granted_under,
                message,
                answers,
            } => {
                let draft = self.chat.has_unsent_input(self.input.input_count());
                let typed = self.asks.decide(
                    &request_id,
                    decision,
                    message.as_deref(),
                    answers.as_deref(),
                    draft,
                    Instant::now(),
                    now_ms(),
                );
                if let Some(events) = typed {
                    self.tell_of_asks(events);
                    return false;
                }
                let refused = match self.approvals.as_mut() {
                    Some(a) => a.decide(
                        &request_id,
                        decision,
                        rule_id.as_deref(),
                        granted_under.as_ref(),
                        message.as_deref(),
                        answers.as_deref(),
                    ),
                    None => Some(ApprovalEvent::Applied {
                        request_id,
                        outcome: super::worker_protocol::ApplyOutcome::NotDelivered,
                    }),
                };
                self.send_approval_events(refused.into_iter().collect());
            }
            BrokerMsg::ReleaseApproval { request_id } => {
                if let Some(a) = self.approvals.as_mut() {
                    a.release(&request_id);
                }
                let released = self.asks.release(&request_id);
                self.tell_of_asks(released);
            }
            BrokerMsg::ApprovalsAnswered => {
                let mut events = self
                    .approvals
                    .as_mut()
                    .map(|a| a.answered_here())
                    .unwrap_or_default();
                events.extend(self.asks.answered_here());
                if let Some(ChatAdapter::Codex(codex)) = self.adapter.as_mut() {
                    codex.answered_here();
                }
                self.send_approval_events(events);
            }
            BrokerMsg::RevokeApprovalRule { rule_id } => {
                let revoked = self
                    .approvals
                    .as_mut()
                    .map(|a| (a.revoke(&rule_id), a.rules()));
                let ok = revoked.as_ref().is_some_and(|(ok, _)| *ok);
                self.send(&WorkerMsg::ApprovalRuleRevoked { rule_id, ok });
                if let Some((true, rules)) = revoked {
                    self.send(&WorkerMsg::ApprovalRules { rules });
                }
                // A withdrawn allow goes to Codex's dialog: its waiting status.
                self.send_approval_events(Vec::new());
            }
            BrokerMsg::RevokeAllApprovalRules => {
                if let Some(a) = self.approvals.as_mut() {
                    a.revoke_all();
                }
                self.send(&WorkerMsg::ApprovalRules { rules: Vec::new() });
                // Withdrawn allows go to Codex's dialog: its waiting status.
                self.send_approval_events(Vec::new());
            }
            BrokerMsg::RequestApprovalRules => {
                let rules = self
                    .approvals
                    .as_ref()
                    .map(Approvals::rules)
                    .unwrap_or_default();
                self.send(&WorkerMsg::ApprovalRules { rules });
            }
            BrokerMsg::ConfirmApprovalRules { rule_ids } => {
                let rules = self.approvals.as_mut().map(|a| {
                    a.confirm_rules(&rule_ids);
                    a.rules()
                });
                self.send(&WorkerMsg::ApprovalRules {
                    rules: rules.unwrap_or_default(),
                });
            }
            BrokerMsg::ChatCard { message } => {
                self.chat.put_card(message);
            }
            BrokerMsg::RequestChatHistory => {
                for message in history_messages(&self.chat) {
                    self.send(&message);
                }
            }
        }
        false
    }

    /// Codex: hands the adapter the open approvals and those that just got
    /// "no decision" (its own dialog asks about them now); then, for any
    /// agent, holds chat prompts at the PTY write boundary while it waits. Called
    /// right after every change, not at the next pass: a prompt already
    /// queued, or arriving before that pass, never reaches the dialog.
    fn latch_dialogs(&mut self) {
        let released = self
            .approvals
            .as_mut()
            .map(|a| a.take_released())
            .unwrap_or_default();
        if let Some(ChatAdapter::Codex(codex)) = self.adapter.as_mut() {
            codex.set_approvals(self.open_approvals.len(), released, now_ms());
        }
        self.hold_prompts();
    }

    /// A dialog or a question is on the screen, and takes the keys.
    fn asks_on_screen(&self) -> bool {
        self.dialog_on_screen || self.question_on_screen || self.ready_question_on_screen
    }

    /// Of the terminal inputs counted, those after the `from`th left nothing
    /// in the agent's input: a draft from before them stays one.
    fn typed_nothing(&mut self, from: u64) {
        let input_count = self.input.input_count();
        if self.chat.input_mark() >= from {
            self.chat.input_emptied(input_count);
            self.tell_draft();
            self.send(&WorkerMsg::InputEmptied {
                input_count,
                all: false,
            });
        }
    }

    /// `keys` go to the agent's input, as the write `seq`.
    fn types(&mut self, seq: u64, keys: &[u8]) {
        self.typed_at = Some(Instant::now());
        if !crate::pty_session::typed_text(keys).is_empty() {
            self.undrawn = Some(seq);
        }
    }

    /// The write `seq` didn't reach the agent.
    fn not_typed(&mut self, seq: u64) {
        self.undrawn.take_if(|write| *write == seq);
    }

    /// Terminal input on its way to the agent, counted already: whether it
    /// leaves a draft. Before the session starts `ChatSession::on_input` tells
    /// too, and a dialog or a question on the screen takes its answer.
    /// `interrupt`: the app's Stop.
    fn typed_at_the_terminal(&mut self, seq: u64, bytes: &[u8], interrupt: bool) {
        self.types(seq, bytes);
        if !crate::pty_session::is_no_key(bytes) {
            let events = self.asks.person_types(Instant::now(), now_ms());
            self.tell_of_asks(events);
        }
        let state = self.chat.status().state;
        let input_count = self.input.input_count();
        let counts = crate::pty_session::may_leave_a_draft(bytes);
        let escape = bytes == b"\x1b";
        if !interrupt && (escape || bytes == b"\x03") && self.program() == Some(Provider::Claude) {
            self.escaped = Some(Instant::now());
        }
        if let Some(run) = &mut self.run {
            if escape {
                run.escape(interrupt, Instant::now());
            } else if counts {
                run.typed();
            }
        }
        if !crate::pty_session::is_no_key(bytes) {
            if let Some(sign) = &mut self.sign {
                sign.typing.end(!interrupt);
                if sign.rest.is_none() {
                    let app = escape && interrupt;
                    sign.escaped = (escape || sign.escaped.is_some()).then_some(app);
                }
            }
            if let Some((_, clear)) = self.untaken.as_mut().filter(|_| !interrupt) {
                clear.typed();
            }
        }
        if state == State::Unknown {
            if counts {
                self.typed.on_input(bytes, input_count, false);
            }
            return;
        }
        if self.asks_on_screen() {
            // An Enter answers it, or a digit alone. What comes before that
            // may be for the input, had the dialog just gone.
            if counts {
                let digit = matches!(bytes, [b'0'..=b'9']) && self.answer_from.is_none();
                let from = *self.answer_from.get_or_insert(input_count - 1);
                if digit || bytes.ends_with(b"\r") {
                    self.answer_from = None;
                    self.typed_nothing(from);
                }
            }
            return;
        }
        // Nor is what goes into a command's menu (`hold_prompts`).
        if self.menu_from.is_some() {
            return;
        }
        if counts {
            self.answer_from = None;
        }
        // Ctrl+S, before the screen shows what it did.
        self.stashed |= bytes.contains(&0x13) && self.program() == Some(Provider::Claude);
        let typing = std::mem::replace(&mut self.typing, counts && bytes != b"\x12");
        let cleared = match interrupt {
            true => {
                self.chat.on_interrupt();
                false
            }
            false => self.chat.on_key(bytes),
        };
        let emptied = if bytes == b"\x03" {
            // Between turns it empties the input, whatever that held, and so
            // it does once a turn was stopped before its answer; else it may
            // copy a selection or leave a view.
            cleared || (state == State::Ready && typing)
        } else if counts {
            let tab_sends =
                state != State::Ready && matches!(self.adapter, Some(ChatAdapter::Codex(_)));
            let since = self.typed.on_input(bytes, input_count, tab_sends);
            since == Some(self.chat.input_mark())
        } else {
            false
        };
        if self.stashed && counts {
            // This key may have brought it back: there is text until the box
            // is seen without (`box_rests`).
            self.typed.is_back(input_count);
            let on_its_way = (self.entered.as_ref()).is_some_and(|e| e.at.is_none());
            if bytes.contains(&b'\r') && !on_its_way {
                self.entered_already();
                // Sending a text is drawn, however late.
                let text = |(s, _): &(Seen, _)| matches!(s.input, Input::Text(_));
                if self.seen.as_ref().is_some_and(text) {
                    self.undrawn = Some(seq);
                }
            }
        } else if emptied {
            self.typed = Typed::default();
            self.chat.input_emptied(input_count);
            self.tell_draft();
            self.send(&WorkerMsg::InputEmptied {
                input_count,
                all: false,
            });
        }
    }

    /// Chat prompts are held at the PTY write boundary while the agent
    /// waits for an approval, or while its approval dialog or a question is
    /// on the screen; the broker hears why on every change.
    fn hold_prompts(&mut self) {
        let (why, all) = self.holds_now();
        let now = Instant::now();
        if why.is_some() {
            self.commands.held(now);
        }
        let menu = self.commands.menu(now, why.is_some());
        // An approval, a menu, or a question shown while the agent may read
        // ready, holds every chat prompt and `model` switch; any other
        // question mid-turn messages only (a prompt to a ready agent keeps today's
        // holds).
        self.input.hold_prompts(all || menu);
        self.input.hold_mid_turn(why == Some(Held::Question));
        let menu_changed = self.chat.set_menu(menu).is_some();
        if menu {
            let input_count = self.input.input_count();
            self.menu_from.get_or_insert(input_count);
        } else if self.commands.box_is_there()
            && let Some(from) = self.menu_from.take()
        {
            // The keys typed while it was open went into it.
            self.typed_nothing(from);
        }
        if menu_changed || (why, all) != self.held {
            self.held = (why, all);
            self.send(&self.prompts_held());
        }
    }

    fn prompts_held(&self) -> WorkerMsg {
        let (why, all) = self.held;
        WorkerMsg::PromptsHeld {
            why,
            all: all && why == Some(Held::Question),
            menu: self.chat.status().menu,
            aside: self.aside_offered,
            draft_aside: self.stash_told,
        }
    }

    // ── Send Anyway (`worker_aside`) ──

    fn program(&self) -> Option<Provider> {
        Some(match self.adapter.as_ref()? {
            ChatAdapter::Claude(_) => Provider::Claude,
            ChatAdapter::Codex(_) => Provider::Codex,
        })
    }

    /// What the agent's input box shows.
    fn input_box(&self) -> Option<Seen> {
        Some(worker_aside::look(self.parser.screen(), self.program()?))
    }

    /// The screen changed, or some time went by: looks at the text typed at the
    /// terminal, and tells the broker whether it can be set aside.
    fn follow_draft(&mut self) {
        let now = Instant::now();
        let typed = self.stashed || self.chat.has_unsent_input(self.input.input_count());
        let seen = (typed || self.aside.is_some())
            .then(|| self.input_box())
            .flatten();
        if self.seen.as_ref().map(|(seen, _)| seen) != seen.as_ref() {
            self.seen = seen.clone().map(|seen| (seen, now));
        }
        self.stashed |= seen.as_ref().is_some_and(|s| s.stashed == Some(true));
        let free = self.input_takes_keys();
        if let (Some(aside), Some(seen)) = (&mut self.aside, &seen) {
            aside.on_screen(seen.clone(), now);
        } else if free {
            self.box_rests(now);
        }
        self.tell_draft();
    }

    /// Tells the broker of the draft in the box and of the one set aside, if that
    /// is new.
    fn tell_draft(&mut self) {
        let offered = self.aside.is_none()
            && !self.stashed
            && self.kept_text.is_empty()
            && self.input_takes_keys()
            && (self.seen.as_ref()).is_some_and(|(seen, _)| seen.can_be_set_aside());
        // A Send Anyway looks after its own.
        let stashed = self.stashed && self.aside.is_none();
        if (offered, stashed) != (self.aside_offered, self.stash_told) {
            (self.aside_offered, self.stash_told) = (offered, stashed);
            self.send(&self.prompts_held());
        }
    }

    /// What the box shows once the last key is done: whether a draft is still
    /// set aside, and whether anything is left.
    fn box_rests(&mut self, now: Instant) {
        let Some((seen, since)) = &self.seen else {
            return;
        };
        let rests = worker_aside::rests(*since, self.typed_at, self.drawn_at, now);
        let is_known = |entered: &Entered| {
            (entered.at).is_some_and(|at| worker_aside::is_known(seen, *since, at, now))
        };
        if !rests || self.undrawn.is_some() || !self.entered.as_ref().is_none_or(is_known) {
            return;
        }
        self.entered = None;
        if !self.kept_text.is_empty() {
            return self.write_kept_text();
        }
        if seen.stashed == Some(false) {
            self.stashed = false;
        }
        let input_count = self.input.input_count();
        let unsent = self.typed.is_there() || self.chat.has_unsent_input(input_count);
        if unsent && seen.input == Input::Empty {
            self.input_is_empty(input_count);
        }
    }

    /// The box was seen empty: nothing typed is left in it. A draft may still be
    /// set aside, which the broker hears first.
    fn input_is_empty(&mut self, input_count: u64) {
        self.typed = Typed::default();
        self.chat.input_is_empty(input_count);
        self.tell_draft();
        self.send(&WorkerMsg::InputEmptied {
            input_count,
            all: true,
        });
    }

    /// `BesideADraft`: from now on there may be text in the box, until that is
    /// seen without.
    fn enters_beside_a_draft(&mut self, seq: u64) {
        let input_count = self.input.count_input();
        self.typed.is_back(input_count);
        self.entered = Some(Entered {
            write: seq,
            at: None,
        });
    }

    /// An Enter just went in while a draft is set aside, no message of the
    /// broker's.
    fn entered_already(&mut self) {
        self.entered = Some(Entered {
            write: OWN_KEYS,
            at: Some(Instant::now()),
        });
    }

    /// The keys go into the agent's input: no dialog, question or menu takes
    /// them.
    fn input_takes_keys(&self) -> bool {
        self.held_why().is_none() && !self.chat.status().menu
    }

    fn set_aside(&mut self, seq: u64, messages: usize) {
        self.follow_draft();
        let free = self.aside.is_none()
            && !self.stashed
            && !self.clears_a_command()
            && self.kept_text.is_empty()
            && self.exited.is_none();
        let (Some(program), Some(seen), true) = (self.program(), self.seen.clone(), free) else {
            let step = AsideStep::Over { draft: None };
            return self.send(&WorkerMsg::Aside { seq, step });
        };
        let now = Instant::now();
        self.aside = Some(Aside::new(seq, messages, program, seen, self.typed_at, now));
        self.follow_aside();
    }

    /// Goes on with a Send Anyway.
    fn follow_aside(&mut self) {
        while let Some(aside) = &self.aside {
            let seq = aside.seq;
            let held = !self.input_takes_keys();
            let step = (self.aside.as_mut()).and_then(|a| a.step(Instant::now(), held));
            match step {
                None => return,
                Some(Do::Press(key)) => self.press(key),
                Some(Do::Next) => {
                    self.next_asked = true;
                    self.send(&WorkerMsg::Aside {
                        seq,
                        step: AsideStep::Next,
                    });
                }
                Some(Do::Over(draft)) => self.aside_over(draft),
            }
        }
    }

    /// The draft is where `draft` says. What was typed meanwhile goes in as it
    /// was typed, if the text is in the box and takes the keys; else only its
    /// text does, once the box can take it: an Enter would send that alone, or
    /// answer a dialog.
    fn aside_over(&mut self, draft: Option<Draft>) {
        let Some(aside) = self.aside.take() else {
            return;
        };
        match draft {
            // Counted as the broker counts it, at `Over`.
            Some(Draft::Back) => {
                let input_count = self.input.count_input();
                self.typed.is_back(input_count);
                self.stashed = false;
            }
            Some(Draft::SetAside) if self.program() == Some(Provider::Claude) => {
                self.stashed = true;
                // A message may have gone just now.
                self.entered_already();
            }
            Some(Draft::SetAside) => self.stashed = false,
            None => {}
        }
        self.send(&WorkerMsg::Aside {
            seq: aside.seq,
            step: AsideStep::Over { draft },
        });
        if draft != Some(Draft::SetAside) && self.input_takes_keys() {
            for mut keys in aside.keys {
                // This machine's keys: control may have changed since.
                if let BrokerMsg::Write {
                    input_epoch,
                    not_after: None,
                    ..
                } = &mut keys
                {
                    *input_epoch = self.input.input_epoch().max(*input_epoch);
                }
                self.broker_message(keys);
            }
        } else {
            self.keep_text(aside.keys);
        }
        self.follow_draft();
    }

    /// Keeps the text of `keys` for the box.
    fn keep_text(&mut self, keys: Vec<BrokerMsg>) {
        let mut counted = 0;
        let mut kept: Vec<KeptText> = Vec::new();
        for keys in keys {
            let BrokerMsg::Write {
                seq,
                bytes,
                input_epoch,
                not_after,
                ..
            } = keys
            else {
                continue;
            };
            if counts(seq, &bytes) {
                self.input.count_input();
            }
            let bytes = match write_bytes(&bytes) {
                Ok(bytes) => bytes,
                Err(error) => {
                    self.send(&failed(seq, error));
                    continue;
                }
            };
            counted += u64::from(crate::pty_session::may_leave_a_draft(&bytes));
            if not_after.is_some()
                && let Err(error) = self.admit(input_epoch)
            {
                self.refused(seq, error);
                continue;
            }
            self.send(&written(seq, bytes.len()));
            let fence = not_after.map(|deadline| (input_epoch, deadline));
            // A long paste comes in parts.
            match kept.last_mut() {
                Some(last) if last.fence.is_some() == fence.is_some() => {
                    last.text.extend(bytes);
                    last.fence = fence;
                }
                _ => kept.push(KeptText { text: bytes, fence }),
            }
        }
        for kept in &mut kept {
            kept.text = crate::pty_session::typed_text(&kept.text);
        }
        kept.retain(|kept| !kept.text.is_empty());
        let input_count = self.input.input_count();
        if !kept.is_empty() {
            self.typed.is_back(input_count);
            self.kept_text.extend(kept);
        } else if counted > 0 {
            self.typed_nothing(input_count - counted);
        }
    }

    /// The text kept goes into the box, if that is there and takes it. A
    /// controller's whose lease is over doesn't.
    fn write_kept_text(&mut self) {
        if self.aside.is_some() || !self.commands.box_is_there() || !self.input_takes_keys() {
            return;
        }
        let now = crate::pty_session::monotonic_ns();
        for KeptText { text, fence } in std::mem::take(&mut self.kept_text) {
            let valid = |(epoch, deadline)| epoch >= self.input.input_epoch() && deadline > now;
            if fence.is_none_or(valid) {
                self.press_until(&text, fence);
            }
        }
    }

    /// The commands typed from the chat: what became of one, the messages
    /// that waited for that, and the menu being closed.
    fn follow_commands(&mut self) {
        self.follow_a_shell_command();
        self.command_looked();
        self.box_in_shell_mode();
        self.commands.rest(Instant::now());
        self.close_menu();
        while !self.clears_a_command() && !self.may_come_back() {
            let held = self.held_why().is_some();
            let next = self.commands.next_waiting(Instant::now(), held);
            let Some((message, input_count)) = next else {
                return;
            };
            self.hold_prompts();
            if let BrokerMsg::Paste { seq, .. } | BrokerMsg::Model { seq, .. } = &message
                && self.typed.since(input_count)
            {
                // The text would be joined to what was typed meanwhile.
                self.send(&consumed(*seq, DETAIL_UNSENT_INPUT));
                continue;
            }
            self.handle(message);
        }
    }

    /// Answers the command typed last, once it is known what became of it.
    /// One the agent doesn't know leaves nothing in its input.
    fn command_looked(&mut self) {
        let held = self.held_why().is_some();
        let looks = self.sign.is_some();
        let in_box = looks.then(|| self.in_box()).flatten();
        let looked = (self.commands).looked(Instant::now(), held, in_box.as_ref());
        let Some(looked) = looked else {
            return;
        };
        // A menu it opened is told before the answer.
        self.hold_prompts();
        let Looked { look, ran, left } = looked;
        let answers = look.answers();
        let shell = is_chat_command(&look.text);
        if ran {
            let run = self.program().zip(self.sign.take());
            let run = run.map(|(program, sign)| {
                let (ours, now) = (sign.typing.is_ours(), Instant::now());
                let mut run = worker_shell::Run::new(&look.text, program, ours, now);
                if let Some(app) = sign.escaped {
                    run.escape(app, now);
                }
                run
            });
            self.command_ran(look.request_id, look.text, look.at_ms);
            if run.is_some() {
                self.run = run;
                if self.program() == Some(Provider::Claude) {
                    self.claude_works(&self.parser.screen().contents());
                }
            }
        } else if shell {
            return self.not_taken(answers);
        } else if left {
            self.press(CLEAR_KEYS);
        }
        if let Some(seq) = answers {
            self.send(&if ran {
                written(seq, 0)
            } else {
                consumed(seq, DETAIL_UNKNOWN_COMMAND)
            });
        }
    }

    /// A command sent from the chat ran: its message, here and at the
    /// broker, before what the agent does for it.
    fn command_ran(&mut self, request_id: String, text: String, at_ms: i64) {
        self.tell_chat(vec![LogItem::Command {
            request_id,
            text,
            at_ms,
        }]);
    }

    /// What the worker itself has to say of the chat, here and at the broker.
    fn tell_chat(&mut self, items: Vec<LogItem>) {
        let input_count = self.typed.sent(self.input.input_count());
        for item in &items {
            self.chat.on_log(item.clone(), now_ms(), input_count);
        }
        self.chat_backlog.push(Vec::new(), items, input_count);
        self.flush_chat(false);
    }

    // ── `!` commands from the chat (`worker_shell`) ──

    /// What the agent's input box holds, for a `!` command.
    fn in_box(&self) -> Option<InBox> {
        // The screen of an agent that is gone says nothing.
        self.events.as_ref()?;
        worker_shell::in_box(self.parser.screen(), self.program()?)
    }

    /// Whether the box is in shell mode, where a message would run as a command. If
    /// that is none of the chat's doing, the box counts as somebody's until it is
    /// seen empty.
    fn box_in_shell_mode(&mut self) -> bool {
        let shell = matches!(self.in_box(), Some(InBox::Shell(_)));
        let known = || self.chat.has_unsent_input(self.input.input_count());
        if shell && !self.clears_a_command() && !known() {
            self.tell_chat(vec![LogItem::LeftInInput]);
        }
        shell
    }

    /// Why the agent takes no `!` command now, if so: it would keep it for later,
    /// or run something else.
    fn takes_no_shell_command(&self, text: &str) -> Option<&'static str> {
        if self.program() == Some(Provider::Claude) && text.ends_with('\\') {
            Some(DETAIL_ENDS_IN_BACKSLASH)
        } else if !self.chat.takes_prompt() {
            Some(DETAIL_AGENT_BUSY)
        } else if self.stashed || self.chat.has_unsent_input(self.input.input_count()) {
            Some(DETAIL_UNSENT_INPUT)
        } else {
            match self.in_box() {
                Some(InBox::Empty) => None,
                Some(_) => Some(DETAIL_UNSENT_INPUT),
                // Something took the box's place.
                None => Some(DETAIL_MENU_OPEN),
            }
        }
    }

    /// Types the `!` of a command alone (`worker_shell::Typing`).
    fn type_a_sign(&mut self, rest: Rest) {
        let empty = self.input_box().is_some_and(|b| b.input == Input::Empty);
        let sent = (self.input).sign_fenced(rest.input_epoch, SIGN, rest.not_after);
        match (sent, rest.seq) {
            (Ok(()), _) => {
                let typing = worker_shell::Typing::new(empty, Instant::now());
                self.sign = Some(Sign {
                    typing,
                    rest: Some(rest),
                    escaped: None,
                });
                self.input_sent();
            }
            (Err(error), Some(seq)) => self.send(&failed(seq, error.to_string())),
            (Err(_), None) => {}
        }
    }

    /// The `!` turned the agent's shell mode on, and the rest of the command goes;
    /// or it didn't, and nothing does.
    fn follow_sign(&mut self) {
        if self.sign.as_ref().is_none_or(|sign| sign.rest.is_none()) {
            return;
        }
        let (seen, free) = (self.in_box(), self.input_takes_keys());
        let Some(sign) = &mut self.sign else { return };
        let step = (sign.typing).step(seen.as_ref(), free, self.drawn_at, Instant::now());
        let Some(goes) = step else { return };
        let Some(rest) = sign.rest.take() else { return };
        let (_, text) = rest.text.split_once('!').unwrap_or_default();
        let mut text = text.to_owned();
        if text.starts_with('!') && self.program() == Some(Provider::Claude) {
            // It may take a pasted `!` for its sign, too. To the shell a blank more
            // is nothing.
            text.insert(0, ' ');
        }
        // Before the write: the agent may record the command at once.
        let at_ms = now_ms();
        let paste = |seq| (self.input).paste_fenced(&text, rest.input_epoch, seq, rest.not_after);
        match rest.seq.filter(|_| goes) {
            Some(seq) if paste(seq).is_ok() => {
                (self.commands).typed(seq, rest.request_id, rest.text, at_ms);
                self.input_sent();
            }
            _ => self.not_taken(rest.seq),
        }
    }

    /// The agent didn't take the command: what is in the box of it is taken out,
    /// then the paste is answered, if any is to be.
    fn not_taken(&mut self, answers: Option<u64>) {
        let sign = self.sign.take();
        let Some(program) = self.program() else {
            return;
        };
        let mut clear = worker_shell::Clear::new(None, program, Instant::now());
        if !sign.is_some_and(|sign| sign.typing.is_ours()) {
            clear.typed();
        }
        self.untaken = Some((answers, clear));
        self.follow_shell();
    }

    /// Goes on with the `!` command from the chat, from its `!` to its end.
    fn follow_a_shell_command(&mut self) {
        self.follow_sign();
        if self.sign.is_some() {
            self.command_looked();
        }
        self.follow_shell();
    }

    /// Claude Code drew `contents`.
    fn claude_works(&mut self, contents: &str) {
        let (works, now) = (
            crate::chat::claude::works_on_screen(contents),
            Instant::now(),
        );
        if works {
            self.commands.works(now);
        }
        if let Some(run) = &mut self.run {
            run.on_screen(works, now);
        }
    }

    /// A `!` command's text is, or may come back, in the input box: a message
    /// for the agent would join it, and run.
    fn clears_a_command(&self) -> bool {
        self.sign.is_some()
            || self.untaken.is_some()
            || self.run.as_ref().is_some_and(|run| run.holds_messages())
    }

    /// Whether a command that somebody ended at the terminal may come back into
    /// the box yet, as `clears_a_command` has it for the chat's: a frame drawn
    /// before that may still come.
    fn may_come_back(&self) -> bool {
        (self.escaped).is_some_and(|at| at.elapsed() < worker_shell::GONE)
            && !matches!(self.in_box(), Some(InBox::Shell(_)))
    }

    /// The `!` command that runs, or one whose text is taken out of the box.
    fn follow_shell(&mut self) {
        if self.untaken.is_none() && self.run.is_none() {
            return;
        }
        let (seen, now) = (self.in_box(), Instant::now());
        if let Some((_, clear)) = &mut self.untaken {
            match clear.step(seen.as_ref(), now) {
                Some(worker_shell::Step::Press(key)) => self.press(key),
                Some(worker_shell::Step::Over { left }) => {
                    let answers = self.untaken.take().and_then(|(seq, _)| seq);
                    if left {
                        self.tell_chat(vec![LogItem::LeftInInput]);
                    }
                    if let Some(seq) = answers {
                        self.send(&consumed(seq, DETAIL_COMMAND_NOT_TAKEN));
                    }
                }
                None => {}
            }
            return;
        }
        let Some((turn_id, recorded)) = self.chat.open_shell() else {
            // Its end was read.
            self.run = None;
            return;
        };
        if self.program() == Some(Provider::Codex) && !turn_id.starts_with(COMMAND_ID) {
            // It began, and Codex records the end of what it began.
            self.run = None;
            return;
        }
        let step = (self.run.as_mut()).and_then(|run| run.step(seen, recorded, now));
        match step {
            Some(worker_shell::Do::Press(key)) => self.press(key),
            Some(worker_shell::Do::Over { stopped, left }) => {
                self.run = None;
                let mut ended = vec![LogItem::TurnEnded {
                    turn_id,
                    outcome: match stopped {
                        true => Outcome::Interrupted,
                        false => Outcome::Done,
                    },
                    at_ms: now_ms(),
                }];
                ended.extend(left.then_some(LogItem::LeftInInput));
                self.tell_chat(ended);
            }
            None => {}
        }
    }

    /// Goes on closing the menu, if that was asked.
    fn close_menu(&mut self) {
        let held = self.held_why().is_some();
        match self.commands.close_step(Instant::now(), held) {
            Some(Close::Escape) => self.press(b"\x1b"),
            Some(Close::Over(seqs, closed)) => {
                self.hold_prompts();
                if !closed {
                    self.menu_from = None;
                }
                for seq in seqs {
                    self.send(&if closed {
                        written(seq, 0)
                    } else {
                        consumed(seq, DETAIL_MENU_NOT_CLOSED)
                    });
                }
            }
            None => {}
        }
    }

    /// Writes keys of the worker's own, under no controller's epoch.
    fn press(&mut self, keys: &[u8]) {
        self.press_until(keys, None);
    }

    /// `press`, for a controller with its input epoch and its lease's deadline.
    fn press_until(&mut self, keys: &[u8], fence: Option<(u64, u64)>) {
        self.types(OWN_KEYS, keys);
        let keys = keys.to_vec();
        let (epoch, not_after) = fence.map_or((OWN_EPOCH, None), |(e, at)| (e, Some(at)));
        if let Err(error) = self.input.write_fenced(keys, epoch, OWN_KEYS, not_after) {
            self.not_typed(OWN_KEYS);
            eprintln!("atem worker: could not press a key: {error}");
        }
    }

    /// Why chat prompts are held now, and whether every one is (`holds`).
    fn holds_now(&self) -> (Option<Held>, bool) {
        let why = self.held_why();
        // A question's approval may be a background agent's, whose dialog is
        // up while the main agent reads ready.
        let any_prompt = self.ready_question_on_screen
            || self.asks.holds_ready(Instant::now())
            || self.open_approvals.values().any(|asks| *asks);
        holds(
            why == Some(Held::Approval),
            why == Some(Held::Question),
            any_prompt,
        )
    }

    /// A chat prompt must not be written now: the agent waits for an
    /// approval (Codex: a remote answer or its own dialog; Claude: one of
    /// the worker's open approvals: its dialog is up, or a background agent's
    /// may come at any time, also after its parent's turn ended), or
    /// its dialog is on the screen. The session's status is the agent's own
    /// (for Claude, its Notification ~6 s later): a prompt the broker
    /// admits meanwhile is refused here, with nothing written.
    ///
    /// Or the agent asks a question (an Enter would pick an answer): one on
    /// the screen, or Claude's question tool call (`AskUserQuestion`,
    /// `ExitPlanMode`) whose PreToolUse was read and whose call hasn't
    /// ended. An approval is named first; one that is a question or a plan
    /// itself is a question.
    fn held_why(&self) -> Option<Held> {
        let waits = |asks| self.open_approvals.values().any(|a| *a == asks);
        let approval = self.dialog_on_screen
            || match &self.adapter {
                Some(ChatAdapter::Codex(codex)) => codex.dialog_open() || waits(false),
                Some(ChatAdapter::Claude(_)) => waits(false),
                None => false,
            };
        let question = self.question_on_screen
            || self.ready_question_on_screen
            || waits(true)
            || self.asks.holds(Instant::now())
            || matches!(&self.adapter, Some(ChatAdapter::Claude(claude)) if claude.question_open());
        if approval {
            Some(Held::Approval)
        } else if question {
            Some(Held::Question)
        } else {
            None
        }
    }

    /// Every waiting hook gets "no decision"; the ones released now.
    fn release_approvals(&mut self) -> Vec<String> {
        match self.approvals.as_mut() {
            Some(a) => a.release_all(),
            None => Vec::new(),
        }
    }

    /// Input to Codex: every waiting hook gets "no decision". True when that
    /// released one: the input is consumed, and so is input after it while
    /// the released hooks still run (`consuming`).
    fn release_for_input(&mut self) -> bool {
        let released = self.release_approvals();
        self.latch_dialogs();
        if released.is_empty() {
            return false;
        }
        let mut ids = self.consume.take().map(|c| c.ids).unwrap_or_default();
        ids.extend(released);
        self.consume = Some(Consume {
            until: Instant::now() + CONSUME_INPUT,
            ids,
        });
        true
    }

    /// Input after the one that released waiting hooks is consumed too
    /// while they still run (at most `CONSUME_INPUT`).
    fn consuming(&mut self) -> bool {
        let Some(consume) = &self.consume else {
            return false;
        };
        let running = Instant::now() < consume.until
            && self
                .approvals
                .as_ref()
                .is_some_and(|a| a.hooks_running(&consume.ids));
        if !running {
            self.consume = None;
        }
        running
    }

    /// What a new broker opens again.
    fn approvals_again(&self) -> Vec<ApprovalEvent> {
        let again = self.approvals.iter().flat_map(Approvals::again);
        again.chain(self.asks.again(now_ms())).collect()
    }

    /// Goes on typing the answer to Codex's question, and says what became of
    /// the questions (`worker_codex_asks`).
    fn follow_asks(&mut self) {
        let typing = self.asks.typing();
        if typing {
            // Codex's hook tells of a question before it stands on the screen.
            self.poll_chat();
        }
        let free = typing && self.input_is_free();
        let (keys, events) = self.asks.step(free, Instant::now(), now_ms());
        if let Some(keys) = keys {
            self.press(&keys);
        }
        self.tell_of_asks(events);
    }

    /// A message can go into the agent's input box: it stands there empty and not in
    /// shell mode, no command is on its way, and nothing else takes the keys. A
    /// question or a plan that has a card doesn't count: its own answer may be that
    /// message.
    fn input_is_free(&self) -> bool {
        let dialog = match &self.adapter {
            Some(ChatAdapter::Codex(codex)) => codex.dialog_open(),
            _ => false,
        };
        let empty = |seen: Seen| seen.input == Input::Empty;
        !dialog
            && !self.asks_on_screen()
            && !(self.commands).waits(Instant::now(), self.held_why().is_some())
            && !self.clears_a_command()
            && self.open_approvals.values().all(|asks| *asks)
            && !self.chat.status().menu
            && self.aside.is_none()
            && !self.chat.has_unsent_input(self.input.input_count())
            && self.input_box().is_some_and(empty)
            && self.in_box() == Some(InBox::Empty)
    }

    fn asks_look(&mut self, screen: &str) -> Vec<ApprovalEvent> {
        let boxed = self.box_on_screen;
        self.asks.on_screen(screen, boxed, Instant::now(), now_ms())
    }

    fn tell_of_asks(&mut self, events: Vec<ApprovalEvent>) {
        if !events.is_empty() {
            self.send_approval_events(events);
        }
    }

    /// `approvals_again`, by id.
    fn waiting_approvals(&self) -> Vec<String> {
        let again = self.approvals_again().into_iter();
        again
            .filter_map(|event| match event {
                ApprovalEvent::Request { info, .. } => info.approval_id,
                _ => None,
            })
            .collect()
    }

    /// Reads the approvals directory and what the screen says of the dialogs,
    /// and reports what happened.
    fn poll_approvals(&mut self) {
        if super::test_hooks::approvals_held() {
            return;
        }
        let connected = self.conn.as_ref().is_some_and(|c| !c.tx.is_closed());
        let Some(a) = self.approvals.as_mut() else {
            return;
        };
        let evidence = std::mem::take(&mut self.approval_evidence);
        if let Some(ChatAdapter::Claude(claude)) = &self.adapter {
            a.asks_less = claude.asks_less();
        }
        let mut events = a.poll(connected, evidence);
        if matches!(self.adapter, Some(ChatAdapter::Claude(_))) {
            events.extend(a.on_screen(self.claudes_dialog, self.box_on_screen));
        }
        let hint = a.take_answer_hint();
        for id in a.take_gone() {
            self.approval_over(&id);
        }
        self.send_approval_events(events);
        if hint {
            self.answer_hint();
        }
    }

    /// A tool like a waiting approval's call ran: the terminal is told how
    /// to say it was answered there (nothing ends the wait by itself).
    fn answer_hint(&mut self) {
        self.send(&WorkerMsg::Notice {
            text: super::worker_protocol::ANSWER_HINT.into(),
        });
    }

    /// The approval and its dialog are over: they hold no prompt any more.
    fn approval_over(&mut self, request_id: &str) {
        let asked = self.open_approvals.remove(request_id) == Some(true);
        let more = self.open_approvals.values().any(|asks| *asks);
        if let Some(ChatAdapter::Claude(claude)) = self.adapter.as_mut()
            && asked
            && !more
        {
            claude.questions_over();
        }
    }

    fn send_approval_events(&mut self, events: Vec<ApprovalEvent>) {
        // Codex reports no permission wait of its own: the approvals the
        // worker reports open (waiting for a remote answer) and the ones it
        // gave back to Codex's own dialog are its waiting status, applied
        // once per batch so a release never flaps it to working.
        for event in &events {
            match event {
                ApprovalEvent::Request {
                    request_id, info, ..
                } => {
                    let asks = info.questions.is_some() || info.plan.is_some();
                    // Codex doesn't wait for this one, and nothing else does.
                    if info.tool != crate::chat::codex::async_questions::TOOL {
                        self.open_approvals.insert(request_id.clone(), asks);
                    }
                }
                ApprovalEvent::Closed { request_id, .. }
                | ApprovalEvent::Applied { request_id, .. } => {
                    // Its dialog may be up still, and holds until it is gone.
                    let stands = |a: &Approvals| a.stands(request_id);
                    if !self.approvals.as_ref().is_some_and(stands) {
                        self.approval_over(request_id);
                    }
                }
                ApprovalEvent::AutoAllowed { .. }
                | ApprovalEvent::Rules(_)
                | ApprovalEvent::RuleRevoked { .. }
                | ApprovalEvent::RuleNotKept { .. }
                | ApprovalEvent::Busy { .. }
                | ApprovalEvent::Answers { .. } => {}
                // The agent's records of it pair with it, here as at the broker.
                ApprovalEvent::Typed {
                    request_id,
                    text,
                    at_ms,
                } => {
                    let id = Some(request_id.clone());
                    self.chat.delivered_write(text, *at_ms, Instant::now(), id);
                }
            }
        }
        self.latch_dialogs();
        for event in events {
            let message = match event {
                ApprovalEvent::Request {
                    request_id,
                    waited_ms,
                    info,
                } => WorkerMsg::ApprovalRequest {
                    request_id,
                    approval_id: info.approval_id,
                    waited_ms,
                    tool: info.tool,
                    summary: info.summary,
                    always_rules: info.always_rules,
                    questions: info.questions,
                    plan: info.plan,
                },
                ApprovalEvent::Closed { request_id, reason } => {
                    WorkerMsg::ApprovalClosed { request_id, reason }
                }
                ApprovalEvent::Applied {
                    request_id,
                    outcome,
                } => WorkerMsg::ApprovalApplied {
                    request_id,
                    outcome,
                },
                ApprovalEvent::AutoAllowed {
                    request_id,
                    rule_id,
                    tool,
                    summary,
                } => WorkerMsg::ApprovalAutoAllowed {
                    request_id,
                    rule_id,
                    tool,
                    summary,
                },
                ApprovalEvent::Rules(rules) => WorkerMsg::ApprovalRules { rules },
                ApprovalEvent::RuleRevoked { rule_id, ok } => {
                    WorkerMsg::ApprovalRuleRevoked { rule_id, ok }
                }
                ApprovalEvent::RuleNotKept { request_id } => {
                    WorkerMsg::ApprovalRuleNotKept { request_id }
                }
                ApprovalEvent::Busy { request_id, busy } => {
                    WorkerMsg::ApprovalBusy { request_id, busy }
                }
                ApprovalEvent::Answers {
                    request_id,
                    answers,
                } => WorkerMsg::ApprovalAnswers {
                    request_id,
                    answers,
                },
                ApprovalEvent::Typed {
                    request_id,
                    text,
                    at_ms,
                } => WorkerMsg::ApprovalTyped {
                    request_id,
                    text,
                    at_ms,
                },
            };
            self.send(&message);
        }
    }

    /// A write or paste may go on: the agent runs and `input_epoch` is not
    /// older than the current epoch (a newer one becomes current, but for
    /// `OWN_EPOCH`). The epoch it goes under.
    fn admit(&mut self, input_epoch: u64) -> Result<u64> {
        if self.exited.is_some() {
            bail!("the agent exited");
        }
        if input_epoch < self.input.input_epoch() {
            return Err(anyhow!(StaleEpoch));
        }
        if input_epoch != OWN_EPOCH {
            self.input.raise_input_epoch(input_epoch);
        }
        Ok(input_epoch)
    }

    fn refused(&mut self, seq: u64, error: anyhow::Error) {
        if error.is::<StaleEpoch>() {
            self.dropped += 1;
            self.send(&dropped(seq));
        } else {
            self.send(&failed(seq, error.to_string()));
        }
    }

    /// Input went to the agent: its next signed-out line is an answer.
    fn input_sent(&mut self) {
        if let Some(watch) = self.sign_in_watch.as_mut() {
            watch.input();
        }
    }

    /// A `model` switch (designs/agent-auth.md §5): only a model the
    /// record offers, typed as keys under the write rules.
    fn switch_model(
        &mut self,
        seq: u64,
        model: String,
        input_epoch: u64,
        not_after: Option<u64>,
        command: Option<String>,
    ) {
        if !self.record.models.contains(&model) {
            self.send(&failed(seq, super::session_model::NOT_OFFERED.into()));
            return;
        }
        if let Err(error) = self.admit(input_epoch) {
            self.refused(seq, error);
            return;
        }
        let keys = super::session_model::keys(&model);
        let enter_after = super::session_model::ENTER_AFTER;
        match self
            .input
            .keys_fenced(&keys, input_epoch, seq, not_after, enter_after)
        {
            Ok(()) => {
                self.model_writes.insert(seq, (model, command));
                self.input_sent();
            }
            Err(error) => self.send(&failed(seq, error.to_string())),
        }
    }

    /// The switch to `model` was written: the record keeps it, before the
    /// broker hears of it.
    fn model_switched(&mut self, model: String) {
        self.record.model = Some(model);
        if let Err(error) = write_record(&self.options.state, &self.record) {
            eprintln!("atem worker: could not record the model: {error}");
        }
    }

    /// The agent is signed out (`needed`) or answered normally since: kept
    /// in the record, then told to the broker.
    fn set_sign_in(&mut self, needed: bool) {
        if self.record.sign_in == needed {
            return;
        }
        self.record.sign_in = needed;
        if let Err(error) = write_record(&self.options.state, &self.record) {
            eprintln!("atem worker: could not record the sign-in state: {error}");
        }
        self.send(&WorkerMsg::SignIn { needed });
    }

    fn set_activity(&mut self, state: Activity) {
        if self.activity == state {
            return;
        }
        self.activity = state;
        self.send(&WorkerMsg::Activity { state });
    }

    /// Reads the chat adapter (in the App's order: events, the log, then turn
    /// ends), keeps the activity from it and forwards what it read.
    fn poll_chat(&mut self) {
        let evidence = self.approvals.is_some();
        if !self.asks_on_screen() {
            self.answer_from = None;
        }
        let codex = matches!(self.adapter, Some(ChatAdapter::Codex(_)));
        let now = now_ms();
        if let Some(ChatAdapter::Codex(codex)) = self.adapter.as_mut() {
            codex.screen(self.dialog_on_screen, now);
        }
        let Some(adapter) = self.adapter.as_mut().map(ChatAdapter::get) else {
            return;
        };
        // What a turn's end leaves is a draft.
        let input_count = self.typed.sent(self.input.input_count());
        let events = adapter.poll_events();
        let mut log = adapter.poll_log();
        let capabilities = adapter.capabilities();
        let (hint, signs) = match self.adapter.as_mut() {
            Some(ChatAdapter::Codex(codex)) => (codex.take_answer_hint(), codex.take_signs()),
            _ => (false, Vec::new()),
        };
        let mut asked = Vec::new();
        let signed = !signs.is_empty();
        for sign in signs {
            asked.extend(self.asks.sign(sign, Instant::now(), now));
        }
        // The question may be on the screen already.
        if signed {
            asked.extend(self.asks_look(&self.parser.screen().contents()));
        }
        if hint {
            self.answer_hint();
        }
        let finished = match self.adapter.as_mut() {
            Some(ChatAdapter::Claude(claude)) => claude.take_finished(),
            _ => Vec::new(),
        };
        // What may end a waiting permission prompt (applied with the next
        // approvals poll): a new prompt or the turn's end, a tool refused in
        // the terminal — each stamped with when the agent reported it, so
        // it answers only a prompt opened before (one read in the same pass
        // as a newer request doesn't). Tool results are the worker's only:
        // never forwarded.
        if evidence {
            use super::worker_approvals::Evidence;
            // Codex: a new prompt or an interrupted turn end gives its
            // waiting hooks no decision (to its own dialog: the wait goes
            // on there); it may end a turn while its exec cell still waits
            // for an approval, so another turn end answers none. Claude: a
            // turn its main agent finished ends that agent's waits
            // (`take_finished`); a prompt or an interrupt ends none (a
            // background agent may ask meanwhile).
            for (session, at_ms) in finished {
                self.approval_evidence.push(Evidence::TurnEnded {
                    interrupted: false,
                    session: Some(session),
                    at_ms: Some(at_ms),
                });
            }
            for e in events.iter().filter(|_| codex) {
                if let AgentEvent::PromptSubmitted { at_ms, .. } = e {
                    self.approval_evidence.push(Evidence::TurnEnded {
                        interrupted: false,
                        session: None,
                        at_ms: *at_ms,
                    });
                }
            }
            for item in &log {
                match item {
                    LogItem::TurnEnded {
                        outcome: crate::chat::adapter::Outcome::Interrupted,
                        at_ms,
                        ..
                    } if codex => self.approval_evidence.push(Evidence::TurnEnded {
                        interrupted: true,
                        session: None,
                        at_ms: (*at_ms != 0).then_some(*at_ms),
                    }),
                    LogItem::ToolResult {
                        tool_name,
                        input,
                        kind,
                        text,
                        at_ms,
                    } => {
                        if let Ok(input) = serde_json::from_str(input) {
                            self.approval_evidence.push(Evidence::Tool {
                                tool_name: tool_name.clone(),
                                input,
                                kind: *kind,
                                text: text.clone(),
                                at_ms: *at_ms,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
        // A command's own message comes before what it does (another
        // conversation, a turn).
        self.commands.read(&events, &log);
        self.command_looked();
        let workers_only = |item: &LogItem| {
            matches!(
                item,
                LogItem::ToolResult { .. }
                    | LogItem::UnknownCommand { .. }
                    | LogItem::Queued { .. }
            )
        };
        log.retain(|item| match item {
            LogItem::Backfill(inner) => !workers_only(inner),
            _ => !workers_only(item),
        });
        if self.sign_in_watch.is_some()
            && let Some(needed) = log.iter().rev().find_map(SignInWatch::chat)
        {
            self.set_sign_in(needed);
        }
        let (ends, others): (Vec<_>, Vec<_>) = events
            .iter()
            .cloned()
            .partition(|e| matches!(e, AgentEvent::TurnEnded { .. }));
        for event in others {
            self.chat.on_event(event, now, input_count);
        }
        for item in &log {
            if !matches!(item, LogItem::Problem { .. }) {
                self.chat.on_log(item.clone(), now, input_count);
            }
        }
        for event in ends {
            self.chat.on_event(event, now, input_count);
        }
        self.chat.tick(Instant::now());
        self.chat.delivery_tick(Instant::now(), now);
        let changed = capabilities != self.capabilities;
        self.capabilities = capabilities;
        self.chat_backlog.push(events, log, input_count);
        self.flush_chat(changed);
        let state = if self.capabilities.chat_v1 {
            match self.chat.status().state {
                State::Ready => Activity::Ready,
                State::Working => Activity::Working,
                State::Waiting => Activity::Waiting,
                State::Unknown => Activity::Unknown,
            }
        } else {
            Activity::Unknown
        };
        self.set_activity(state);
        // A dialog answered now lets prompts through again.
        self.hold_prompts();
        self.tell_of_asks(asked);
    }

    /// What the adapter's chat can't provide (`Capabilities::unavailable`).
    fn unavailable(&self) -> Vec<String> {
        self.capabilities
            .unavailable
            .iter()
            .map(|s| s.to_string())
            .collect()
    }

    /// Sends the held chat batches (or, when `always`, at least the
    /// capability) to a connected broker.
    fn flush_chat(&mut self, always: bool) {
        let Some(conn) = &self.conn else { return };
        let chunks = self.chat_backlog.take();
        if always && chunks.is_empty() {
            conn.send(&WorkerMsg::Chat {
                events: Vec::new(),
                log: Vec::new(),
                input_count: self.input.input_count(),
                chat_v1: self.capabilities.chat_v1,
                reason: self.capabilities.reason.clone(),
                unavailable: self.unavailable(),
                gap: 0,
            });
        }
        for chunk in chunks {
            conn.send(&WorkerMsg::Chat {
                events: chunk.events,
                log: chunk.log,
                input_count: chunk.input_count,
                chat_v1: self.capabilities.chat_v1,
                reason: self.capabilities.reason.clone(),
                unavailable: self.unavailable(),
                gap: chunk.gap,
            });
        }
    }
}

/// The worker's whole retained chat history (500 messages / 8 MiB) cut
/// for the line bound: `chat_history_part`s with the older messages, then
/// `last` with the newest.
fn history_lines(
    chat: &ChatSession,
    last: impl FnOnce(Vec<crate::chat::session::ChatMessage>) -> WorkerMsg,
) -> Vec<WorkerMsg> {
    use super::worker_chat::{SNAPSHOT_CHUNK_BYTES, split_history};
    use crate::chat::session::{MAX_HISTORY_BYTES, MAX_HISTORY_MESSAGES};
    let history = chat.history(None, MAX_HISTORY_MESSAGES, MAX_HISTORY_BYTES);
    let mut runs = split_history(history, SNAPSHOT_CHUNK_BYTES);
    let newest = runs.pop().unwrap_or_default();
    let mut lines: Vec<WorkerMsg> = runs
        .into_iter()
        .map(|history| WorkerMsg::ChatHistoryPart { history })
        .collect();
    lines.push(last(newest));
    lines
}

/// The `chat_snapshot` a broker gets on connecting (with the parts ahead
/// of it): the chat's state and its whole retained history, approval
/// cards included, those of `waiting` still open.
pub(super) fn snapshot_messages(
    chat: &ChatSession,
    input_count: u64,
    chat_v1: bool,
    reason: Option<String>,
    unavailable: Vec<String>,
    waiting: Vec<String>,
) -> Vec<WorkerMsg> {
    let mut snapshot = chat.snapshot(0, 0);
    history_lines(chat, move |history| {
        snapshot.history = history;
        WorkerMsg::ChatSnapshot {
            snapshot,
            input_count,
            chat_v1,
            reason,
            unavailable,
            waiting,
        }
    })
}

/// The answer to `request_chat_history`.
pub(super) fn history_messages(chat: &ChatSession) -> Vec<WorkerMsg> {
    let mut snapshot = chat.snapshot(0, 0);
    history_lines(chat, move |history| {
        snapshot.history = history;
        WorkerMsg::ChatHistory { snapshot }
    })
}

/// A write refused for its stale input epoch.
#[derive(Debug)]
struct StaleEpoch;

impl std::fmt::Display for StaleEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("stale input epoch")
    }
}

impl std::error::Error for StaleEpoch {}

/// Input consumed after one released waiting hooks (`Worker::consuming`).
struct Consume {
    until: Instant,
    /// The released hooks.
    ids: Vec<String>,
}

/// The sequence number of the keys the worker presses itself.
const OWN_KEYS: u64 = u64::MAX;

/// That of a `!` command's `!`.
const SIGN: u64 = u64::MAX - 1;

/// The input epoch of what no change of control drops: the worker's own keys and
/// chat messages.
const OWN_EPOCH: u64 = u64::MAX;

fn written(seq: u64, bytes_written: usize) -> WorkerMsg {
    WorkerMsg::WriteResult {
        seq,
        ok: true,
        bytes_written,
        dropped: false,
        no_effect: false,
        consumed: false,
        error: None,
    }
}

/// Whether the write `seq` of `bytes` is one more terminal input: it may leave a
/// draft, and wasn't counted yet (`broker_gone`).
fn counts(seq: u64, bytes: &str) -> bool {
    seq != OWN_KEYS && write_bytes(bytes).is_ok_and(|b| crate::pty_session::may_leave_a_draft(&b))
}

/// Input consumed (nothing written) because it handed a waiting approval to
/// the agent's own dialog, or would have answered that dialog: `why`.
fn consumed(seq: u64, why: &str) -> WorkerMsg {
    WorkerMsg::WriteResult {
        seq,
        ok: false,
        bytes_written: 0,
        dropped: false,
        no_effect: true,
        consumed: true,
        error: Some(why.into()),
    }
}

fn dropped(seq: u64) -> WorkerMsg {
    WorkerMsg::WriteResult {
        seq,
        ok: false,
        bytes_written: 0,
        dropped: true,
        no_effect: false,
        consumed: false,
        error: None,
    }
}

/// A write refused before anything was queued (no effect).
fn failed(seq: u64, error: String) -> WorkerMsg {
    WorkerMsg::WriteResult {
        seq,
        ok: false,
        bytes_written: 0,
        dropped: false,
        no_effect: true,
        consumed: false,
        error: Some(error),
    }
}

/// Listens on `socket` (0600) in a private directory (0700): a dead socket
/// there is replaced, a live one is `AddrInUse`.
pub fn listen(socket: &Path) -> std::io::Result<UnixListener> {
    let uid = unsafe { libc::getuid() };
    let dir = socket
        .parent()
        .ok_or_else(|| std::io::Error::other("the socket path has no directory"))?;
    if let Some(parent) = dir.parent()
        && parent.file_name().is_some_and(|name| name == "atem")
    {
        crate::daemon::prepare_socket_dir(parent, uid)?;
    }
    crate::daemon::prepare_socket_dir(dir, uid)?;
    crate::daemon::listen_replacing_dead(socket)
}

/// `atem worker --state <dir> --session <id>`: reads the broker's spec,
/// starts the agent when the broker sends `start`, and serves until done.
pub async fn run_worker(state: PathBuf, session_id: String) -> Result<()> {
    if SessionId::parse(&session_id).is_none() {
        bail!("{session_id:?} is not a session id");
    }
    let pid = std::process::id();
    let start_time =
        process_start_time(pid).ok_or_else(|| anyhow!("cannot read this process's start time"))?;
    private_dir(&workers_dir(&state))?;
    let Some(lock) = crate::daemon::lock_exclusive_with_pid(&lock_path(&state, &session_id))?
    else {
        eprintln!("atem worker: another worker serves {session_id}; exiting");
        return Ok(());
    };
    let spec = read_spec(&state, &session_id)?;
    let _ = std::fs::remove_file(spec_path(&state, &session_id));
    // It will hold the account's credential (designs/agent-auth.md §2).
    if spec.credentials {
        super::worker_creds::harden();
    }
    let listener = listen(&spec.socket)?;
    eprintln!(
        "atem worker (pid {pid}) for {session_id} ({}) listening on {}",
        spec.provider,
        spec.socket.display()
    );
    let chat_root = crate::chat::claude::hooks::session_dir_root();
    let socket = spec.socket.clone();
    // Approvals as config.toml says at this launch.
    let config = crate::config::AtemConfig::config_path();
    let approvals = |agent| crate::chat::approvals::enabled(&config, agent);
    let options = WorkerOptions {
        state: state.clone(),
        pid,
        start_time,
        chat_root,
        logs: logs_dir(&state),
        uid: unsafe { libc::getuid() },
        first_connect: Duration::from_secs(30),
        linger: crate::session::EXITED_KEEP,
        claude_approvals: approvals(Agent::Claude),
        approval_script: approvals(Agent::Codex).then(crate::chat::codex::script_path),
        atem: crate::daemon::own_program().context("cannot find this program's path")?,
        creds: super::worker_creds::WorkerCreds::host(session_id.to_string()),
    };
    let served = serve(spec, listener, options).await;
    if std::fs::symlink_metadata(&socket).is_ok_and(|m| {
        use std::os::unix::fs::FileTypeExt;
        m.file_type().is_socket()
    }) {
        let _ = std::fs::remove_file(&socket);
    }
    let _ = lock.clear_pid();
    eprintln!("atem worker (pid {pid}) for {session_id} exiting");
    // Released (a broker heard the exit) or never started: nothing to adopt,
    // so the lock and log go too. A record that stays keeps them.
    if !record_path(&state, &session_id).exists() {
        remove_leftovers(&state, &session_id);
    }
    served
}

/// Why chat prompts are held, and whether every one (and every `model`
/// switch) is: an approval always; a question shown while the agent may
/// read ready (`ready_question`) too; any other question holds mid-turn messages
/// only.
fn holds(approval: bool, question: bool, ready_question: bool) -> (Option<Held>, bool) {
    if approval {
        (Some(Held::Approval), true)
    } else if question || ready_question {
        (Some(Held::Question), ready_question)
    } else {
        (None, false)
    }
}

/// A broker line that may carry a credential leaves no copy in the
/// worker's line buffer: wiped after decoding whatever the outcome, and
/// copied (the old buffer wiped) when it grows.
#[cfg(test)]
mod cred_line_tests {
    use super::*;
    use crate::runtime::worker_protocol::{CredentialKind, WireCredential, encode_broker};

    const SECRET: &str = "sk-ant-dummy-line-0001";

    fn credential_line(value: &str) -> String {
        encode_broker(&BrokerMsg::Credential {
            seq: 1,
            credential: WireCredential {
                kind: CredentialKind::ApiKey,
                upstream: "https://api.anthropic.com".into(),
                value: value.to_string().into(),
            },
        })
    }

    /// Decoded or not (a value out of its form, a broken line), the bytes
    /// are zero afterwards.
    #[test]
    fn a_credential_line_is_wiped_whatever_its_decoding() {
        let good = credential_line(SECRET);
        let bad = credential_line(&format!("{SECRET} with a space"));
        let broken = good.replace("\"seq\":1", "\"seq\":\"x\"");
        for (line, decodes) in [(good, true), (bad, false), (broken, false)] {
            let mut bytes = line.into_bytes();
            let decoded = decode_wiping(&mut bytes);
            assert_eq!(decoded.is_ok(), decodes);
            assert!(bytes.iter().all(|b| *b == 0), "a byte left");
        }
    }

    /// A line cut short (the end of the stream, one over `MAX_LINE`) is
    /// wiped before the read returns.
    #[tokio::test]
    async fn a_cut_line_is_wiped() {
        let cut = credential_line(SECRET);
        let cut = &cut[..cut.len() - 5];
        let mut reader = tokio::io::BufReader::new(cut.as_bytes());
        let mut line = Vec::new();
        assert!(!read_line_wiping(&mut reader, &mut line).await.unwrap());
        assert!(line.is_empty());
        assert!(line.capacity() > 0);
        // SAFETY: within the capacity the read wrote; checks it was wiped.
        let held = unsafe { std::slice::from_raw_parts(line.as_ptr(), cut.len()) };
        assert!(held.iter().all(|b| *b == 0), "the cut line's bytes left");
        let long = format!("{}{}", credential_line(SECRET), "x".repeat(MAX_LINE));
        let mut reader = tokio::io::BufReader::new(long.as_bytes());
        let mut line = Vec::with_capacity(MAX_LINE + 64 * 1024);
        assert!(read_line_wiping(&mut reader, &mut line).await.unwrap());
        let over = "y".repeat(MAX_LINE + 10);
        let mut reader = tokio::io::BufReader::new(over.as_bytes());
        assert!(read_line_wiping(&mut reader, &mut line).await.is_err());
        assert!(line.is_empty());
        let held = unsafe { std::slice::from_raw_parts(line.as_ptr(), MAX_LINE) };
        assert!(held.iter().all(|b| *b == 0), "the long line's bytes left");
    }

    /// A line longer than the buffer moves to a larger one, the old one
    /// wiped; read lines come out whole, the previous line's bytes wiped
    /// before the next is read.
    #[tokio::test]
    async fn reading_a_longer_line_moves_it() {
        let long = credential_line(&"k".repeat(4000));
        let input = format!("{}{long}", credential_line(SECRET));
        let mut reader = tokio::io::BufReader::with_capacity(64, input.as_bytes());
        let mut line = Vec::with_capacity(16);
        assert!(read_line_wiping(&mut reader, &mut line).await.unwrap());
        assert_eq!(line, credential_line(SECRET).as_bytes());
        assert!(line.capacity() >= line.len());
        assert!(read_line_wiping(&mut reader, &mut line).await.unwrap());
        assert_eq!(line, long.as_bytes());
        assert!(!read_line_wiping(&mut reader, &mut line).await.unwrap());
    }
}

#[cfg(test)]
mod approval_settings_tests {
    use super::*;

    fn spec(provider: &str) -> WorkerSpec {
        WorkerSpec {
            group_id: None,
            session_id: SessionId::new().to_string(),
            process_gen: uuid::Uuid::new_v4().to_string(),
            provider: provider.into(),
            args: Vec::new(),
            cwd: PathBuf::from("/"),
            rows: 24,
            cols: 80,
            socket: PathBuf::from("/nonexistent.sock"),
            repo_key: None,
            workspace_id: None,
            dir_id: None,
            no_repo_config: false,
            model: None,
            models: Vec::new(),
            credentials: false,
            profile_id: None,
        }
    }

    fn settings(launch: &Launch) -> serde_json::Value {
        let at = launch.args.iter().position(|a| a == "--settings").unwrap();
        serde_json::from_str(&std::fs::read_to_string(&launch.args[at + 1]).unwrap()).unwrap()
    }

    /// `[claude] approvals_hook = false`: chat hooks only, nothing watched.
    #[test]
    fn claude_approvals_follow_the_setting() {
        let root = tempfile::tempdir().unwrap();
        for on in [true, false] {
            let launch = agent_command(
                &spec("claude"),
                Some(&[]),
                root.path(),
                None,
                on,
                None,
                None,
            )
            .unwrap();
            let v = settings(&launch);
            assert_eq!(v["hooks"].get("PermissionRequest").is_some(), on);
            assert_eq!(launch.approvals.is_some(), on);
            assert!(v["hooks"].get("Stop").is_some());
        }
    }

    /// A clone whose agent configuration stays out: Claude Code gets
    /// `--setting-sources user --strict-mcp-config` after Atem's own
    /// `--settings`, before the profile's arguments; Codex isn't started
    /// at all (no flag of its keeps a project's configuration out); without
    /// it, neither changes.
    #[test]
    fn a_clone_without_its_agent_configuration_gets_the_flags() {
        let root = tempfile::tempdir().unwrap();
        let mut off = spec("claude");
        off.no_repo_config = true;
        off.args = vec!["--model".into(), "x".into()];
        let launch = agent_command(&off, Some(&[]), root.path(), None, true, None, None).unwrap();
        let at = launch
            .args
            .iter()
            .position(|a| a == "--setting-sources")
            .expect("the flags");
        assert_eq!(
            launch.args[at..at + 3],
            ["--setting-sources", "user", "--strict-mcp-config"]
        );
        assert!(at > launch.args.iter().position(|a| a == "--settings").unwrap());
        assert!(at < launch.args.iter().position(|a| a == "--model").unwrap());
        let on = agent_command(
            &spec("claude"),
            Some(&[]),
            root.path(),
            None,
            true,
            None,
            None,
        )
        .unwrap();
        assert!(
            !on.args
                .iter()
                .any(|a| a == "--setting-sources" || a == "--strict-mcp-config")
        );
        let mut codex = spec("codex");
        let launch = agent_command(&codex, Some(&[]), root.path(), None, true, None, None).unwrap();
        assert!(launch.args.is_empty(), "{:?}", launch.args);
        codex.no_repo_config = true;
        let refused = agent_command(&codex, Some(&[]), root.path(), None, true, None, None)
            .err()
            .expect("Codex refused");
        assert_eq!(
            refused.to_string(),
            crate::runtime::workspace_launch::CODEX_REPO_CONFIG_OFF
        );
    }

    /// A Codex `credentials` session: its key proxy's provider arguments
    /// last, after `CODEX_CLI_ARGS` and the spec's; none starts without
    /// them.
    #[test]
    fn a_codex_credentials_session_gets_its_provider_last() {
        let root = tempfile::tempdir().unwrap();
        let mut codex = spec("codex");
        codex.credentials = true;
        codex.args = vec!["-m".into(), "o3".into()];
        let refused = agent_command(&codex, Some(&[]), root.path(), None, true, None, None)
            .err()
            .expect("no provider, no start");
        assert!(refused.to_string().contains("key proxy"), "{refused}");
        let env = [(OsString::from("CODEX_CLI_ARGS"), OsString::from("--search"))];
        let proxy = [
            "--no-daemon".to_string(),
            "-c".into(),
            "model_provider=\"atem_x\"".into(),
        ];
        let launch = agent_command(
            &codex,
            Some(&env),
            root.path(),
            None,
            true,
            None,
            Some(&proxy),
        )
        .unwrap();
        assert_eq!(
            launch.args,
            [
                "--search",
                "-m",
                "o3",
                "--no-daemon",
                "-c",
                "model_provider=\"atem_x\""
            ]
        );
    }

    /// Codex approvals off: no stable script, no session directory.
    #[test]
    fn codex_approvals_only_when_consented() {
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("hooks").join("approval-hook.sh");
        let off = agent_command(
            &spec("codex"),
            Some(&[]),
            root.path(),
            None,
            true,
            None,
            None,
        )
        .unwrap();
        assert!(off.approvals.is_none() && off.adapter.is_none());
        assert!(!script.exists());
        let on = agent_command(
            &spec("codex"),
            Some(&[]),
            root.path(),
            None,
            true,
            Some(&script),
            None,
        )
        .unwrap();
        assert!(matches!(on.adapter, Some(ChatAdapter::Codex(_))));
        let dir = on.approvals.clone().unwrap().0;
        assert!(dir.join("events").is_dir());
        assert!(script.exists());
        // The adapter owns the session directory.
        drop(on);
        assert!(!dir.exists());
    }

    /// `[codex] hooks = true` (a script): the worker merges every hook into
    /// the launch's CODEX_HOME itself, never asking; unset or false (no
    /// script): nothing written. A failed merge is a notice, Codex starts.
    #[test]
    fn a_consented_codex_launch_merges_the_hooks_itself() {
        let root = tempfile::tempdir().unwrap();
        let script = root.path().join("hooks").join("approval-hook.sh");
        let home = root.path().join("codex-home");
        let env = [(OsString::from("CODEX_HOME"), home.clone().into_os_string())];
        let hooks = home.join("hooks.json");
        let off = agent_command(
            &spec("codex"),
            Some(&env),
            root.path(),
            None,
            true,
            None,
            None,
        )
        .unwrap();
        assert!(off.notice.is_none());
        assert!(!home.exists(), "never written without consent");
        let on = agent_command(
            &spec("codex"),
            Some(&env),
            root.path(),
            None,
            true,
            Some(&script),
            None,
        )
        .unwrap();
        assert!(on.notice.is_none(), "{:?}", on.notice);
        let text = std::fs::read_to_string(&hooks).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        for event in crate::chat::codex::EVENTS {
            assert!(v["hooks"][event].is_array(), "{event}");
        }
        // idempotent
        drop(on);
        let again = agent_command(
            &spec("codex"),
            Some(&env),
            root.path(),
            None,
            true,
            Some(&script),
            None,
        )
        .unwrap();
        assert!(again.notice.is_none());
        assert_eq!(std::fs::read_to_string(&hooks).unwrap(), text);
        // a file it can't merge: left as it is, a notice, chat still set up
        std::fs::write(&hooks, "not json").unwrap();
        let bad = agent_command(
            &spec("codex"),
            Some(&env),
            root.path(),
            None,
            true,
            Some(&script),
            None,
        )
        .unwrap();
        assert!(
            bad.notice
                .as_deref()
                .is_some_and(|n| n.contains("hooks.json"))
        );
        assert!(matches!(bad.adapter, Some(ChatAdapter::Codex(_))));
        assert_eq!(std::fs::read_to_string(&hooks).unwrap(), "not json");
    }
}

#[cfg(test)]
mod hold_tests {
    use super::*;

    /// An approval holds every chat prompt and `model` switch; a question
    /// shown while the agent may read ready (Codex's plan and rate-limit
    /// prompts) too; any other question mid-turn messages only.
    #[test]
    fn what_each_sign_holds() {
        assert_eq!(holds(false, false, false), (None, false));
        assert_eq!(holds(true, false, false), (Some(Held::Approval), true));
        assert_eq!(holds(true, true, true), (Some(Held::Approval), true));
        assert_eq!(holds(false, true, false), (Some(Held::Question), false));
        assert_eq!(holds(false, true, true), (Some(Held::Question), true));
        assert_eq!(holds(false, false, true), (Some(Held::Question), true));
    }
}
