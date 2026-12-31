//! The broker's side of workers: start one (`spawn`), find and verify the
//! ones that survived an earlier broker (`adopt`), and talk to one
//! (`WorkerHandle`).
//!
//! A worker is adopted only when its `hello` names the session id and
//! process generation of its record and its pid's start time, read from the
//! OS, equals the recorded one — never on a pid alone, which the OS reuses.
//! Anything else leaves the record for the user (`atem agent stop`) and
//! reports the session `recovery_required`; a worker that is gone with its
//! agent is `interrupted` (or `exited`, when it recorded the agent's exit).
//! Nothing is ever restarted or replayed.

use super::protocol::LaunchEnv;
use super::worker::{ANOTHER_BROKER, read_record, socket_dir, workers_dir, write_spec};
use super::worker_protocol::{
    BrokerMsg, MAX_LINE, WorkerMsg, WorkerRecord, WorkerSpec, decode_worker, encode_broker,
};
use crate::session::SessionId;
use crate::session_protocol::wire::ApprovalAnswer;
use anyhow::{Result, anyhow, bail};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

/// How long a broker waits for a worker's `hello`.
const HELLO_WAIT: Duration = Duration::from_secs(10);
/// Worker messages a broker holds before the worker's stream waits.
const EVENT_QUEUE: usize = 1024;

/// When process `pid` started, as the OS reports it: Linux `/proc/<pid>/stat`
/// field 22 (clock ticks since boot), macOS `proc_pidinfo` (microseconds
/// since the epoch). `None` when the process is gone or can't be read.
pub fn process_start_time(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_stat_start_time(&stat)
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: the buffer is a proc_bsdinfo of the size passed.
        let written = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if written != size {
            return None;
        }
        Some(
            info.pbi_start_tvsec
                .saturating_mul(1_000_000)
                .saturating_add(info.pbi_start_tvusec),
        )
    }
}

/// Process `pid`'s parent pid and command name, as the OS reports them
/// (Linux `/proc/<pid>/stat`, macOS `proc_pidinfo`). `None` when the
/// process is gone or can't be read.
pub fn process_parent_and_name(pid: u32) -> Option<(u32, String)> {
    if pid == 0 {
        return None;
    }
    #[cfg(target_os = "linux")]
    {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        parse_stat_parent_and_name(&stat)
    }
    #[cfg(target_os = "macos")]
    {
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: the buffer is a proc_bsdinfo of the size passed.
        let written = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        if written != size {
            return None;
        }
        let name: String = info
            .pbi_comm
            .iter()
            .take_while(|c| **c != 0)
            .map(|c| *c as u8 as char)
            .collect();
        Some((info.pbi_ppid, name))
    }
}

pub fn ancestors(pid: u32, limit: usize) -> Vec<u32> {
    ancestors_with(pid, limit, |p| {
        process_parent_and_name(p).map(|(parent, _)| parent)
    })
}

fn ancestors_with(
    mut pid: u32,
    limit: usize,
    mut parent: impl FnMut(u32) -> Option<u32>,
) -> Vec<u32> {
    let mut result = Vec::new();
    while pid != 0 && result.len() < limit && !result.contains(&pid) {
        result.push(pid);
        let Some(next) = parent(pid) else {
            break;
        };
        pid = next;
    }
    result
}

/// Field 4 (`ppid`) and the name (field 2, in parentheses) of a
/// `/proc/<pid>/stat` line.
pub fn parse_stat_parent_and_name(stat: &str) -> Option<(u32, String)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let name = stat.get(open + 1..close)?.to_string();
    let ppid = stat[close + 1..]
        .split_ascii_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some((ppid, name))
}

/// Field 22 (`starttime`) of a `/proc/<pid>/stat` line. The command name
/// (field 2) is in parentheses and may hold spaces and parentheses itself,
/// so fields are counted after its last `)`.
pub fn parse_stat_start_time(stat: &str) -> Option<u64> {
    let rest = &stat[stat.rfind(')')? + 1..];
    // Field 3 (state) is the first after the name: field 22 is the 20th.
    rest.split_ascii_whitespace().nth(19)?.parse().ok()
}

/// Where workers live and what runs them.
#[derive(Clone, Debug)]
pub struct WorkerPaths {
    /// The `atem` executable.
    pub exe: PathBuf,
    /// The broker's state dir (`<state>/workers/`).
    pub state: PathBuf,
    /// The sockets' directory.
    pub socket_dir: PathBuf,
}

impl WorkerPaths {
    pub fn new(state: &Path, runtime_dir: Option<OsString>) -> Result<Self> {
        Ok(Self {
            exe: std::env::current_exe()?,
            state: state.to_path_buf(),
            socket_dir: socket_dir(state, runtime_dir),
        })
    }
}

/// A new session for `spawn`.
#[derive(Clone, Debug)]
pub struct SpawnRequest {
    pub session_id: SessionId,
    /// UUID v4.
    pub process_gen: String,
    pub provider: crate::session::Provider,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub rows: u16,
    pub cols: u16,
    /// Outside every root, `cwd`'s repo key as the launch read it; none
    /// when Git didn't answer. In a workspace, [`SpawnWorkspace::repo`].
    pub repo_key: Option<String>,
    /// The workspace `cwd` is (designs/agent-workspaces.md §5); none for a
    /// local launch outside every root.
    pub workspace: Option<SpawnWorkspace>,
    /// The group the launch named (its id; designs/groups.md §4).
    pub group_id: Option<String>,
    /// The repo's own agent configuration stays out (§5).
    pub no_repo_config: bool,
    /// The model it launches with (in `args` already) and the models its
    /// profile offers (designs/agent-auth.md §2, §5); none and empty for a
    /// local launch.
    pub model: Option<String>,
    pub models: Vec<String>,
    /// The `credentials` launch mode (designs/agent-auth.md §2): its worker
    /// runs the session's key proxy, the credential handed over in `start`.
    pub credentials: bool,
    /// The rows its first credential was read from: its session's
    /// refreshes start from them (`cred_launch`).
    pub cred_rows: crate::creds::read::KeptRows,
    /// The profile it was launched with (a remote launch's; none for a
    /// local one): a `credentials` session's refreshes check it still
    /// lists the mode.
    pub profile_id: Option<String>,
}

/// What a session's worker is told of its workspace: its record's id, the
/// directory's repo key as the launch read it, and the directory's
/// identity, which the worker compares with its `cwd` before the agent
/// starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpawnWorkspace {
    pub id: String,
    /// None when the launch couldn't read it (ruling R10): the session has
    /// no repo key, so it is in no `groups` scope.
    pub repo: Option<String>,
    pub dir_id: super::workspaces::DirId,
}

impl SpawnWorkspace {
    pub fn of(workspace: &super::workspace_launch::ResolvedWorkspace) -> Self {
        Self {
            id: workspace.id.clone(),
            repo: workspace.repo.clone(),
            dir_id: workspace.dir_id,
        }
    }
}

/// What `hello` told about a worker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkerInfo {
    pub session_id: String,
    pub process_gen: String,
    pub pid: u32,
    pub start_time: u64,
    pub agent_pid: Option<u32>,
    pub agent_start_time: Option<u64>,
    pub offset: u64,
    pub input_epoch: u64,
    pub dropped: u64,
    pub exited: Option<String>,
    /// The worker runs a chat adapter (the session offers chat-v1).
    pub chat: bool,
    /// The worker's atem build.
    pub build: String,
    /// Its record's model, offered models and sign-in state
    /// (designs/agent-auth.md §4, §5).
    pub model: Option<String>,
    pub models: Vec<String>,
    pub sign_in: bool,
    /// It runs the session's key proxy (the `credentials` launch mode).
    pub credentials: bool,
    /// It takes commands typed from the chat.
    pub commands: bool,
    /// And `!` commands.
    pub shell: bool,
}

/// The broker's connection to one worker. Messages to it go out in the order
/// they are sent here (one writer), so a `set_epoch` before a `write`
/// reaches the worker first.
pub struct WorkerHandle {
    pub info: WorkerInfo,
    tx: mpsc::UnboundedSender<Zeroizing<String>>,
    events: mpsc::Receiver<WorkerMsg>,
}

/// A clone of a worker connection's sender, for an answer made off the
/// broker's pass (a `credentials` session's refresh): its lines go out in
/// order with the handle's own, each wiped once written.
#[derive(Clone)]
pub struct WorkerSender(mpsc::UnboundedSender<Zeroizing<String>>);

impl WorkerSender {
    /// Queues `message` (dropped when the worker is gone).
    pub fn send(&self, message: &BrokerMsg) {
        let _ = self
            .0
            .send(super::worker_protocol::encode_broker_wiped(message));
    }
}

impl std::fmt::Debug for WorkerHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WorkerHandle")
            .field("info", &self.info)
            .finish()
    }
}

/// What a paste is; the last two name their request.
#[derive(Debug, Clone, Copy)]
pub enum Pasted<'a> {
    /// A prompt, under its sender's lease or a task's.
    Prompt,
    /// A chat message to a ready agent.
    Message,
    /// A chat message into a running turn.
    MidTurn(&'a str),
    /// A command of the agent's own: its `write_result` comes once it is known
    /// what became of it.
    Command(&'a str),
}

impl WorkerHandle {
    fn send(&self, message: &BrokerMsg) -> Result<()> {
        self.tx
            .send(Zeroizing::new(encode_broker(message)))
            .map_err(|_| anyhow!("the worker for {} is gone", self.info.session_id))
    }

    /// A sender of its own for answers made off the pass.
    pub fn sender(&self) -> WorkerSender {
        WorkerSender(self.tx.clone())
    }

    /// Terminal input, written if `input_epoch` is still current at the
    /// worker's write boundary → `write_result`.
    #[cfg(test)]
    pub fn write(&self, seq: u64, bytes: &[u8], input_epoch: u64) -> Result<()> {
        self.write_until(seq, bytes, input_epoch, None, false)
    }

    /// A remote write: dropped at the worker's PTY write boundary once
    /// `not_after` (`pty_session::monotonic_ns`) has passed. With
    /// `release_approvals` (Codex) the waiting hooks get "no decision" first,
    /// and input that released one is consumed.
    pub fn write_until(
        &self,
        seq: u64,
        bytes: &[u8],
        input_epoch: u64,
        not_after: Option<u64>,
        release_approvals: bool,
    ) -> Result<()> {
        self.send(&BrokerMsg::write_until(
            seq,
            bytes,
            input_epoch,
            not_after,
            release_approvals,
        ))
    }

    /// The app's Stop: an Escape, by `write_until`'s rules.
    pub fn interrupt(
        &self,
        seq: u64,
        input_epoch: u64,
        not_after: Option<u64>,
        release_approvals: bool,
    ) -> Result<()> {
        let stop = BrokerMsg::interrupt(seq, input_epoch, not_after, release_approvals);
        self.send(&stop)
    }

    /// A bracketed paste plus Enter, under the same rule → `write_result`.
    #[cfg(test)]
    pub fn paste(&self, seq: u64, text: &str, input_epoch: u64) -> Result<()> {
        self.paste_until(seq, text, input_epoch, None, false, Pasted::Prompt)
    }

    /// `paste` with the remote write's deadline and the release (see
    /// `write_until`), of `what`.
    pub fn paste_until(
        &self,
        seq: u64,
        text: &str,
        input_epoch: u64,
        not_after: Option<u64>,
        release_approvals: bool,
        what: Pasted,
    ) -> Result<()> {
        let request_id = match what {
            Pasted::Prompt | Pasted::Message => None,
            Pasted::MidTurn(id) | Pasted::Command(id) => Some(id.to_string()),
        };
        self.send(&BrokerMsg::Paste {
            seq,
            text: text.into(),
            input_epoch,
            not_after,
            release_approvals,
            mid_turn: request_id.is_some(),
            request_id,
            message: matches!(what, Pasted::Message | Pasted::MidTurn(_)),
            command: matches!(what, Pasted::Command(_)),
        })
    }

    /// The write `seq`, sent next, goes in while a draft is set aside.
    pub fn beside_a_draft(&self, seq: u64) -> Result<()> {
        self.send(&BrokerMsg::BesideADraft { seq })
    }

    /// Closes the open menu → `write_result`.
    pub fn close_menu(&self, seq: u64) -> Result<()> {
        self.send(&BrokerMsg::CloseMenu { seq })
    }

    /// Sets the typed text aside for `messages` chat messages → `aside`.
    pub fn set_aside(&self, seq: u64, messages: usize) -> Result<()> {
        self.send(&BrokerMsg::SetAside { seq, messages })
    }

    /// The answer to a `next` of `set_aside` `seq` that no message follows.
    pub fn no_message(&self, seq: u64) -> Result<()> {
        self.send(&BrokerMsg::NoMessage { seq })
    }

    /// A `model` switch to `model` under the same rules → `write_result`;
    /// `command`: the request of a `/model` from the chat.
    pub fn model_until(
        &self,
        seq: u64,
        model: &str,
        input_epoch: u64,
        not_after: Option<u64>,
        command: Option<&str>,
    ) -> Result<()> {
        self.send(&BrokerMsg::Model {
            seq,
            model: model.into(),
            input_epoch,
            not_after,
            command: command.map(str::to_string),
        })
    }

    pub fn set_epoch(&self, epoch: u64) -> Result<()> {
        self.send(&BrokerMsg::SetInputEpoch { epoch })
    }

    pub fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        self.send(&BrokerMsg::Resize { rows, cols })
    }

    /// Stops the agent (`exited` follows); after `exited`, releases the worker.
    pub fn stop(&self) -> Result<()> {
        self.send(&BrokerMsg::Stop)
    }

    /// → `screen`
    pub fn request_screen(&self) -> Result<()> {
        self.send(&BrokerMsg::RequestScreen)
    }

    /// An app's answer to a waiting approval → `approval_applied`; `grant` is
    /// what a session rule it chose is granted under.
    pub fn approval_decision(
        &self,
        request_id: &str,
        answer: ApprovalAnswer,
        grant: super::worker_protocol::RuleGrant,
    ) -> Result<()> {
        self.send(&BrokerMsg::ApprovalDecision {
            request_id: request_id.into(),
            decision: answer.decision,
            granted_under: answer.rule_id.is_some().then_some(grant),
            rule_id: answer.rule_id,
            message: answer.message,
            answers: answer.answers,
        })
    }

    /// The person at a local frontend says the approvals were answered in
    /// the agent's own dialog.
    pub fn approvals_answered(&self) -> Result<()> {
        self.send(&BrokerMsg::ApprovalsAnswered)
    }

    /// "No decision" for one waiting approval.
    pub fn release_approval(&self, request_id: &str) -> Result<()> {
        self.send(&BrokerMsg::ReleaseApproval {
            request_id: request_id.into(),
        })
    }

    /// A copy of an approval card message for the worker's chat history.
    pub fn chat_card(&self, message: crate::chat::session::ChatMessage) -> Result<()> {
        self.send(&BrokerMsg::ChatCard { message })
    }

    /// Asks for the worker's whole retained chat history (`chat_history`).
    pub fn request_chat_history(&self) -> Result<()> {
        self.send(&BrokerMsg::RequestChatHistory)
    }

    /// Revokes one of the session's Atem session rules (r7.2).
    pub fn revoke_approval_rule(&self, rule_id: &str) -> Result<()> {
        self.send(&BrokerMsg::RevokeApprovalRule {
            rule_id: rule_id.into(),
        })
    }

    /// Drops every session rule of the session.
    pub fn revoke_all_approval_rules(&self) -> Result<()> {
        self.send(&BrokerMsg::RevokeAllApprovalRules)
    }

    /// Asks for the session's current rules (`approval_rules`).
    pub fn request_approval_rules(&self) -> Result<()> {
        self.send(&BrokerMsg::RequestApprovalRules)
    }

    /// Confirms the unconfirmed rules `rule_ids`, dropping the other
    /// unconfirmed ones (`approval_rules` follows).
    pub fn confirm_approval_rules(&self, rule_ids: Vec<String>) -> Result<()> {
        self.send(&BrokerMsg::ConfirmApprovalRules { rule_ids })
    }

    /// The worker's next message; `None` once its connection closed.
    #[cfg(test)]
    pub async fn recv(&mut self) -> Option<WorkerMsg> {
        self.events.recv().await
    }

    /// The next message already received, `Empty` when there is none yet,
    /// `Disconnected` once the connection closed and everything was read.
    pub fn try_next(&mut self) -> Result<WorkerMsg, mpsc::error::TryRecvError> {
        self.events.try_recv()
    }

    /// Connects to a worker's socket (same user; on Linux also its pid),
    /// sends `start` first when given, and verifies its `hello` against
    /// `expect`: session id, process generation, pid, and a start time equal
    /// to the OS's for that pid.
    pub async fn connect(
        socket: &Path,
        expect: &Expect,
        start: Option<Option<LaunchEnv>>,
    ) -> Result<Self> {
        let start = start.map(|env| Start {
            env,
            ..Default::default()
        });
        Self::connect_guarded(socket, expect, start, None).await
    }

    /// [`WorkerHandle::connect`] with a whole `start` (a `credentials`
    /// launch's first credential in it).
    #[cfg(test)]
    pub async fn connect_with(
        socket: &Path,
        expect: &Expect,
        start: Option<Start>,
    ) -> Result<Self> {
        Self::connect_guarded(socket, expect, start, None).await
    }

    async fn connect_guarded(
        socket: &Path,
        expect: &Expect,
        start: Option<Start>,
        guard: Option<&SpawnGuard>,
    ) -> Result<Self> {
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|e| anyhow!("cannot reach the worker at {}: {e}", socket.display()))?;
        let cred = stream.peer_cred()?;
        if cred.uid() != unsafe { libc::getuid() } {
            bail!(
                "the worker socket {} belongs to another user",
                socket.display()
            );
        }
        if let Some(pid) = cred.pid()
            && pid as u32 != expect.pid
        {
            bail!(
                "the worker socket is served by pid {pid}, not {}",
                expect.pid
            );
        }
        let (read, mut write) = stream.into_split();
        if let Some(Start {
            env,
            credential,
            mcp,
        }) = start
        {
            // Check again after connect/peer verification, at the Start boundary.
            if guard.is_some_and(|g| !g()) {
                bail!("remote launch authorization changed");
            }
            // The line may hold a credential: wiped once written.
            let line = super::worker_protocol::encode_broker_wiped(&BrokerMsg::Start {
                env,
                credential,
                mcp,
            });
            write.write_all(line.as_bytes()).await?;
        }
        let mut reader = BufReader::new(read);
        let mut line = Vec::new();
        let first = tokio::time::timeout(
            HELLO_WAIT,
            super::server::read_line_max(&mut reader, &mut line, MAX_LINE),
        )
        .await
        .map_err(|_| anyhow!("the worker didn't say hello"))??;
        if !first {
            bail!("the worker closed the connection");
        }
        let info = match decode_worker(std::str::from_utf8(&line)?).map_err(|e| anyhow!(e))? {
            WorkerMsg::Hello {
                session_id,
                process_gen,
                pid,
                start_time,
                agent_pid,
                agent_start_time,
                offset,
                input_epoch,
                dropped,
                exited,
                chat,
                build,
                model,
                models,
                sign_in,
                credentials,
                commands,
                shell,
            } => WorkerInfo {
                session_id,
                process_gen,
                pid,
                start_time,
                agent_pid,
                agent_start_time,
                offset,
                input_epoch,
                dropped,
                exited,
                chat,
                build,
                model,
                models,
                sign_in,
                credentials,
                commands,
                shell,
            },
            WorkerMsg::Error { text } => bail!("the worker refused: {text}"),
            other => bail!("the worker sent {other:?} before hello"),
        };
        expect.check(&info)?;
        let (tx, mut out) = mpsc::unbounded_channel::<Zeroizing<String>>();
        tokio::spawn(async move {
            while let Some(line) = out.recv().await {
                if write.write_all(line.as_bytes()).await.is_err() {
                    break;
                }
            }
            let _ = write.shutdown().await;
        });
        let (event_tx, events) = mpsc::channel(EVENT_QUEUE);
        tokio::spawn(async move {
            let mut line = Vec::new();
            while let Ok(true) =
                super::server::read_line_max(&mut reader, &mut line, MAX_LINE).await
            {
                // A line that isn't a message is reported, and reading goes on.
                let message = match std::str::from_utf8(&line) {
                    Ok(text) => {
                        decode_worker(text).unwrap_or_else(|text| WorkerMsg::Error { text })
                    }
                    Err(_) => WorkerMsg::Error {
                        text: "the worker sent a line that isn't UTF-8".into(),
                    },
                };
                if event_tx.send(message).await.is_err() {
                    break;
                }
            }
        });
        Ok(Self { info, tx, events })
    }
}

/// What a new worker's `start` carries: the launch environment (`None`:
/// the worker's own), a `credentials` launch's first credential, and the MCP
/// servers its agent gets.
#[derive(Clone, Debug, Default)]
pub struct Start {
    pub env: Option<LaunchEnv>,
    pub credential: Option<super::worker_protocol::WireCredential>,
    pub mcp: Vec<super::worker_protocol::McpServer>,
}

/// A launch with nothing but its environment.
impl From<LaunchEnv> for Start {
    fn from(env: LaunchEnv) -> Self {
        Self {
            env: Some(env),
            ..Default::default()
        }
    }
}

/// What a worker's `hello` must say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expect {
    pub session_id: String,
    pub process_gen: String,
    pub pid: u32,
    /// `None`: the start time the OS reports for `pid` now.
    pub start_time: Option<u64>,
}

impl Expect {
    fn check(&self, info: &WorkerInfo) -> Result<()> {
        if info.session_id != self.session_id || info.process_gen != self.process_gen {
            bail!(
                "the worker serves {} ({}), not {} ({})",
                info.session_id,
                info.process_gen,
                self.session_id,
                self.process_gen
            );
        }
        if info.pid != self.pid {
            bail!("the worker is pid {}, not {}", info.pid, self.pid);
        }
        let os = process_start_time(self.pid)
            .ok_or_else(|| anyhow!("pid {} is gone or unreadable", self.pid))?;
        if info.start_time != os || self.start_time.is_some_and(|recorded| recorded != os) {
            bail!(
                "pid {} started at {os}, not at the recorded time (a reused pid)",
                self.pid
            );
        }
        Ok(())
    }
}

/// `request`'s launch repo: its workspace's; outside every root, its
/// directory's. As the launch read it: none when it couldn't be read.
pub fn launch_repo(request: &SpawnRequest) -> Option<String> {
    match &request.workspace {
        Some(workspace) => workspace.repo.clone(),
        None => request.repo_key.clone(),
    }
}

pub type SpawnGuard = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

/// What a delegated sender's launch's check says at the spawn boundary,
/// before the worker is spawned (design I.4.3, "Launches").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreSpawn {
    Go,
    /// Hosting §5's fences (a receipt-database fault, a halted session
    /// journal alone, hosting switched off): as a [`SpawnGuard`] refusing,
    /// the launch's outcome unknown.
    Fence,
    /// A reason that can clear: handed back to wait, nothing spawned.
    Wait,
    /// A reason that can't clear, with its detail: nothing spawned.
    Fail(&'static str),
}

/// A delegated sender's launch's check at the spawn boundary
/// ([`PreSpawn`]); in place of its [`SpawnGuard`] there (the guard still
/// fences after the spawn, up to the worker's `start`).
pub type PreSpawnCheck = std::sync::Arc<dyn Fn() -> PreSpawn + Send + Sync>;

/// A launch its [`PreSpawnCheck`] refused before the worker was spawned:
/// nothing ran, so its outcome is known (never `outcome_unknown`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotSpawned {
    /// It waits at the spawn boundary (handed back).
    Wait,
    /// It failed, with the check's detail.
    Fail(&'static str),
}

impl std::fmt::Display for NotSpawned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NotSpawned::Wait => f.write_str("the launch waits at the spawn boundary"),
            NotSpawned::Fail(detail) => write!(f, "the launch failed before its spawn: {detail}"),
        }
    }
}

impl std::error::Error for NotSpawned {}

/// The spawn boundary, before anything is spawned: `check` when there is
/// one (a delegated sender's launch), else `guard` (`false` fences).
pub fn before_spawn(guard: Option<&SpawnGuard>, check: Option<&PreSpawnCheck>) -> Result<()> {
    match check.map(|check| check()) {
        Some(PreSpawn::Go) => Ok(()),
        Some(PreSpawn::Wait) => Err(NotSpawned::Wait.into()),
        Some(PreSpawn::Fail(detail)) => Err(NotSpawned::Fail(detail).into()),
        Some(PreSpawn::Fence) => bail!("remote launch authorization changed"),
        None if guard.is_some_and(|g| !g()) => bail!("remote launch authorization changed"),
        None => Ok(()),
    }
}

/// Starts a worker for `request` (detached, own session and log) and
/// connects to it: the spec goes to disk without the environment, which is
/// sent in `start`. A remote launch's `guard` and `check` judge it at the
/// spawn boundary.
pub async fn spawn_guarded(
    paths: &WorkerPaths,
    request: &SpawnRequest,
    start: Start,
    guard: Option<SpawnGuard>,
    check: Option<PreSpawnCheck>,
) -> Result<WorkerHandle> {
    if let Some(env) = &start.env {
        crate::session::check_env(&env.to_os()).map_err(|e| anyhow!(e))?;
    }
    let sid = request.session_id.as_str();
    let repo_key = launch_repo(request);
    // The spawn boundary: nothing is written or spawned before it.
    before_spawn(guard.as_ref(), check.as_ref())?;
    // A `credentials` launch's worker gets its credential in `start`, and
    // only such a launch's does. One whose guard refused at its preparation
    // carries none and, its guard passing by now, waits to be prepared
    // again (never an unknown outcome: nothing was spawned).
    if request.credentials && start.credential.is_none() {
        return Err(NotSpawned::Wait.into());
    }
    if !request.credentials && start.credential.is_some() {
        bail!("a credential for a launch that isn't in the credentials mode");
    }
    let spec = WorkerSpec::of(
        request,
        paths.socket_dir.join(format!("{sid}.sock")),
        repo_key,
    );
    write_spec(&paths.state, &spec)?;
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/"));
    let state = paths.state.as_os_str();
    let pid = crate::daemon::spawn_detached_args(
        &paths.exe,
        &[
            "worker".as_ref(),
            "--state".as_ref(),
            state,
            "--session".as_ref(),
            sid.as_ref(),
        ],
        &home,
        &super::worker::log_path(&paths.state, sid),
        &[],
    )?;
    let expect = Expect {
        session_id: sid.to_string(),
        process_gen: request.process_gen.clone(),
        pid,
        start_time: None,
    };
    let spawned_start = process_start_time(pid);
    let mut last = anyhow!("the worker didn't start listening");
    for _ in 0..100 {
        if spec.socket.exists() {
            if guard.as_ref().is_some_and(|g| !g()) {
                // This worker was just created by this task and has not
                // received Start, so it owns no coding-agent process yet.
                if spawned_start.is_some() && process_start_time(pid) == spawned_start {
                    unsafe {
                        libc::kill(pid as i32, libc::SIGTERM);
                    }
                }
                bail!("remote launch authorization changed");
            }
            match WorkerHandle::connect_guarded(
                &spec.socket,
                &expect,
                Some(start.clone()),
                guard.as_ref(),
            )
            .await
            {
                Ok(handle) => return Ok(handle),
                Err(error) => {
                    // A connection that got as far as `start` is not retried.
                    if !error.to_string().starts_with("cannot reach") {
                        return Err(error);
                    }
                    last = error;
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let _ = std::fs::remove_file(super::worker::spec_path(&paths.state, sid));
    Err(last)
}

/// One worker record, as the broker found it at start.
#[derive(Debug)]
pub enum Adoption {
    /// Verified and connected; the record says what the session is.
    Adopted(WorkerHandle, WorkerRecord),
    /// The worker or its record can't be trusted, or the agent outlived its
    /// worker: the record stays for the user to clean up.
    RecoveryRequired {
        session_id: String,
        record: Option<WorkerRecord>,
        reason: String,
    },
    /// The worker and its agent are gone without a recorded exit.
    Interrupted { record: WorkerRecord },
    /// The worker is gone after recording the agent's exit.
    Exited {
        record: WorkerRecord,
        status: String,
    },
}

impl Adoption {
    pub fn session_id(&self) -> &str {
        match self {
            Adoption::Adopted(handle, _) => &handle.info.session_id,
            Adoption::RecoveryRequired { session_id, .. } => session_id,
            Adoption::Interrupted { record } | Adoption::Exited { record, .. } => {
                &record.session_id
            }
        }
    }

    /// The session's state name.
    pub fn status(&self) -> &'static str {
        match self {
            Adoption::Adopted(..) => "running",
            Adoption::RecoveryRequired { .. } => "recovery_required",
            Adoption::Interrupted { .. } => "interrupted",
            Adoption::Exited { .. } => "exited",
        }
    }
}

/// `pid` runs and started at `start_time` (both known).
pub fn same_process(pid: Option<u32>, start_time: Option<u64>) -> bool {
    match (pid, start_time) {
        (Some(pid), Some(start)) => process_start_time(pid) == Some(start),
        _ => false,
    }
}

/// Retries of an adoption refused because another broker is connected.
const ADOPT_RETRIES: usize = 3;
const ADOPT_RETRY_DELAY: Duration = Duration::from_millis(300);

async fn connect_record(
    socket: &Path,
    expect: &Expect,
) -> Result<Result<WorkerHandle>, tokio::time::error::Elapsed> {
    tokio::time::timeout(HELLO_WAIT, WorkerHandle::connect(socket, expect, None)).await
}

/// The worker record at `path` (session `session_id`), checked and adopted.
pub async fn adopt_record(path: &Path, session_id: &str) -> Adoption {
    let record = match read_record(path) {
        Ok(record) if record.session_id == session_id => record,
        Ok(_) => {
            return Adoption::RecoveryRequired {
                session_id: session_id.into(),
                record: None,
                reason: "the worker record names another session".into(),
            };
        }
        Err(error) => {
            return Adoption::RecoveryRequired {
                session_id: session_id.into(),
                record: None,
                reason: format!("{error:#}"),
            };
        }
    };
    match process_start_time(record.worker_pid) {
        Some(start) if start == record.start_time => {}
        Some(_) => {
            // A live pid that started at another time: reused, or a forged
            // record. Never adopted.
            return Adoption::RecoveryRequired {
                session_id: session_id.into(),
                reason: format!(
                    "pid {} is not the recorded worker (its start time differs)",
                    record.worker_pid
                ),
                record: Some(record),
            };
        }
        None => {}
    }
    if process_start_time(record.worker_pid).is_none() {
        if same_process(record.agent_pid, record.agent_start_time) {
            return Adoption::RecoveryRequired {
                session_id: session_id.into(),
                reason: "the worker is gone but its agent still runs".into(),
                record: Some(record),
            };
        }
        return match record.exited.clone() {
            Some(status) => Adoption::Exited { record, status },
            None => Adoption::Interrupted { record },
        };
    }
    let expect = Expect {
        session_id: record.session_id.clone(),
        process_gen: record.process_gen.clone(),
        pid: record.worker_pid,
        start_time: Some(record.start_time),
    };
    let mut connected = connect_record(&record.socket, &expect).await;
    // An old broker that is just closing still holds the worker for a moment.
    for _ in 0..ADOPT_RETRIES {
        match &connected {
            Ok(Err(error)) if error.to_string().contains(ANOTHER_BROKER) => {
                tokio::time::sleep(ADOPT_RETRY_DELAY).await;
                connected = connect_record(&record.socket, &expect).await;
            }
            _ => break,
        }
    }
    match connected {
        Ok(Ok(handle)) => Adoption::Adopted(handle, record),
        Ok(Err(error)) => Adoption::RecoveryRequired {
            session_id: session_id.into(),
            reason: format!("{error:#}"),
            record: Some(record),
        },
        Err(_) => Adoption::RecoveryRequired {
            session_id: session_id.into(),
            reason: "the worker didn't answer".into(),
            record: Some(record),
        },
    }
}

/// The worker records under `<state>/workers/` (session id, path), in
/// session id order.
pub fn records(state: &Path) -> Vec<(String, PathBuf)> {
    let Ok(entries) = std::fs::read_dir(workers_dir(state)) else {
        return Vec::new();
    };
    let mut found: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let sid = name.strip_suffix(".json")?;
            SessionId::parse(sid)?;
            Some((sid.to_string(), entry.path()))
        })
        .collect();
    found.sort();
    found
}

/// Every worker record under `<state>/workers/`, checked and adopted, in
/// session id order.
#[cfg(test)]
pub async fn adopt(state: &Path) -> Vec<Adoption> {
    let mut adopted = Vec::new();
    for (sid, path) in records(state) {
        adopted.push(adopt_record(&path, &sid).await);
    }
    adopted
}

#[cfg(test)]
#[path = "adopt_tests.rs"]
mod tests;
