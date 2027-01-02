//! The broker's sessions (`atem runtime`): every agent session runs in an
//! `atem worker` (worker.rs) that the broker started (`launch`) or adopted
//! at start (adopt.rs). The broker keeps one `BrokerSession` per session:
//! identity (session id, process generation, provider, cwd, creation time),
//! the worker connection, a mirror of the canonical screen, chat state, the
//! activity the worker reports, the input epoch and the exit.
//!
//! Screen: the mirror is fed from the worker's `output` and replaced by its
//! `screen`, so a local restore (and terminal-v1 frames) come from the broker
//! without a round trip to the worker. A worker that may already have
//! produced output (every adopted one) is asked for its `screen` first; a
//! frontend attaching before it arrives gets its restore when it does. A gap
//! in the output stream (the worker skipped output for a slow broker) makes
//! the mirror wait for the next `screen` the same way.
//!
//! Input: the broker is the only writer authority. Each session has an input
//! epoch: at start the worker's `hello.input_epoch`, raised to the journal's
//! lease-epoch floor by `HostBridge::check_adoption` (which refuses one
//! beyond the reserved block), raised with `set_input_epoch`
//! whenever control changes (a local `reclaim`), and every `write` carries
//! the current one, so bytes queued under an older epoch are dropped at the
//! worker's write boundary. The broker never tags a write with an epoch it
//! didn't grant.
//!
//! Approvals: the worker's `approval_request`/`approval_closed`/
//! `approval_applied` are queued for the session host (`take_approvals`),
//! which answers through `approval_decision`/`release_approval`. Codex hides
//! its prompt while its hook waits, so every write to a Codex session asks
//! the worker to release its waiting hooks first (the write's
//! `release_approvals`). Input that released one — local or the lease
//! holder's — is consumed, never written: the user saw only Codex's hook
//! wait, so a key must not answer the dialog it brings back. A local
//! frontend gets a notice, a remote write `written` with an error. Without a
//! session host every request gets "no decision" at once
//! (`release_untaken`).
//!
//! Exit: once the broker recorded a worker's `exited` it sends the release
//! `stop`, and the worker removes its record and ends; the session stays
//! (final screen) until reaped `EXITED_KEEP` later. A worker connection that
//! closes without an exit leaves the session `interrupted`, its record kept.

use super::adopt::{self, Adoption, Pasted, SpawnRequest, WorkerHandle};
#[cfg(test)]
use super::protocol::LaunchEnv;
use super::protocol::SessionSummary;
use super::worker_approvals::Event as ApprovalEvent;
use super::worker_protocol::{Activity, AsideStep, Draft, WorkerMsg, WorkerRecord, unb64};
use crate::chat::adapter::{AgentEvent, LogItem};
use crate::chat::session::{ChatSession, Out};
use crate::chat::wire::CloseReason;
use crate::session::{OutputTap, SessionId};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TryRecvError;

/// Writes sent to a worker and not yet answered, per session; a frontend's
/// further input waits (stays unread) meanwhile. Below the worker's PTY
/// queue (64), which terminal replies share.
pub const MAX_IN_FLIGHT: usize = 32;
/// Worker messages handled per session per pass.
const PER_PASS: usize = 256;
/// The mirror's size until an adopted worker's screen arrives.
const UNKNOWN_SIZE: (u16, u16) = (24, 80);
/// chat-v1 conversations must be reopened: the chat was withdrawn.
pub const CHAT_WITHDRAWN: &str = "chat is not available for this agent";
/// chat-v1 conversations must be reopened: another conversation was resumed.
pub const CHAT_SWITCHED: &str = "the conversation was switched; reopen the chat";
/// The note on a card whose approval ended while no broker ran: Claude Code's
/// dialog was answered in the terminal, or Codex asks there.
pub const CARD_ENDED: &str = "Atem's runtime restarted; look in the terminal";

/// Who a write is for: local ones are reported in `Pumped`, the session
/// host's (remote input, prompts, interrupts) through `take_results`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteTag {
    Local,
    Host,
}

/// The worker's answer to a session host's write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteOutcome {
    pub seq: u64,
    pub ok: bool,
    /// Dropped for a stale input epoch: nothing was written.
    pub dropped: bool,
    /// Refused before anything was queued: nothing was written.
    pub no_effect: bool,
    /// Consumed (nothing written): it handed a waiting Codex approval to
    /// the agent's own dialog (`worker_protocol::APPROVAL_HANDED`).
    pub consumed: bool,
    pub error: Option<String>,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// A session's lifecycle as the broker knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionState {
    /// The worker is connected and the agent runs.
    Running,
    /// The agent exited (the final screen is kept).
    Exited,
    /// The worker went away without a recorded exit.
    Interrupted,
    /// The worker or its record can't be trusted (see adopt.rs).
    RecoveryRequired,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionState::Running => "running",
            SessionState::Exited => "exited",
            SessionState::Interrupted => "interrupted",
            SessionState::RecoveryRequired => "recovery_required",
        }
    }
}

fn activity_name(activity: Activity) -> &'static str {
    match activity {
        Activity::Ready => "ready",
        Activity::Working => "working",
        Activity::Waiting => "waiting",
        Activity::Unknown => "unknown",
    }
}

pub struct BrokerSession {
    pub id: SessionId,
    pub process_gen: String,
    pub provider: String,
    pub cwd: PathBuf,
    /// The workspace it runs in (designs/agent-workspaces.md §5): its
    /// record's id; none for a local launch outside every root.
    pub workspace_id: Option<String>,
    pub created_at_ms: u64,
    pub state: SessionState,
    /// The connection to the worker; `None` once it closed.
    worker: Option<WorkerHandle>,
    /// The worker record, for a session without a worker (what the user may
    /// remove with `stop`).
    record: Option<WorkerRecord>,
    /// The exit status, or why the session isn't running.
    pub exit_status: Option<String>,
    pub exited_at: Option<Instant>,
    /// The release `stop` was sent.
    released: bool,
    /// The canonical screen's mirror.
    screen: vt100::Parser,
    /// The mirror is current (else it waits for the worker's `screen`).
    synced: bool,
    screen_requested: bool,
    /// Output stream position the mirror covers.
    offset: u64,
    /// Raw output for an attached local frontend.
    pub tap: OutputTap,
    /// The last write (mark tasks go to the most recently used session).
    pub last_used: Instant,
    /// The input epoch writes are tagged with.
    input_epoch: u64,
    next_seq: u64,
    /// Writes sent and not yet answered: seq → bytes and whose they are.
    in_flight: std::collections::BTreeMap<u64, (usize, WriteTag)>,
    /// Answers to the session host's writes, not taken yet.
    host_results: Vec<WriteOutcome>,
    /// What the chat session produced since the session host last took it.
    chat_out: Vec<Out>,
    /// Open chat-v1 conversations must end (why), e.g. chat was withdrawn.
    chat_reset: Option<CloseReason>,
    /// The terminal input count of the worker's last chat batch.
    pub input_count: u64,
    /// Writes the worker dropped for a stale epoch.
    pub dropped_writes: u64,
    /// chat-v1 state, fed from the worker's `chat` batches.
    pub chat: ChatSession,
    pub chat_v1: bool,
    pub chat_reason: Option<String>,
    /// The worker runs a chat adapter (its `hello`): the session offers
    /// chat-v1 (Claude; Codex with Atem's Codex hooks on).
    pub chat_offered: bool,
    /// `chat` is the worker's: from the launch, or, for an adopted worker,
    /// since its `chat_snapshot` arrived (until then a fresh session that
    /// knows nothing of the worker's turns).
    pub chat_synced: bool,
    /// What its chat can't provide (`Capabilities::unavailable`).
    pub chat_unavailable: Vec<String>,
    /// The worker's history replaced `chat`'s (its `chat_snapshot`, a
    /// reload): the session host marks its task turns again from the store
    /// and clears it (designs/task-results.md §3.2; a worker's history
    /// never carries the marks).
    pub task_marks_due: bool,
    pub activity: Activity,
    /// The worker's approval reports, not taken by the session host yet.
    approval_events: Vec<ApprovalEvent>,
    /// Older history from `chat_history_part`s, until the `chat_snapshot`
    /// or `chat_history` they belong to.
    history_parts: Vec<crate::chat::session::ChatMessage>,
    /// `request_chat_history` was sent and not answered yet.
    history_requested: bool,
    /// The `chat_history_part`s went over their bound and were dropped.
    history_overflow: bool,
    /// The turn of the newest message in the `chat_history_part`s so far:
    /// when they overflow and are dropped, what is kept of that turn is
    /// partial (r8 §C).
    history_parts_turn: Option<String>,
    /// Where the worker's backlog dropped items (r8 §C), while a reload is
    /// asked for: the retained message before the gap and the first one
    /// after it. A reload that fails reports it as a hole.
    pending_gap: Option<(Option<String>, Option<String>)>,
    /// The model as Atem last set it, the models its profile offers, and
    /// whether the agent said it is signed out (designs/agent-auth.md §4,
    /// §5): the worker's record, as its `hello` and `sign_in` tell them.
    pub model: Option<String>,
    pub models: Vec<String>,
    pub sign_in: bool,
    /// Why the worker holds chat prompts back now (`prompts_held`), as it
    /// last said: a chat message waits meanwhile.
    pub held: Option<super::worker_protocol::Held>,
    /// The held question holds every chat prompt and `model` switch, to a
    /// ready agent too (`prompts_held`'s `all`: Codex's plan and rate-limit
    /// prompts): each is refused `busy` meanwhile.
    pub held_all: bool,
    /// The text typed in the terminal can be set aside (`prompts_held`'s
    /// `aside`), and how a Send Anyway went on, by its number.
    pub can_set_aside: bool,
    /// The agent holds a draft that was set aside (`prompts_held`'s
    /// `draft_aside`): its input is empty, and may have text again after the next
    /// Enter.
    pub draft_aside: bool,
    aside_steps: Vec<(u64, AsideStep)>,
    /// The worker follows commands typed from the chat (an older one gets
    /// none).
    pub commands: bool,
    /// And `!` commands.
    pub shell: bool,
    /// When the menu a command opened (`menu`) was closed last.
    menu_closed_at: Option<Instant>,
    /// `model` switches sent and not answered yet: seq → model.
    model_writes: std::collections::BTreeMap<u64, String>,
    /// An interrupted session's worker and agent as last known, until both
    /// are confirmed gone ([`BrokerSession::may_still_run`]).
    processes: Option<Processes>,
    /// A `credentials` session's launch repo and refreshes
    /// (`cred_launch`): its worker runs the key proxy.
    pub cred: Option<super::cred_launch::CredSession>,
    /// A line for each MCP server its launch left out
    /// (`mcp_servers::LookedUp`), until a frontend attaches.
    pub left_out: Vec<String>,
    /// Its worker and agent were confirmed gone (a pid never comes back as
    /// the same process): not asked again.
    gone: std::sync::atomic::AtomicBool,
}

/// A worker's and its agent's processes, each a pid and its OS start time
/// (`adopt::process_start_time`), as a worker's `hello` or record says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Processes {
    worker_pid: u32,
    worker_start: u64,
    agent_pid: Option<u32>,
    agent_start: Option<u64>,
}

/// Where a session runs: its directory, and the workspace that is (none
/// for a local launch outside every root).
struct Place {
    cwd: PathBuf,
    workspace_id: Option<String>,
}

/// What one pass over a worker's messages changed.
#[derive(Debug, Default)]
pub struct Pumped {
    /// The mirror was replaced: attached frontends need a fresh restore.
    pub resync: bool,
    /// Errors of writes the worker failed (not dropped).
    pub failed: Vec<String>,
    /// Bytes of writes dropped for a stale input epoch.
    pub dropped_bytes: usize,
    /// The agent exited, or the worker went away, in this pass.
    pub ended: bool,
    /// Notices for the session's frontend.
    pub notices: Vec<String>,
}

impl BrokerSession {
    fn new(
        id: SessionId,
        process_gen: String,
        provider: String,
        place: Place,
        created_at_ms: u64,
        (rows, cols): (u16, u16),
    ) -> Self {
        let Place { cwd, workspace_id } = place;
        let chat = ChatSession::new(process_gen.clone(), now_ms());
        Self {
            id,
            process_gen,
            provider,
            cwd,
            workspace_id,
            created_at_ms,
            state: SessionState::Running,
            worker: None,
            record: None,
            exit_status: None,
            exited_at: None,
            released: false,
            screen: vt100::Parser::new(rows, cols, crate::pty_session::SCROLLBACK_ROWS),
            synced: false,
            screen_requested: false,
            offset: 0,
            tap: OutputTap::default(),
            last_used: Instant::now(),
            input_epoch: 0,
            next_seq: 0,
            in_flight: Default::default(),
            host_results: Vec::new(),
            chat_out: Vec::new(),
            chat_reset: None,
            input_count: 0,
            dropped_writes: 0,
            chat,
            chat_v1: false,
            chat_reason: None,
            chat_offered: false,
            chat_synced: false,
            chat_unavailable: Vec::new(),
            task_marks_due: false,
            activity: Activity::Unknown,
            approval_events: Vec::new(),
            history_parts: Vec::new(),
            history_requested: false,
            history_overflow: false,
            history_parts_turn: None,
            pending_gap: None,
            processes: None,
            cred: None,
            left_out: Vec::new(),
            gone: std::sync::atomic::AtomicBool::new(false),
            model: None,
            models: Vec::new(),
            sign_in: false,
            held: None,
            held_all: false,
            can_set_aside: false,
            draft_aside: false,
            aside_steps: Vec::new(),
            commands: false,
            shell: false,
            menu_closed_at: None,
            model_writes: Default::default(),
        }
    }

    /// A session the broker just started (`request`) in `handle`'s worker,
    /// created at `created_at_ms` (the worker record's).
    pub fn launched(handle: WorkerHandle, request: &SpawnRequest, created_at_ms: u64) -> Self {
        let mut session = Self::new(
            request.session_id.clone(),
            request.process_gen.clone(),
            request.provider.as_str().to_string(),
            Place {
                cwd: request.cwd.clone(),
                workspace_id: request.workspace.as_ref().map(|w| w.id.clone()),
            },
            created_at_ms,
            (request.rows.clamp(2, 200), request.cols.clamp(2, 400)),
        );
        // A worker that produced nothing yet has the blank screen of the
        // launch size; anything else is asked for.
        let fresh = handle.info.offset == 0 && handle.info.exited.is_none();
        session.connect(handle, fresh);
        // Its chat follows the worker's from the start.
        session.chat_synced = true;
        if request.credentials {
            session.cred = Some(super::cred_launch::CredSession::with_rows(
                request.provider,
                request.profile_id.clone(),
                request.cred_rows.clone(),
            ));
        }
        session
    }

    /// A sender to its live worker, for answers made off the pass.
    pub fn worker_sender(&self) -> Option<adopt::WorkerSender> {
        self.worker
            .as_ref()
            .filter(|_| self.state == SessionState::Running)
            .map(WorkerHandle::sender)
    }

    /// A session found at start: an adopted worker, or a record without one.
    /// `None` for an adoption whose session id isn't valid.
    pub fn from_adoption(adoption: Adoption) -> Option<Self> {
        let sid = SessionId::parse(adoption.session_id())?;
        let from_record = |record: &WorkerRecord| {
            let mut session = Self::new(
                sid.clone(),
                record.process_gen.clone(),
                record.provider.clone(),
                Place {
                    cwd: record.cwd.clone(),
                    workspace_id: record.workspace_id.clone(),
                },
                record.created_at_ms,
                UNKNOWN_SIZE,
            );
            session.model = record.model.clone();
            session.models = record.models.clone();
            session.sign_in = record.sign_in;
            session
        };
        Some(match adoption {
            Adoption::Adopted(handle, record) => {
                let mut session = from_record(&record);
                // A `credentials` session's worker holds its key proxy:
                // this broker refreshes it with its agent's provider's key
                // (a record naming no provider this build knows: none, its
                // refreshes refused).
                if handle.info.credentials
                    && let Some(provider) = crate::session::Provider::from_alias(&record.provider)
                {
                    session.cred = Some(super::cred_launch::CredSession::new(
                        provider,
                        record.profile_id.clone(),
                    ));
                }
                session.connect(handle, false);
                session
            }
            Adoption::Exited { record, status } => {
                let mut session = from_record(&record);
                session.end(SessionState::Exited, status);
                session
            }
            Adoption::Interrupted { record } => {
                let mut session = from_record(&record);
                session.end(SessionState::Interrupted, "interrupted".into());
                session.processes = Some(Processes {
                    worker_pid: record.worker_pid,
                    worker_start: record.start_time,
                    agent_pid: record.agent_pid,
                    agent_start: record.agent_start_time,
                });
                session.record = Some(record);
                session
            }
            Adoption::RecoveryRequired { record, reason, .. } => {
                let mut session = match &record {
                    Some(record) => from_record(record),
                    None => Self::new(
                        sid.clone(),
                        String::new(),
                        "unknown".into(),
                        Place {
                            cwd: PathBuf::new(),
                            workspace_id: None,
                        },
                        0,
                        UNKNOWN_SIZE,
                    ),
                };
                session.end(
                    SessionState::RecoveryRequired,
                    format!("recovery required: {reason}"),
                );
                session.record = record;
                session
            }
        })
    }

    fn connect(&mut self, handle: WorkerHandle, synced: bool) {
        // The worker's epoch; `HostBridge::check_adoption` raises it to the
        // journal's lease-epoch floor before the session is registered.
        self.input_epoch = handle.info.input_epoch;
        self.offset = handle.info.offset;
        self.tap.restart_at(self.offset);
        self.synced = synced;
        self.chat_offered = handle.info.chat;
        self.model = handle.info.model.clone();
        self.models = handle.info.models.clone();
        self.sign_in = handle.info.sign_in;
        self.commands = handle.info.commands;
        self.shell = handle.info.shell;
        // A worker says on connecting.
        self.held = None;
        self.held_all = false;
        self.can_set_aside = false;
        self.draft_aside = false;
        let exited = handle.info.exited.clone();
        self.worker = Some(handle);
        if !synced {
            self.request_screen();
        }
        if let Some(status) = exited {
            self.record_exit(status);
        }
    }

    /// Tests: asks the worker for its screen now, whether or not a request
    /// is outstanding. The worker handles the broker's messages in order,
    /// so its answer (`Pumped::resync`) says it handled every message sent
    /// before this one. True when an earlier request was outstanding: its
    /// answer comes first, and proves nothing of what was sent after it.
    #[cfg(test)]
    pub fn request_screen_now(&mut self) -> bool {
        let outstanding = std::mem::take(&mut self.screen_requested);
        self.request_screen();
        outstanding
    }

    fn request_screen(&mut self) {
        if self.screen_requested {
            return;
        }
        if let Some(worker) = &self.worker
            && worker.request_screen().is_ok()
        {
            self.screen_requested = true;
        }
    }

    /// Not running any more: `state` with `status`.
    fn end(&mut self, state: SessionState, status: String) {
        self.state = state;
        self.exit_status = Some(status);
        self.exited_at = Some(Instant::now());
        // The host's writes in flight get no answer now (the agent exited).
        self.in_flight.clear();
        self.model_writes.clear();
        let outs = self.chat.on_process_exit(now_ms());
        self.chat_out.extend(outs);
        self.activity = Activity::Unknown;
    }

    /// Records the agent's exit (once), then releases the worker.
    fn record_exit(&mut self, status: String) {
        if self.state == SessionState::Running {
            self.end(SessionState::Exited, status);
        }
        if !self.released
            && let Some(worker) = &self.worker
            && worker.stop().is_ok()
        {
            self.released = true;
        }
    }

    /// Whether the session's agent may still run (a removal of its workspace
    /// must not run under it, and a task's turn may go on): not once it
    /// exited. An interrupted session's may until its worker and its agent
    /// are each confirmed gone by the check adoption uses (its pid no longer
    /// running with its recorded start time, `adopt::same_process`), then
    /// never asked again; with neither known, it may. Blocking then (a look
    /// at each process: `/proc` on Linux).
    pub fn may_still_run(&self) -> bool {
        use std::sync::atomic::Ordering;
        match self.state {
            SessionState::Running | SessionState::RecoveryRequired => return true,
            SessionState::Exited => return false,
            SessionState::Interrupted if self.gone.load(Ordering::Relaxed) => return false,
            SessionState::Interrupted => {}
        }
        let runs = self.processes.is_none_or(|p| {
            adopt::same_process(Some(p.worker_pid), Some(p.worker_start))
                || adopt::same_process(p.agent_pid, p.agent_start)
        });
        if !runs {
            self.gone.store(true, Ordering::Relaxed);
        }
        runs
    }

    pub fn is_live(&self) -> bool {
        self.state == SessionState::Running && self.worker.is_some()
    }

    /// Its folder's name, all of the folder that is told (session-v1 §4).
    pub fn cwd_label(&self) -> String {
        let name = self.cwd.file_name().unwrap_or_default();
        name.to_string_lossy().into_owned()
    }

    /// Tests: the worker's `message` as this broker takes it.
    #[cfg(test)]
    pub fn take_worker_message(&mut self, message: WorkerMsg) {
        let mut pumped = Pumped::default();
        self.apply(message, &mut pumped);
    }

    /// The retained history is about to change: a reload of the worker's
    /// history is in flight (its backlog dropped items, r8 §C), or a live
    /// adopted worker that offers chat hasn't sent its `chat_snapshot` yet
    /// (as `reconcile_host_work` reads its arrival). What a turn left in it
    /// is read once it settles (designs/task-results.md §1.3: the reload is
    /// answered, or fails and leaves a hole), and never waited on for a
    /// worker offering no chat, one gone or one whose agent ended: none of
    /// them sends a snapshot. The caller bounds the wait by the task's
    /// deadline.
    pub fn history_settling(&self) -> bool {
        self.history_requested || (self.is_live() && self.chat_offered && !self.chat_synced)
    }

    /// Tests: a reload of the worker's history asked for (`asked`) or
    /// answered, as `chat` and `chat_history` mark it.
    #[cfg(test)]
    pub fn set_history_requested(&mut self, asked: bool) {
        self.history_requested = asked;
    }

    /// The live agent's pid and the start time it was launched with.
    pub fn agent_pid(&self) -> Option<(u32, u64)> {
        let info = &self.worker.as_ref()?.info;
        self.is_live()
            .then_some((info.agent_pid?, info.agent_start_time?))
    }

    /// The live agent's pid when its start time isn't known (its worker
    /// couldn't read it): a process under it can't be told apart from one
    /// under another process with the same pid.
    pub fn unverified_agent_pid(&self) -> Option<u32> {
        let info = &self.worker.as_ref()?.info;
        (self.is_live() && info.agent_start_time.is_none())
            .then_some(info.agent_pid)
            .flatten()
    }

    /// A screen to attach to (running, or exited with its final screen).
    pub fn has_screen(&self) -> bool {
        matches!(self.state, SessionState::Running | SessionState::Exited)
            && (self.worker.is_some() || self.synced)
    }

    /// The input epoch writes are tagged with (the worker's current one).
    pub fn input_epoch(&self) -> u64 {
        self.input_epoch
    }

    /// The canonical screen's mirror.
    pub fn screen(&self) -> &vt100::Screen {
        self.screen.screen()
    }

    /// An adopted worker whose state the broker can't vouch for: the
    /// connection is dropped (the worker waits for another broker) and the
    /// session is `recovery_required`.
    pub fn refuse_adoption(&mut self, reason: &str) {
        self.worker = None;
        self.end(
            SessionState::RecoveryRequired,
            format!("recovery required: {reason}"),
        );
    }

    /// Answers to the session host's writes since the last call.
    pub fn take_results(&mut self) -> Vec<WriteOutcome> {
        std::mem::take(&mut self.host_results)
    }

    /// The outcome of the write `seq` alone, if it came.
    pub fn take_result(&mut self, seq: u64) -> Option<WriteOutcome> {
        let at = self.host_results.iter().position(|r| r.seq == seq)?;
        Some(self.host_results.remove(at))
    }

    /// What the chat session produced since the last call.
    pub fn take_chat(&mut self) -> Vec<Out> {
        std::mem::take(&mut self.chat_out)
    }

    /// An approval card in the chat history (`ChatSession::approval_card`),
    /// copied to the worker so it survives this broker.
    pub fn approval_card(
        &mut self,
        card: crate::chat::adapter::ApprovalCard,
        created_at_ms: i64,
    ) -> Out {
        let out = self.chat.approval_card(card, created_at_ms);
        if let (Out::Message(message), Some(worker)) = (&out, &self.worker) {
            let _ = worker.chat_card(message.clone());
        }
        out
    }

    /// Why open chat-v1 conversations must end, once.
    pub fn take_chat_reset(&mut self) -> Option<CloseReason> {
        self.chat_reset.take()
    }

    /// Another write may be sent now.
    pub fn can_write(&self) -> bool {
        self.in_flight.len() < MAX_IN_FLIGHT
    }

    /// Writes `bytes` under the current input epoch (local input).
    pub fn write(&mut self, bytes: &[u8]) -> anyhow::Result<()> {
        self.write_tagged(bytes, WriteTag::Local, None).map(|_| ())
    }

    /// The worker's approval reports since the last call.
    pub fn take_approvals(&mut self) -> Vec<ApprovalEvent> {
        std::mem::take(&mut self.approval_events)
    }

    /// No session host takes approvals: every request gets "no decision".
    pub fn release_untaken(&mut self) {
        for event in self.take_approvals() {
            if let ApprovalEvent::Request { request_id, .. } = event {
                let _ = self.release_approval(&request_id);
            }
        }
    }

    /// Hands the session host's answer to the worker's waiting hook.
    pub fn approval_decision(
        &self,
        request_id: &str,
        answer: crate::session_protocol::wire::ApprovalAnswer,
        grant: super::worker_protocol::RuleGrant,
    ) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) if self.is_live() => worker.approval_decision(request_id, answer, grant),
            _ => anyhow::bail!("The session has ended"),
        }
    }

    /// The person at a local frontend says the agent's approvals were
    /// answered in its own dialog.
    pub fn approvals_answered(&self) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) => worker.approvals_answered(),
            None => Ok(()),
        }
    }

    /// "No decision" for one waiting hook.
    pub fn release_approval(&self, request_id: &str) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) => worker.release_approval(request_id),
            None => Ok(()),
        }
    }

    /// Revokes one of the session's Atem session rules; the worker answers
    /// `approval_rule_revoked`.
    pub fn revoke_approval_rule(&self, rule_id: &str) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) if self.is_live() => worker.revoke_approval_rule(rule_id),
            _ => anyhow::bail!("The session has ended"),
        }
    }

    /// Drops every session rule (the host's identity or trust changed).
    pub fn revoke_all_approval_rules(&self) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) => worker.revoke_all_approval_rules(),
            None => Ok(()),
        }
    }

    /// Asks the worker for its current session rules.
    pub fn request_approval_rules(&self) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) => worker.request_approval_rules(),
            None => Ok(()),
        }
    }

    /// Confirms the worker's unconfirmed session rules `rule_ids` (granted
    /// under the host's current identity and trust); it drops the others.
    pub fn confirm_approval_rules(&self, rule_ids: Vec<String>) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) => worker.confirm_approval_rules(rule_ids),
            None => Ok(()),
        }
    }

    /// Input to Codex releases its waiting hooks first (Codex hides its
    /// prompt while one waits), and the worker consumes input that released
    /// one. Claude shows its dialog meanwhile: nothing to do.
    fn releases_approvals(&self) -> bool {
        self.provider == crate::session::Provider::Codex.as_str()
    }

    /// The app's own Esc, which interrupts the running turn.
    pub fn interrupt(&mut self, not_after: Option<u64>) -> anyhow::Result<u64> {
        let seq = self.write_input(b"\x1b", WriteTag::Host, not_after, true)?;
        self.chat.on_interrupt();
        Ok(seq)
    }

    /// A menu that a command from the chat opened takes the agent's keys.
    pub fn menu(&self) -> bool {
        self.chat.status().menu
    }

    /// The menu closed within the last 2 s: an interrupt meant for it stops
    /// nothing else.
    pub fn menu_just_closed(&self) -> bool {
        self.menu_closed_at
            .is_some_and(|at| at.elapsed() < Duration::from_secs(2))
    }

    /// The menu didn't close: the next interrupt is one again.
    pub fn menu_not_closed(&mut self) {
        self.menu_closed_at = None;
    }

    /// Closes the open menu, whoever has the lease; the sequence number of
    /// the answer.
    pub fn close_menu(&mut self) -> anyhow::Result<u64> {
        let Some(worker) = self.worker.as_ref().filter(|_| self.is_live()) else {
            anyhow::bail!("The session has ended");
        };
        let seq = self.next_seq;
        worker.close_menu(seq)?;
        self.next_seq += 1;
        self.in_flight.insert(seq, (0, WriteTag::Host));
        Ok(seq)
    }

    /// Sets the text typed at the terminal aside for `messages` chat messages
    /// (Send Anyway); the number its steps name.
    pub fn set_aside(&mut self, messages: usize) -> anyhow::Result<u64> {
        let Some(worker) = self.worker.as_ref().filter(|_| self.is_live()) else {
            anyhow::bail!("The session has ended");
        };
        let seq = self.next_seq;
        worker.set_aside(seq, messages)?;
        self.next_seq += 1;
        Ok(seq)
    }

    /// No message follows the `next` of the Send Anyway `seq`.
    pub fn no_message(&self, seq: u64) {
        if let Some(worker) = &self.worker {
            let _ = worker.no_message(seq);
        }
    }

    /// The number of the next write.
    pub fn next_write(&self) -> u64 {
        self.next_seq
    }

    /// How a Send Anyway went on.
    pub fn take_aside(&mut self) -> Vec<(u64, AsideStep)> {
        std::mem::take(&mut self.aside_steps)
    }

    /// Writes `bytes`, typed at the terminal, here or in an app.
    pub fn write_tagged(
        &mut self,
        bytes: &[u8],
        tag: WriteTag,
        not_after: Option<u64>,
    ) -> anyhow::Result<u64> {
        let seq = self.write_input(bytes, tag, not_after, false)?;
        self.chat.on_key(bytes);
        Ok(seq)
    }

    /// Writes `bytes` under the current input epoch; its sequence number.
    /// A remote write carries `not_after`, its lease's deadline
    /// (`pty_session::monotonic_ns`): the worker drops it at the PTY write
    /// boundary once that has passed.
    fn write_input(
        &mut self,
        bytes: &[u8],
        tag: WriteTag,
        not_after: Option<u64>,
        interrupt: bool,
    ) -> anyhow::Result<u64> {
        if !self.is_live() {
            anyhow::bail!("The session has ended");
        }
        let worker = self.worker.as_ref().expect("live");
        let (seq, epoch) = (self.next_seq, self.input_epoch);
        let release = self.releases_approvals() && !crate::pty_session::is_no_key(bytes);
        match interrupt {
            true => worker.interrupt(seq, epoch, not_after, release)?,
            false => worker.write_until(seq, bytes, epoch, not_after, release)?,
        }
        // Chat batches can lag behind terminal writes (or contain no new
        // events). Protect the draft as soon as input is handed to the worker.
        if crate::pty_session::may_leave_a_draft(bytes) {
            self.input_count = self.input_count.saturating_add(1);
            self.chat.on_input(bytes, self.input_count);
        }
        self.next_seq += 1;
        self.in_flight.insert(seq, (bytes.len(), tag));
        self.last_used = Instant::now();
        Ok(seq)
    }

    /// A bracketed paste of `text` plus Enter for the session host, under
    /// the current input epoch (and `not_after`, as `write_tagged`); its
    /// sequence number.
    pub fn paste(&mut self, text: &str, not_after: Option<u64>) -> anyhow::Result<u64> {
        self.paste_with(text, not_after, Pasted::Prompt)
    }

    /// A chat message to a ready agent, as `paste`, whoever has control.
    pub fn paste_message(&mut self, text: &str) -> anyhow::Result<u64> {
        self.paste_with(text, None, Pasted::Message)
    }

    /// The chat message `request_id` into a running turn: as `paste_message`,
    /// and the worker's chat pairs the agent's records of it.
    pub fn paste_mid_turn(&mut self, text: &str, request_id: &str) -> anyhow::Result<u64> {
        self.paste_with(text, None, Pasted::MidTurn(request_id))
    }

    /// The command `text` of `request_id`; answered once it is known what
    /// became of it (`worker_command`).
    pub fn command(
        &mut self,
        text: &str,
        not_after: Option<u64>,
        request_id: &str,
    ) -> anyhow::Result<u64> {
        self.paste_with(text, not_after, Pasted::Command(request_id))
    }

    fn paste_with(
        &mut self,
        text: &str,
        not_after: Option<u64>,
        what: Pasted,
    ) -> anyhow::Result<u64> {
        if !self.is_live() {
            anyhow::bail!("The session has ended");
        }
        let worker = self.worker.as_ref().expect("live");
        let seq = self.next_seq;
        let release = self.releases_approvals();
        if self.draft_aside {
            worker.beside_a_draft(seq)?;
            self.input_count = self.input_count.saturating_add(1);
        }
        worker.paste_until(seq, text, self.input_epoch, not_after, release, what)?;
        self.next_seq += 1;
        self.in_flight.insert(seq, (text.len(), WriteTag::Host));
        self.last_used = Instant::now();
        Ok(seq)
    }

    /// Tests: a `model` switch's keys going, as [`BrokerSession::switch_model`]
    /// leaves them until the worker answers.
    #[cfg(test)]
    pub fn model_switch_going(&mut self, seq: u64, model: &str) {
        self.model_writes.insert(seq, model.to_string());
    }

    /// Terminal input as a draft check counts it: what was typed, and each
    /// `model` switch whose keys go and whose Enter isn't written yet
    /// (designs/agent-auth.md §5).
    pub fn draft_count(&self) -> u64 {
        self.input_count
            .saturating_add(self.model_writes.len() as u64)
    }

    /// A switch to `model` for the session host (designs/agent-auth.md §5)
    /// under the current input epoch (and `not_after`, as `write_tagged`):
    /// the worker types `/model <model>` and Enter; its sequence number.
    /// Not terminal input, but a draft until its Enter is written
    /// ([`BrokerSession::draft_count`]), and one for good when it isn't
    /// (`KEYS_WITHOUT_ENTER`). `model` follows once the worker answers it.
    /// `command` is the request of a `/model` from the chat.
    pub fn switch_model(
        &mut self,
        model: &str,
        not_after: Option<u64>,
        command: Option<&str>,
    ) -> anyhow::Result<u64> {
        if !self.is_live() {
            anyhow::bail!("The session has ended");
        }
        let worker = self.worker.as_ref().expect("live");
        let seq = self.next_seq;
        if self.draft_aside {
            worker.beside_a_draft(seq)?;
            self.input_count = self.input_count.saturating_add(1);
        }
        worker.model_until(seq, model, self.input_epoch, not_after, command)?;
        self.next_seq += 1;
        self.in_flight.insert(seq, (model.len(), WriteTag::Host));
        self.model_writes.insert(seq, model.to_string());
        self.last_used = Instant::now();
        Ok(seq)
    }

    /// Control changed: a new epoch, sent to the worker before any write
    /// under it, so writes queued under the old one are dropped.
    pub fn raise_input_epoch(&mut self) -> anyhow::Result<u64> {
        self.raise_input_epoch_to(0)
    }

    /// As `raise_input_epoch`, to at least `at_least`.
    pub fn raise_input_epoch_to(&mut self, at_least: u64) -> anyhow::Result<u64> {
        let Some(worker) = self.worker.as_ref().filter(|_| self.is_live()) else {
            anyhow::bail!("The session has ended");
        };
        let epoch = (self.input_epoch + 1).max(at_least);
        worker.set_epoch(epoch)?;
        self.input_epoch = epoch;
        Ok(epoch)
    }

    /// Tests: the worker's input epoch goes far ahead of this broker's, as
    /// when a change of control overtakes a write: the worker drops what the
    /// broker writes, until [`BrokerSession::raise_input_epoch_to`] this.
    #[cfg(test)]
    pub fn outrun_input_epoch(&mut self) -> u64 {
        let ahead = self.input_epoch + 1_000_000;
        self.worker.as_ref().unwrap().set_epoch(ahead).unwrap();
        ahead + 1
    }

    /// Resizes the agent's terminal and the mirror (a live session, a new size).
    pub fn resize(&mut self, rows: u16, cols: u16) -> anyhow::Result<()> {
        let (rows, cols) = (rows.min(200), cols.min(400));
        // Until the screen arrives the mirror's size says nothing: always sent.
        if rows < 2 || cols < 2 || !self.is_live() || (self.synced && self.size() == (rows, cols)) {
            return Ok(());
        }
        self.worker.as_ref().expect("live").resize(rows, cols)?;
        self.screen.set_size(rows, cols);
        Ok(())
    }

    /// Stops the agent; its exit follows.
    pub fn stop(&self) -> anyhow::Result<()> {
        match &self.worker {
            Some(worker) if self.is_live() => worker.stop(),
            _ => anyhow::bail!("The session has ended"),
        }
    }

    /// The agent asked for bracketed paste (as the mirror shows it).
    pub fn bracketed_paste(&self) -> bool {
        self.screen.screen().bracketed_paste()
    }

    pub fn size(&self) -> (u16, u16) {
        self.screen.screen().size()
    }

    pub fn synced(&self) -> bool {
        self.synced
    }

    /// A screen is still to come from the worker (it isn't current yet and
    /// the worker is connected).
    pub fn screen_pending(&self) -> bool {
        !self.synced && self.worker.is_some()
    }

    /// A fresh restore of the mirror and the stream position output
    /// continues from (what the tap held is covered by it); `None` until the
    /// mirror is current.
    pub fn restore(&mut self) -> Option<(Vec<u8>, u64)> {
        if !self.synced {
            return None;
        }
        let bytes = crate::terminal_share::restore_bytes(self.screen.screen());
        self.tap.take();
        Some((bytes, self.offset))
    }

    /// The record this session's worker left, when it has no worker.
    pub fn record(&self) -> Option<&WorkerRecord> {
        self.record.as_ref()
    }

    pub fn summary(&self, attached: bool) -> SessionSummary {
        let (rows, cols) = self.size();
        SessionSummary {
            id: self.id.to_string(),
            provider: self.provider.clone(),
            cwd: self.cwd.clone(),
            created_at_ms: self.created_at_ms,
            state: self.state.as_str().into(),
            // A ready agent with typed text in its input takes no message.
            status: if self.activity == Activity::Ready
                && self.chat.has_unsent_input(self.draft_count())
            {
                "unsent input".into()
            } else {
                activity_name(self.activity).into()
            },
            attached,
            // Remote control leases come with the session host.
            remote_control: None,
            waiting: 0,
            exited: self.exit_status.clone(),
            rows,
            cols,
            generation: self.process_gen.clone(),
            worker_build: self.worker.as_ref().map(|w| w.info.build.clone()),
        }
    }

    /// Handles what the worker sent since the last pass (bounded), and
    /// notices a closed connection.
    pub fn pump(&mut self) -> Pumped {
        let mut pumped = Pumped::default();
        for _ in 0..PER_PASS {
            let Some(worker) = self.worker.as_mut() else {
                break;
            };
            match worker.try_next() {
                Ok(message) => self.apply(message, &mut pumped),
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    // What may still run of it, until confirmed gone.
                    if let Some(worker) = &self.worker {
                        self.processes = Some(Processes {
                            worker_pid: worker.info.pid,
                            worker_start: worker.info.start_time,
                            agent_pid: worker.info.agent_pid,
                            agent_start: worker.info.agent_start_time,
                        });
                    }
                    self.worker = None;
                    // A reload it never answered: what the backlog dropped
                    // stays missing (a hole, r8 §C).
                    if std::mem::take(&mut self.history_requested) {
                        self.history_parts.clear();
                        self.history_parts_turn = None;
                        self.history_overflow = false;
                        self.gap_is_a_hole();
                    }
                    if self.state == SessionState::Running {
                        eprintln!(
                            "atem runtime: the worker of {} went away without an exit",
                            self.id
                        );
                        self.end(SessionState::Interrupted, "interrupted".into());
                        pumped.ended = true;
                    }
                    break;
                }
            }
        }
        let outs = self.chat.tick(Instant::now());
        self.chat_out.extend(outs);
        let outs = self.chat.delivery_tick(Instant::now(), now_ms());
        self.chat_out.extend(outs);
        pumped
    }

    fn apply(&mut self, message: WorkerMsg, pumped: &mut Pumped) {
        match message {
            WorkerMsg::Output { bytes, offset } => {
                let Some(bytes) = unb64(&bytes) else { return };
                self.output(&bytes, offset);
            }
            WorkerMsg::Screen {
                restore,
                offset,
                rows,
                cols,
            } => {
                let Some(restore) = unb64(&restore) else {
                    return;
                };
                let mut screen = vt100::Parser::new(
                    rows.max(2),
                    cols.max(2),
                    crate::pty_session::SCROLLBACK_ROWS,
                );
                screen.process(&restore);
                self.screen = screen;
                self.offset = offset;
                self.tap.restart_at(offset);
                self.synced = true;
                self.screen_requested = false;
                pumped.resync = true;
            }
            WorkerMsg::Chat {
                events,
                log,
                input_count,
                chat_v1,
                reason,
                unavailable,
                gap,
            } => {
                // The App's order: events, the log, then turn ends.
                let now = now_ms();
                let (ends, others): (Vec<_>, Vec<_>) = events
                    .into_iter()
                    .partition(|e| matches!(e, AgentEvent::TurnEnded { .. }));
                let mut outs = Vec::new();
                // Where a gap lies: after the newest message retained before
                // this chunk, before the first one it adds.
                let before_chunk = self.chat.newest_retained().map(str::to_string);
                for event in others {
                    outs.extend(self.chat.on_event(event, now, input_count));
                }
                let mut backfilled = false;
                for item in log {
                    if !matches!(item, LogItem::Problem { .. }) {
                        backfilled |= matches!(item, LogItem::Backfill(_));
                        outs.extend(self.chat.on_log(item, now, input_count));
                    }
                }
                for event in ends {
                    outs.extend(self.chat.on_event(event, now, input_count));
                }
                self.chat_out.extend(outs);
                if self.chat_v1 && !chat_v1 {
                    self.chat_reset = Some(CloseReason::Withdrawn);
                } else if backfilled {
                    // History from a log switched to (resume): clients reload it.
                    self.chat_reset = Some(CloseReason::Switched);
                }
                self.input_count = self.input_count.max(input_count);
                self.chat_v1 = chat_v1;
                self.chat_reason = reason;
                self.chat_unavailable = unavailable;
                if gap > 0 {
                    // The worker's history has what was dropped here: reload
                    // it (`chat_history`) and send what it recovers; the
                    // conversations go on (r8 §C). Without a worker to ask,
                    // the gap is a hole now.
                    eprintln!(
                        "atem runtime: {}: the worker dropped {gap} chat items; reloading the history",
                        self.id
                    );
                    if self.pending_gap.is_none() {
                        let after_gap = match &before_chunk {
                            Some(b) => self
                                .chat
                                .retained()
                                .skip_while(|m| m.message_id != *b)
                                .nth(1),
                            None => self.chat.retained().next(),
                        }
                        .map(|m| m.message_id.clone());
                        self.pending_gap = Some((before_chunk, after_gap));
                    }
                    let asked = self.history_requested
                        || self
                            .worker
                            .as_ref()
                            .is_some_and(|w| w.request_chat_history().is_ok());
                    self.history_requested = asked;
                    if !asked {
                        self.gap_is_a_hole();
                    }
                }
            }
            WorkerMsg::ChatHistoryPart { history } => {
                if let Some(last) = history.last() {
                    self.history_parts_turn = Some(last.turn_id.clone());
                }
                // Bounded like the history it rebuilds; beyond that nothing
                // of it is used (`history_overflow`), never a silent hole.
                if self.history_overflow
                    || self.history_parts.len() + history.len()
                        > 2 * crate::chat::session::MAX_HISTORY_MESSAGES
                {
                    self.history_parts.clear();
                    self.history_overflow = true;
                } else {
                    self.history_parts.extend(history);
                }
            }
            WorkerMsg::ChatHistory { snapshot } => {
                self.history_requested = false;
                self.history_parts_turn = None;
                let mut snapshot = snapshot;
                let mut all = std::mem::take(&mut self.history_parts);
                if std::mem::take(&mut self.history_overflow) {
                    // Too large to rebuild: the history stays as it is and
                    // what was dropped is a hole; the state catches up.
                    eprintln!(
                        "atem runtime: {}: the worker's history was too large to reload",
                        self.id
                    );
                    self.gap_is_a_hole();
                } else {
                    all.append(&mut snapshot.history);
                    // What the reload recovered goes to open conversations
                    // in timeline order (r8 §C); nothing reopens.
                    self.pending_gap = None;
                    // The worker's eviction (it may have gone further than
                    // this one's): truncation and the turn it cut.
                    if snapshot.truncated {
                        self.chat
                            .mark_truncated(snapshot.last_evicted_turn.as_deref());
                    }
                    for (message, after) in self.chat.reload(all) {
                        self.chat_out.push(Out::Recovered { message, after });
                    }
                    self.task_marks_due = true;
                }
                // A turn end dropped on the way completes here now (and its
                // prompt's receipt), and the status follows the worker's.
                let outs = self.chat.catch_up(&snapshot);
                self.chat_out.extend(outs);
            }
            WorkerMsg::Activity { state } => {
                if self.state == SessionState::Running {
                    self.activity = state;
                }
            }
            WorkerMsg::Exited { status } => {
                let was_running = self.state == SessionState::Running;
                self.record_exit(status);
                pumped.ended |= was_running;
            }
            WorkerMsg::WriteResult {
                seq,
                ok,
                dropped,
                no_effect,
                consumed,
                error,
                ..
            } => {
                let (bytes, tag) = self.in_flight.remove(&seq).unwrap_or((0, WriteTag::Local));
                if let Some(model) = self.model_writes.remove(&seq) {
                    if ok {
                        self.model = Some(model);
                    } else if error.as_deref() == Some(crate::pty_session::KEYS_WITHOUT_ENTER) {
                        // Typed, its Enter not written: a draft in the
                        // agent's input from now (designs/agent-auth.md §5).
                        self.input_count = self.input_count.saturating_add(1);
                    }
                }
                if tag == WriteTag::Host {
                    self.host_results.push(WriteOutcome {
                        seq,
                        ok,
                        dropped,
                        no_effect,
                        consumed,
                        error,
                    });
                    if dropped {
                        self.dropped_writes += 1;
                    }
                } else if dropped {
                    self.dropped_writes += 1;
                    pumped.dropped_bytes += bytes;
                } else if consumed {
                    pumped
                        .notices
                        .push(super::worker_protocol::APPROVAL_HANDED_NOTICE.into());
                } else if !ok {
                    pumped
                        .failed
                        .push(error.unwrap_or_else(|| "the write failed".into()));
                }
            }
            WorkerMsg::Error { text } => {
                eprintln!("atem runtime: worker of {}: {text}", self.id);
            }
            WorkerMsg::Notice { text } => pumped.notices.push(text),
            WorkerMsg::SignIn { needed } => self.sign_in = needed,
            // The `credentials` mode's refresh (`cred_launch::refresh_pass`
            // answers it); a worker the broker knows no credentials of is
            // answered at once.
            WorkerMsg::CredentialRefresh { seq } => match self.cred.as_mut() {
                Some(cred) => cred.ask(seq),
                None => {
                    if let Some(sender) = self.worker_sender() {
                        sender.send(&super::worker_protocol::BrokerMsg::CredentialRefused {
                            seq: Some(seq),
                            refusal: atem_client::session::agent_options::Refusal::CredUnavailable,
                            drop: true,
                        });
                    }
                }
            },
            WorkerMsg::InputEmptied { input_count, all } => {
                self.input_count = self.input_count.max(input_count);
                if all {
                    self.chat.input_is_empty(input_count);
                } else {
                    self.chat.input_emptied(input_count);
                }
            }
            WorkerMsg::Aside { seq, step } => {
                let back = AsideStep::Over {
                    draft: Some(Draft::Back),
                };
                if step == back {
                    self.input_count = self.input_count.saturating_add(1);
                }
                self.aside_steps.push((seq, step));
            }
            WorkerMsg::PromptsHeld {
                why,
                all,
                menu,
                aside,
                draft_aside,
            } => {
                self.held = why;
                self.can_set_aside = aside;
                self.draft_aside = draft_aside;
                self.held_all = all && why == Some(super::worker_protocol::Held::Question);
                if let Some(out) = self.chat.set_menu(menu) {
                    self.chat_out.push(out);
                    // An approval over it hides it, no more.
                    self.menu_closed_at = (!menu && why.is_none()).then(Instant::now);
                }
            }
            // For the session host (`take_approvals`).
            WorkerMsg::ApprovalRequest {
                request_id,
                approval_id,
                waited_ms,
                tool,
                summary,
                always_rules,
                questions,
                plan,
            } => {
                let info = crate::session_protocol::host::ApprovalInfo {
                    approval_id,
                    tool,
                    summary,
                    always_rules,
                    questions,
                    plan,
                };
                if self.state == SessionState::Running {
                    self.approval_events.push(ApprovalEvent::Request {
                        request_id,
                        waited_ms,
                        info,
                    });
                } else if let Some(worker) = &self.worker {
                    let _ = worker.release_approval(&request_id);
                }
            }
            WorkerMsg::ApprovalClosed { request_id, reason } => self
                .approval_events
                .push(ApprovalEvent::Closed { request_id, reason }),
            WorkerMsg::ApprovalApplied {
                request_id,
                outcome,
            } => self.approval_events.push(ApprovalEvent::Applied {
                request_id,
                outcome,
            }),
            WorkerMsg::ApprovalBusy { request_id, busy } => self
                .approval_events
                .push(ApprovalEvent::Busy { request_id, busy }),
            WorkerMsg::ApprovalAnswers {
                request_id,
                answers,
            } => self.approval_events.push(ApprovalEvent::Answers {
                request_id,
                answers,
            }),
            WorkerMsg::ApprovalTyped {
                request_id,
                text,
                at_ms,
            } => {
                let id = Some(request_id);
                self.chat.delivered_write(&text, at_ms, Instant::now(), id);
            }
            WorkerMsg::ApprovalAutoAllowed {
                request_id,
                rule_id,
                tool,
                summary,
            } => self.approval_events.push(ApprovalEvent::AutoAllowed {
                request_id,
                rule_id,
                tool,
                summary,
            }),
            WorkerMsg::ApprovalRules { rules } => {
                self.approval_events.push(ApprovalEvent::Rules(rules))
            }
            WorkerMsg::ApprovalRuleRevoked { rule_id, ok } => self
                .approval_events
                .push(ApprovalEvent::RuleRevoked { rule_id, ok }),
            WorkerMsg::ApprovalRuleNotKept { request_id } => self
                .approval_events
                .push(ApprovalEvent::RuleNotKept { request_id }),
            WorkerMsg::Hello { .. } => {}
            WorkerMsg::ChatSnapshot {
                snapshot,
                input_count,
                chat_v1,
                reason,
                unavailable,
                waiting,
            } => {
                // The worker's chat session goes on here; open conversations
                // (none for a fresh broker) reload it.
                let mut snapshot = snapshot;
                let mut all = std::mem::take(&mut self.history_parts);
                if std::mem::take(&mut self.history_overflow) {
                    // Too large to rebuild: only the newest part (older
                    // history is cut, as if evicted, never holed).
                    eprintln!(
                        "atem runtime: {}: the worker's snapshot was too large; kept its newest part",
                        self.id
                    );
                    all.clear();
                    snapshot.truncated = true;
                    // The newest message cut was the parts' last one.
                    if let Some(turn) = self.history_parts_turn.take() {
                        snapshot.last_evicted_turn = Some(turn);
                    }
                }
                self.history_parts_turn = None;
                all.append(&mut snapshot.history);
                snapshot.history = all;
                self.chat = ChatSession::restore(self.process_gen.clone(), snapshot);
                self.task_marks_due = true;
                // Approvals that ended while no broker listened: their cards
                // say so (here and there).
                for message in self.chat.close_pending_cards(&waiting, CARD_ENDED) {
                    if let Some(worker) = &self.worker {
                        let _ = worker.chat_card(message);
                    }
                }
                if self.state != SessionState::Running {
                    let outs = self.chat.on_process_exit(now_ms());
                    self.chat_out.extend(outs);
                }
                self.input_count = self.input_count.max(input_count);
                self.chat_v1 = chat_v1;
                self.chat_reason = reason;
                self.chat_unavailable = unavailable;
                self.chat_synced = true;
                self.chat_reset = Some(CloseReason::Switched);
            }
        }
    }

    /// The backlog gap a reload couldn't fill stays missing: a hole after
    /// the message before it (r8 §C; truncation when none was retained),
    /// reported to open conversations with a `coverage` event.
    fn gap_is_a_hole(&mut self) {
        let Some((after, before)) = self.pending_gap.take() else {
            return;
        };
        self.chat
            .add_hole(after.as_deref(), before.as_deref(), None);
        self.chat_out.push(Out::Coverage(self.chat.coverage()));
    }

    /// Output at stream position `offset`: the part past the mirror's
    /// position goes into it; a gap waits for a fresh screen.
    fn output(&mut self, bytes: &[u8], offset: u64) {
        if !self.synced {
            return;
        }
        if offset > self.offset {
            self.synced = false;
            self.request_screen();
            return;
        }
        let end = offset + bytes.len() as u64;
        if end <= self.offset {
            return;
        }
        let new = &bytes[(self.offset - offset) as usize..];
        self.screen.process(new);
        self.tap.record(new);
        self.offset = end;
    }
}

/// How the broker starts workers.
#[derive(Clone, Debug)]
pub enum Launcher {
    /// `atem worker` processes, detached.
    Process(adopt::WorkerPaths),
    /// Tests: `worker::serve` on a task of this process.
    #[cfg(test)]
    InProcess(InProcess),
}

impl Launcher {
    /// The broker's state dir (worker records).
    pub fn state(&self) -> &Path {
        match self {
            Launcher::Process(paths) => &paths.state,
            #[cfg(test)]
            Launcher::InProcess(in_process) => &in_process.state,
        }
    }

    /// Starts a worker for `request` with `start` (its launch environment
    /// alone, or more); also the creation time its record names.
    pub async fn spawn(
        self,
        request: SpawnRequest,
        start: impl Into<adopt::Start>,
    ) -> anyhow::Result<(WorkerHandle, u64)> {
        let state = self.state().to_path_buf();
        let start = start.into();
        let handle = match self {
            Launcher::Process(paths) => {
                adopt::spawn_guarded(&paths, &request, start, None, None).await?
            }
            #[cfg(test)]
            Launcher::InProcess(in_process) => {
                in_process.spawn_with(request.clone(), start).await?
            }
        };
        let path = super::worker::record_path(&state, request.session_id.as_str());
        let created_at_ms = super::worker::read_record(&path)
            .map_or(now_ms() as u64, |record| record.created_at_ms);
        Ok((handle, created_at_ms))
    }

    pub async fn spawn_guarded(
        self,
        request: SpawnRequest,
        start: impl Into<adopt::Start>,
        guard: adopt::SpawnGuard,
        check: Option<adopt::PreSpawnCheck>,
    ) -> anyhow::Result<(WorkerHandle, u64)> {
        let state = self.state().to_path_buf();
        let start = start.into();
        let handle = match self {
            Launcher::Process(paths) => {
                adopt::spawn_guarded(&paths, &request, start, Some(guard), check).await?
            }
            #[cfg(test)]
            Launcher::InProcess(in_process) => {
                adopt::before_spawn(Some(&guard), check.as_ref())?;
                // As `adopt::spawn_guarded`: a credentials launch without
                // its credential waits to be prepared again.
                if request.credentials && start.credential.is_none() {
                    return Err(adopt::NotSpawned::Wait.into());
                }
                in_process.spawn_with(request.clone(), start).await?
            }
        };
        let path = super::worker::record_path(&state, request.session_id.as_str());
        let created_at_ms =
            super::worker::read_record(&path).map_or(now_ms() as u64, |r| r.created_at_ms);
        Ok((handle, created_at_ms))
    }
}

/// Workers served in this process (tests).
#[cfg(test)]
#[derive(Clone, Debug)]
pub struct InProcess {
    pub state: PathBuf,
    pub socket_dir: PathBuf,
    pub chat_root: PathBuf,
}

/// In a launch environment: the in-process worker runs as with
/// `[codex] hooks = false`.
#[cfg(test)]
pub const NO_CODEX_HOOKS: &str = "ATEM_TEST_NO_CODEX_HOOKS";

/// In a launch environment: the file the in-process worker reads its cred
/// agent's state from (`worker_creds::WorkerCreds::from_file`).
#[cfg(test)]
pub const CRED_AGENT_FILE: &str = "ATEM_TEST_CRED_AGENT";
/// In a launch environment: the in-process worker's refresh interval and
/// answer wait, in ms.
#[cfg(test)]
pub const CRED_REFRESH_MS: &str = "ATEM_TEST_CRED_REFRESH_MS";

/// The in-process worker's credentials settings, from `env`'s markers.
#[cfg(test)]
fn in_process_creds(env: &LaunchEnv) -> crate::runtime::worker_creds::WorkerCreds {
    let var = |name: &str| {
        env.0
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    let mut times = crate::runtime::worker_creds::CredTimes::default();
    if let Some(ms) = var(CRED_REFRESH_MS).and_then(|v| v.parse::<u64>().ok()) {
        times.every = std::time::Duration::from_millis(ms);
        times.answer_wait = std::time::Duration::from_millis(ms);
    }
    crate::runtime::worker_creds::WorkerCreds::from_file(
        times,
        var(CRED_AGENT_FILE).map(PathBuf::from),
    )
}

#[cfg(test)]
impl InProcess {
    async fn spawn_with(
        self,
        request: SpawnRequest,
        start: adopt::Start,
    ) -> anyhow::Result<WorkerHandle> {
        use super::worker::{self, WorkerOptions};
        let env = start.env.clone().unwrap_or_default();
        crate::session::check_env(&env.to_os()).map_err(|e| anyhow::anyhow!(e))?;
        if request.credentials != start.credential.is_some() {
            anyhow::bail!("a credentials launch carries its credential, and only it");
        }
        let sid = request.session_id.to_string();
        let repo_key = adopt::launch_repo(&request);
        let spec = super::worker_protocol::WorkerSpec::of(
            &request,
            self.socket_dir.join(format!("{sid}.sock")),
            repo_key,
        );
        let listener = worker::listen(&spec.socket)?;
        let pid = std::process::id();
        let options = WorkerOptions {
            state: self.state.clone(),
            pid,
            start_time: adopt::process_start_time(pid).expect("own start time"),
            chat_root: self.chat_root.clone(),
            logs: worker::logs_dir(&self.state),
            uid: unsafe { libc::getuid() },
            first_connect: std::time::Duration::from_secs(10),
            linger: std::time::Duration::from_secs(30),
            claude_approvals: true,
            // `[codex] hooks = false` for a launch whose environment says
            // so (tests of Codex without chat).
            approval_script: (!env.0.iter().any(|(k, _)| k == NO_CODEX_HOOKS))
                .then(|| self.chat_root.join("approval-hook.sh")),
            atem: "/opt/atem".into(),
            creds: in_process_creds(&env),
        };
        let socket = spec.socket.clone();
        tokio::spawn(worker::serve(spec, listener, options));
        let expect = adopt::Expect {
            session_id: sid,
            process_gen: request.process_gen,
            pid,
            start_time: None,
        };
        WorkerHandle::connect_with(&socket, &expect, Some(start)).await
    }
}

/// Adopts the workers under `state` one by one, sending each outcome.
pub async fn adopt_all(state: PathBuf, tx: mpsc::UnboundedSender<Adoption>) {
    for (sid, path) in adopt::records(&state) {
        if tx.send(adopt::adopt_record(&path, &sid).await).is_err() {
            return;
        }
    }
}

/// Removes the worker record of `session_id` (the user stopped a session
/// that has no worker), with its lock and log.
pub fn remove_record(state: &Path, session_id: &str) {
    let _ = std::fs::remove_file(super::worker::record_path(state, session_id));
    super::worker::remove_leftovers(state, session_id);
}

#[cfg(test)]
#[path = "broker_tests.rs"]
mod tests;
