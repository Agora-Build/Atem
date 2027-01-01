//! The session host inside `atem runtime` (designs/protocol/atem-session-v1.md
//! and its r9 appendix): the broker owns `SessionHost` over a `FileJournal`
//! and performs its effects on the workers.
//!
//! Attachments: remote clients reach the host only through r9 `atem-ch1`
//! channels on the App's link (`R9Host`, one attachment per channel), plus
//! the runtime's internal ones (`local`, `host-work`). The authenticated
//! Astation link itself (direct or relay; the App holds one at a time)
//! carries no session (session-v1 "Channels only"). The link's verified
//! pairing names the host's identity (`sync_identity`): the verified account
//! (`data_account`), this device's id from its verification, and the host
//! trust generation from `pairing/trust_gen`; a new identity (a pairing
//! verified after the broker started) restarts the host over the same journal
//! with a new runtime generation and epoch. runtime.log says once at the start, and again when
//! a pinned list goes away, that a host with no device list serves no
//! remote session.
//!
//! Writes: every byte the host lets through reaches the worker tagged with
//! the worker's current input epoch. When the host's input epoch for a
//! session moves (a lease ends, is taken over or revoked, local input) after
//! remote bytes were sent or while a lease was held, the broker raises the
//! worker's epoch first (`set_input_epoch`, at least the session's lease
//! epoch), so bytes queued under the old lease are dropped at the worker's
//! write boundary; remote bytes are also checked with `admit_write` right
//! before they are sent. Local frontend input goes through `local_input`
//! (it revokes any remote lease) before it is written. Chisel/mark tasks use
//! the same authorized prompt receipts as other executable messages.
//!
//! Dispatch: a prompt is pasted through the worker once the chat session
//! accepted it (`ChatSession::submit`); its receipt completes when the chat
//! reports that turn's end. An interrupt writes Esc and completes when a turn
//! ends (or at once when none runs). A stop stops the agent; its exit
//! completes it.
//!
//! Approvals (§6a): a worker's `approval_request` opens an approval in the
//! host (whoever holds the lease); the host's effects become `approval_request`
//! for attachments with `control`, a chat-v1 card in the session's
//! conversations, and, on a host with a device list, R9.9's sealed push
//! hints. The host's hand-off goes to the worker as `approval_decision`, a release as
//! `release_approval`; the worker's `approval_closed`/`approval_applied`
//! finish them (`not_delivered` → the hand-off failed with no effect). An
//! adopted worker is told the approvals this broker knows (none), so it
//! releases what it held for the previous broker.
//!
//! Atem session rules (§6a r7.2): a worker's `approval_rules` go to the host
//! (`approval_rules` for attachments with `control`, chat-v1 `opened` and
//! `rules`); its `approval_auto_allowed` becomes an `auto_allowed` card in
//! the session's conversations and one runtime.log line naming the rule
//! (never the command) — no approval, no push, no lease. A revoke
//! (`approval_rule_revoke`, from any attachment with `control`, lease or
//! not: r7.3) goes to the worker as `revoke_approval_rule` and completes on
//! its `approval_rule_revoked` (one runtime.log line: rule and session,
//! never the command). Each rule carries the
//! account, device and trust generation it was granted under (sent with the
//! `allow_always` decision): a broker that registers an adopted worker's
//! session accepts only the rules granted under its current identity and
//! trust (`confirm_approval_rules`; the worker drops the rest, and allows by
//! none until then), and a rebind or trust change drops them all.
use super::broker::{BrokerSession, SessionState as BrokerState, WriteOutcome, WriteTag};
use super::chat_files::{Asked, ChatFiles, FULL, Limits as FileLimits, Pass as FilesPass};
use super::delegated::start::{DelegatedStart, StartView};
use super::delegated::station::{
    Call as StationCall, Inbound as StationInbound, LinkKind, Station,
};
use super::delegated::sync::Clocks;
use super::session_group::{Groups, LocalGroups, SessionRepos};
use super::session_model;
use super::worker_approvals::Event as ApprovalEvent;
use super::worker_protocol::{
    Activity as WorkerActivity, ApplyOutcome, HeldRule, InTheWay, RuleGrant,
};
use crate::app::App;
use crate::chat::adapter::{ApprovalCard, ApprovalCardState};
use crate::chat::approvals::shown_answers;
use crate::chat::history::{self, Conversations, HistoryCall, HistoryKey, Opening, is_card};
use crate::chat::session::{Out, State as ChatState, Submitted as ChatSubmitted};
use crate::chat::wire::{self as chat_wire, ChatEnvelope, CloseReason, Inbound};
use crate::runtime::session_group::Place;
use crate::session::{Provider, SessionId};
use crate::session_protocol::file_journal::FileJournal;
use crate::session_protocol::host::{
    AdoptedChat, Attach, ChatReply, DETAIL_AGENT_BUSY, DETAIL_DELIVERED_WHILE_BUSY,
    DETAIL_MENU_CLOSED, DETAIL_MENU_NOT_CLOSED, DETAIL_SENT_AS_COMMAND, DETAIL_TURN_DONE,
    DETAIL_TURN_INTERRUPTED, DETAIL_UNKNOWN_COMMAND, DispatchReport, Effect, FileRequest,
    HostConfig, HostContext, HostInterrupt, LEASE_EPOCH_BLOCK, LEASE_MS, Origin, RECONCILE_MS,
    Reconciled, SessionHost, SessionSpec, random_ids, reconcile_turn,
};
use crate::session_protocol::journal::TurnIds;
use crate::session_protocol::membership::{
    self, CarriageResult, Held, HostFences, MembershipHost, host_now,
};
use crate::session_protocol::r9::{
    self as r9host, HostKey, Now as R9Now, Parts as R9Parts, R9Host,
    route::{RouteContact, RouteIdentity, RouteState},
};
use crate::session_protocol::wire::{
    self, Activity, ApprovalAnswer, ApprovalCloseReason, ApprovalDecision, ApprovalRequest,
    Envelope, FamilyMessage, Permission, ReceiptKind, ReceiptState, SessionState,
};
use crate::terminal_share::{FrameStream, Message as TerminalMessage};
use crate::websocket_client::{AstationClient, AstationMessage};
use atem_client::canonical::StrictValue;
use atem_client::commands::is_chat_command;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[path = "command_pass.rs"]
mod command_pass;
#[path = "host_work_bridge.rs"]
mod host_work_bridge;
pub use host_work_bridge::{Prepared, Ready, RemoteLaunch, SignInWait};
#[path = "last_message_bridge.rs"]
mod last_message_bridge;
#[path = "load_bridge.rs"]
mod load_bridge;
#[path = "session_model_bridge.rs"]
mod session_model_bridge;
#[path = "waiting_bridge.rs"]
mod waiting_bridge;
use waiting_bridge::{runs_shell, wait_reason};

/// `advance` runs this often.
const ADVANCE_EVERY: u64 = 100;
/// The `host-work` principal's lease is renewed this long after its grant
/// or last renewal while its turn runs (session-v1 R9.14 item 1: every 5 s,
/// a 15 s lease).
const HOST_WORK_RENEW_MS: u64 = 5_000;
/// The client name of the `host-work` principal's internal attachment.
const HOST_WORK_CLIENT: &str = "atem-internal-host-work";
const HEARTBEAT: Duration = Duration::from_secs(15);
const RESTARTED: &str = "the agent was restarted; reopen the chat";
const NOT_AVAILABLE: &str = "chat is not available for this agent";
/// A prompt's file went between its acceptance and its dispatch.
const FILE_GONE: &str = "a file is no longer on this host; send it again";
const NO_TURN: &str = "no turn was running";
/// A command for a worker of an older build, which can't tell what became
/// of it.
const REOPEN_FOR_COMMANDS: &str =
    "this session was started by an older Atem; reopen the session to send commands";
/// The same for a `!` command.
pub(super) const REOPEN_FOR_SHELL: &str =
    "this session was started by an older Atem; reopen the session to send ! commands";
/// An interrupt on a session without chat: nothing knows whether a turn runs.
const NO_TURN_STATE: &str = "no turn state; use the terminal";
/// An interrupt whose Esc only handed a waiting Codex approval to Codex's
/// own dialog (the worker consumed it).
const INTERRUPT_HANDED: &str =
    "the approval was handed to the terminal; interrupt again to stop the turn";
/// The note on an `allow_always` card whose session rule the full session
/// couldn't keep.
const RULE_NOT_KEPT: &str =
    "allowed once; the rule wasn't kept: this session already holds 32 rules";
/// A revoke whose rule the worker no longer held.
const RULE_GONE: &str = "the rule is no longer active";
/// Identity of a host without a verified pairing (no attachment is ever
/// authorized under it).
const UNPAIRED: &str = "unpaired";
const RUNTIME_EPOCH_FILE: &str = "runtime_epoch";
/// How often the link's pairing capture is checked against the pairing.
const CAPTURE_CHECK: Duration = Duration::from_secs(5);

/// How often a session's worker record, not there yet or unreadable, is
/// looked for again (its repo key and workspace).
const RECORD_RETRY: Duration = Duration::from_secs(5);
/// An r9 channel's terminal frames wait while this much is queued for it.
const R9_FRAME_BACKLOG: usize = 512 * 1024;
/// runtime.log's line for a paired host with no device list (session-v1
/// "Channels only"): once at the runtime's start, and again when a pinned
/// list goes away while the host is still paired. An unpaired host says
/// nothing: it has no remote session to explain, and `atem pair` comes
/// first anyway.
const NO_LIST_LINE: &str =
    "atem runtime: no device list pinned; remote sessions are served only over r9 (run atem pair)";

/// The broker's monotonic clock in milliseconds (tests move it forward).
#[derive(Clone, Debug)]
pub struct Clock {
    origin: Instant,
    skew: Arc<AtomicU64>,
    /// Tests (`Clock::manual`): the monotonic clock moves only with
    /// `skip`, never in real time.
    #[cfg(test)]
    manual: bool,
}

impl Default for Clock {
    fn default() -> Self {
        Self {
            origin: Instant::now(),
            skew: Arc::new(AtomicU64::new(0)),
            #[cfg(test)]
            manual: false,
        }
    }
}

impl Clock {
    /// Tests: a monotonic clock at 0 that moves only with `skip`, so a "not
    /// yet" assertion needs no margin against real time (PR 5 review I3).
    #[cfg(test)]
    pub fn manual() -> Self {
        Self {
            manual: true,
            ..Self::default()
        }
    }

    pub fn now(&self) -> u64 {
        #[cfg(test)]
        if self.manual {
            return self.skew.load(Ordering::SeqCst);
        }
        // The shared fixtures run the real runtime on their own clock.
        let base = super::test_hooks::clock_ms()
            .unwrap_or_else(|| self.origin.elapsed().as_millis() as u64);
        base + self.skew.load(Ordering::SeqCst)
    }

    /// Moves the clock `ms` forward (tests).
    #[cfg(test)]
    pub fn skip(&self, ms: u64) {
        self.skew.fetch_add(ms, Ordering::SeqCst);
    }
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Who this host is (§2): the verified account and device, and the host
/// trust generation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub account_id: String,
    pub atem_device_id: String,
    pub host_trust_gen: u64,
}

/// The identity `src` is verified under with `astation_id`, if it is.
fn verified_identity(
    src: &crate::profile::Sources,
    astation_id: &str,
    host_trust_gen: u64,
) -> Option<Identity> {
    let trust = crate::memory::trust::TrustStore::load_from(&src.paths.cred.trust).ok()?;
    let entry = trust.verified(astation_id)?;
    let identity = Identity {
        account_id: entry.data_account.clone(),
        atem_device_id: entry.device_id.clone(),
        host_trust_gen,
    };
    (wire::is_opaque_id(&identity.account_id) && wire::is_opaque_id(&identity.atem_device_id))
        .then_some(identity)
}

/// The host encryption key's lines for runtime.log (`r9::host_enc`).
fn host_enc_lines(lines: Vec<String>) {
    for line in lines {
        eprintln!("atem runtime: host encryption key: {line}");
    }
}

/// The identity of the profile's current pairing (at start), else none.
fn start_identity(src: &crate::profile::Sources) -> Identity {
    let state = crate::pairing::load(src).ok();
    let trust_gen = state.as_ref().map_or(0, |s| s.host_trust_gen);
    state
        .and_then(|s| s.binding)
        .and_then(|b| verified_identity(src, &b.astation_id, trust_gen))
        .unwrap_or(Identity {
            account_id: UNPAIRED.into(),
            atem_device_id: UNPAIRED.into(),
            host_trust_gen: trust_gen,
        })
}

/// The identity of an authenticated link's pairing: the paired Astation it
/// authenticated with, verified. `None` for any other link.
fn link_identity(client: &AstationClient) -> Option<Identity> {
    let astation_id = client.connected_astation_id()?;
    let capture = client.capture()?;
    capture
        .state
        .binding
        .as_ref()
        .filter(|b| b.astation_id == astation_id)?;
    verified_identity(capture.sources(), astation_id, capture.state.host_trust_gen)
}

/// The previous run's runtime epoch, before this run takes the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PreviousEpoch {
    /// The counter's value (0: a fresh journal, no run before).
    Known(u64),
    /// No counter next to the journal's state: it was lost. Which epochs
    /// earlier runs used is unknown, so the previous run's clean close and
    /// clean checkpoint can't be vouched for.
    Lost,
}

/// Files only the session journal writes, after a run took its epoch:
/// next to one, a missing `runtime_epoch` was lost (not a fresh journal).
const JOURNAL_STATE: [&str; 4] = ["principals", "floors", "refused", "clean_close"];

fn journal_has_state(dir: &Path) -> bool {
    JOURNAL_STATE
        .iter()
        .any(|f| dir.join(f).symlink_metadata().is_ok())
        || std::fs::read_dir(dir.join("receipts")).is_ok_and(|mut d| d.next().is_some())
}

/// The highest runtime epoch any surviving file names: the journal's clean
/// close, the device list's clean checkpoint and fault records (both
/// copies). `None`: no file names one.
fn recorded_epoch(dir: &Path, pairing: Option<&crate::paths::PairingPaths>) -> Option<u64> {
    let epoch_in = |path: &Path, pointer: &str| {
        std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| v.pointer(pointer)?.as_u64())
    };
    let mut found = vec![
        epoch_in(&dir.join("clean_close"), "/runtime_epoch"),
        epoch_in(&dir.join("membership_fault"), "/runtime_epoch"),
    ];
    if let Some(pairing) = pairing {
        found.push(epoch_in(&pairing.membership, "/checkpoint/runtime_epoch"));
        found.push(epoch_in(&pairing.fault, "/runtime_epoch"));
    }
    found.into_iter().flatten().max()
}

/// The runtime epoch the counter in `dir` holds: the previous run's, before
/// this run takes the next one. Missing while the session journal holds
/// state, or while a surviving file names an earlier epoch (the device
/// list's checkpoint survives the journal directory's loss), it was lost.
fn current_runtime_epoch(
    dir: &Path,
    pairing: Option<&crate::paths::PairingPaths>,
) -> anyhow::Result<PreviousEpoch> {
    let path = dir.join(RUNTIME_EPOCH_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => text
            .trim()
            .parse::<u64>()
            .map(PreviousEpoch::Known)
            .map_err(|_| {
                anyhow::anyhow!(
                    "{} is damaged; move it aside to reset the runtime epoch",
                    path.display()
                )
            }),
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && (journal_has_state(dir) || recorded_epoch(dir, pairing).is_some()) =>
        {
            Ok(PreviousEpoch::Lost)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(PreviousEpoch::Known(0)),
        Err(e) => Err(e.into()),
    }
}

/// The epoch a run takes after the counter was lost: above every epoch a
/// surviving file names (+ 1), and at least the wall clock in ms and the
/// newest write time in the journal and `pairing/` (counters that count
/// starts from 1 stay far below). It can't be above an epoch nothing
/// records: after an earlier loss had jumped the counter to the clock, a
/// second loss with the clock set back can reuse one. No authority depends
/// on that (the clean close is consumed at each start and needs the exact
/// previous epoch; a checkpoint match only decides a log line).
fn epoch_after_lost(dir: &Path, pairing: Option<&crate::paths::PairingPaths>) -> u64 {
    let ms = |t: std::time::SystemTime| {
        t.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64)
    };
    let newest = |d: &Path| {
        std::fs::read_dir(d)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter_map(|e| std::fs::symlink_metadata(e.path()).ok())
                    .filter_map(|m| m.modified().ok())
                    .map(ms)
                    .max()
                    .unwrap_or(0)
            })
            .unwrap_or(0)
    };
    let mut floor = ms(std::time::SystemTime::now()).max(newest(dir));
    if let Some(pairing) = pairing {
        floor = floor.max(newest(pairing.dir()));
    }
    let recorded = recorded_epoch(dir, pairing).map_or(0, |e| e.saturating_add(1));
    floor.max(recorded).max(1)
}

/// The next runtime epoch, durably (a counter in `dir`, incremented each start).
fn next_runtime_epoch(
    dir: &Path,
    pairing: Option<&crate::paths::PairingPaths>,
) -> anyhow::Result<u64> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let path = dir.join(RUNTIME_EPOCH_FILE);
    let next = match current_runtime_epoch(dir, pairing)? {
        PreviousEpoch::Known(previous) => previous.checked_add(1),
        PreviousEpoch::Lost => Some(epoch_after_lost(dir, pairing)),
    }
    .filter(|n| *n <= crate::session_protocol::canonical::MAX_SAFE_INTEGER)
    .ok_or_else(|| anyhow::anyhow!("the runtime epoch is exhausted"))?;
    let temp = dir.join(format!("{RUNTIME_EPOCH_FILE}.tmp"));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temp)?;
    file.write_all(next.to_string().as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&temp, &path)?;
    std::fs::File::open(dir)?.sync_all()?;
    Ok(next)
}

fn host_activity(activity: WorkerActivity) -> Activity {
    match activity {
        WorkerActivity::Ready => Activity::Ready,
        WorkerActivity::Working => Activity::Working,
        WorkerActivity::Waiting => Activity::Waiting,
        WorkerActivity::Unknown => Activity::Unknown,
    }
}

/// Remote terminal input admitted by the host, waiting for room at the worker.
struct RemoteWrite {
    bytes: Vec<u8>,
    host_epoch: u64,
    attachment: String,
    stream_id: String,
    sequence: u64,
}

/// What a write the broker sent for the host was.
enum Pending {
    Input {
        attachment: String,
        stream_id: String,
        sequence: u64,
        process_gen: String,
    },
    Prompt(String),
    /// A chat message written into a working agent's input, or a command of the
    /// agent's own: its receipt completes once the worker reports the write,
    /// with this detail and no `result`.
    Delivered(String, &'static str),
    Interrupt(String),
    /// An `interrupt` that closes the open menu, and nothing else.
    CloseMenu(String),
    /// A `model` switch's keys (designs/agent-auth.md §5): its answer
    /// completes the receipt, with this detail.
    Model(String, Option<&'static str>),
    /// The interrupt key the host wrote on its own authority for
    /// host-work's attempt (session-v1 R9.14 item 5): no receipt; its
    /// outcome goes to host-work (`host_interrupt_reports`).
    HostInterrupt(String),
}

/// What became of an interrupt written with host authority (session-v1
/// R9.14 item 5), as host-work hears it (`host_interrupt_reports`), once
/// per write. Everything but `Ok` and `ErrorAfterQueue` wrote nothing, so
/// host-work writes it again on its next pass while the intent is pending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterruptReport {
    /// The worker wrote it: delivered.
    Ok,
    /// Codex's worker consumed it: it only handed a waiting approval to
    /// Codex's own dialog, or fell in the consume window after such a
    /// release (`CONSUME_INPUT`). Nothing written.
    Consumed,
    /// Dropped at the worker's write boundary (a newer input epoch).
    Dropped,
    /// Nothing written: refused before it was queued, or it never reached
    /// the worker. Or unanswered: the process ended; nothing is left to
    /// interrupt, whatever was written.
    NoEffect,
    /// A writer error after queueing: it may have reached the terminal, so
    /// it counts as delivered (no blind second Esc; item 5's 10 s rule).
    ErrorAfterQueue,
}

/// What `HostBridge::host_interrupt` (or `host_interrupt_revoke_lease`)
/// did. Everything it caused is already performed: nothing to carry out.
#[derive(Debug, Clone, PartialEq)]
pub enum Interrupted {
    /// The input epoch moved, another controller's lease was revoked, and
    /// the interrupt key was written: its outcome comes in
    /// `host_interrupt_reports`.
    Written,
    /// Only another controller's lease was revoked (if any): the revoke-only
    /// call, or `host_interrupt` while a write of the attempt is
    /// outstanding. Nothing written.
    Revoked,
    /// Refused before anything moved: `NotCurrentTurn`, `NotExecuting` or
    /// `Halted` (never `Written` or `Revoked`).
    Refused(HostInterrupt),
}

/// The device list's publisher into the start view (Decision 16).
fn list_publisher(
    view: &Arc<std::sync::Mutex<StartView>>,
) -> crate::session_protocol::membership::Publisher {
    let view = view.clone();
    Box::new(move |state| {
        view.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .list = Some(state);
    })
}

/// Host-work's start check under the drive hook (debug builds): the
/// verdict the test last gave (`verdict.json`).
#[cfg(debug_assertions)]
struct DriveCheck(Arc<std::sync::atomic::AtomicBool>);

#[cfg(debug_assertions)]
impl crate::session_protocol::host::StartCheck for DriveCheck {
    fn check(
        &self,
        _req: &crate::session_protocol::host::StartRequest<'_>,
    ) -> crate::session_protocol::host::StartVerdict {
        use crate::session_protocol::host::StartVerdict;
        if self.0.load(Ordering::SeqCst) {
            StartVerdict::Go
        } else {
            StartVerdict::Withdraw
        }
    }
}

/// Host-work's prompt `executing` at a start, reconciled with the adopted
/// worker's chat (session-v1 R9.14 items 5, 6; `reconcile_host_work`).
struct Reconciling {
    sid: String,
    process_gen: String,
    /// The turn it started, as journaled at the chat's acceptance.
    turn: TurnIds,
    /// When the start's recovery asked (the bridge's clock, ms): the wait
    /// for the adopted chat ends `RECONCILE_MS` after.
    since: u64,
}

/// The broker's view of one session the host knows.
struct PerSession {
    /// Registered with the host (an invalid id or generation never is).
    registered: bool,
    /// The host input epoch the worker's epoch was last synced to.
    host_epoch: u64,
    /// Remote bytes were sent under the worker's current epoch.
    dirty: bool,
    /// A lease was held at the last sync.
    held: bool,
    state: BrokerState,
    activity: Option<WorkerActivity>,
    remote: VecDeque<RemoteWrite>,
    /// Its conversations were told that a command's menu is open.
    menu: bool,
}

/// An approval the host opened, as the worker knows it.
struct OpenApproval {
    sid: String,
    /// The worker's request id (its hook's files).
    worker_id: String,
    /// The receipt whose answer was handed to the worker.
    receipt: Option<String>,
    /// The chat-v1 card (sessions with chat).
    card: Option<ApprovalCard>,
}

pub struct HostBridge {
    local: Option<(String, Identity)>,
    /// The `host-work` principal's internal attachment (session-v1 R9.14
    /// item 1): new at every start.
    host_work: Option<String>,
    /// What host-work's start check reads (design I.4.3; step 4's
    /// Decision 16): the session host's `StartCheck` (`DelegatedStart`)
    /// and the delegated dispatch share it. Never locked while calling
    /// into the session host.
    start_view: Arc<std::sync::Mutex<StartView>>,
    work: host_work_bridge::State,
    host: SessionHost<FileJournal>,
    dir: std::path::PathBuf,
    clock: Clock,
    /// The link generation whose identity was last considered
    /// (`sync_identity`).
    considered: Option<u64>,
    last_advance: u64,
    /// The device list is read again in the next pass, whatever its
    /// 100 ms cadence (`check_list`).
    list_due: bool,
    /// The host clock (§R9.5) at the last 100 ms pass: a pass also runs
    /// when it moved 100 ms (the device list's waits, service expiry and
    /// push resends are on it; the fixtures move it alone).
    last_host: (u64, u64),
    /// When the link's pairing capture was last checked.
    capture_checked: Instant,
    recovered: bool,
    per: BTreeMap<String, PerSession>,
    /// Adopted sessions to register with `restore_session`.
    restore: HashSet<String>,
    streams: HashMap<(String, String), FrameStream>,
    /// Open chat-v1 conversations per session.
    chats: HashMap<String, Conversations>,
    /// `next` tokens are made under this key (r8 §B): random per run.
    history_key: HistoryKey,
    /// request id → (session, conversation) of chat submits.
    submitters: HashMap<String, (String, String)>,
    /// Prompts pasted and not reported yet: request id → session.
    prompts: HashMap<String, String>,
    /// The files devices sent beside their prompts (`chat_files`).
    files: ChatFiles,
    /// Task turns' marks (`chat.task_turns`, `task_turns_bridge`): the task
    /// prompts whose user message the chat hasn't paired yet, and the
    /// sessions to mark again.
    task_turns: host_work_bridge::TaskTurns,
    /// The framing tags of the prompts this runtime pasted (`prompt_tags`):
    /// chat-v1 shows them to attachments with `control` only.
    prompt_tags: super::prompt_tags::PromptTags,
    /// Each session's `last_message` per kind of viewer
    /// (`session.last_message`, `last_message_bridge`).
    last_messages: last_message_bridge::LastMessages,
    /// The machine's numbers, for the owner's apps (`load_bridge`).
    loads: load_bridge::Loads,
    commands: command_pass::OwnerCommands,
    waiting: waiting_bridge::Waiting,
    /// Sessions whose terminal frames are held from attachments without
    /// `control` while a framed prompt's turn runs (`view_pause_pass`), as
    /// kept in each session's pause file.
    view_pauses: super::prompt_tags::Pauses,
    /// Sessions whose pause file was read (a restarted broker's adopted
    /// sessions, once each).
    pauses_loaded: HashSet<String>,
    /// Sessions whose pause file a failed write left behind `view_pauses`
    /// (`rewrite_pauses`), and when to try again.
    pauses_dirty: HashSet<String>,
    pauses_retry_at: Option<std::time::Instant>,
    /// Interrupts waiting for a turn to end, per session.
    interrupts: HashMap<String, Vec<String>>,
    pending: HashMap<(String, u64), Pending>,
    /// What became of interrupts written with host authority, for
    /// host-work (`host_interrupt_reports`): (the attempt's request id,
    /// report), in the order the answers came (a session's in its write
    /// order).
    interrupt_reports: Vec<(String, InterruptReport)>,
    /// The drive hook's own copy of `interrupt_reports` (debug builds): it
    /// reads this one, so host-work's intents, which drain the shared
    /// stream every pass, see every report (Task 16b review m7). Cleared
    /// each pass while the hook isn't set.
    #[cfg(debug_assertions)]
    drive_interrupt_reports: Vec<(String, InterruptReport)>,
    /// Debug builds: host interrupt writes handed to a worker so far, for
    /// the state dump (a test counts the writes themselves).
    #[cfg(debug_assertions)]
    host_interrupt_writes: u64,
    /// Debug builds: the chat-paste hook's writes waiting for their
    /// worker's answer, (session, sequence) → the hook's file name
    /// (`ATEM_TEST_CHAT_PASTE`).
    #[cfg(debug_assertions)]
    test_pastes: HashMap<(String, u64), String>,
    /// Host-work's prompts `executing` at the start, waiting for their
    /// adopted worker's chat (`reconcile_host_work`): request id → what is
    /// reconciled.
    reconciling: BTreeMap<String, Reconciling>,
    /// The drive hook's start-check verdict (debug builds): go, until the
    /// test says otherwise.
    #[cfg(debug_assertions)]
    drive_go: Arc<std::sync::atomic::AtomicBool>,
    /// approval_id → open approvals.
    approvals: HashMap<String, OpenApproval>,
    /// Rule revocations sent to a worker: request id → (session, rule id).
    revokes: HashMap<String, (String, String)>,
    /// The host has a device list, open or one that failed to open, as
    /// `sync_listed` last read it.
    listed: bool,
    /// The r9 device list (§R9.3; `session_protocol::membership`), when this
    /// host has one.
    membership: Option<MembershipHost>,
    /// Why the device list couldn't be opened (remote sessions disabled).
    membership_error: Option<String>,
    /// Test rigs with no real list: stands in for a pinned one.
    #[cfg(test)]
    pub(super) list_pinned_in_test: bool,
    /// Fence effects of the device list's start, for the first pass.
    membership_effects: Vec<Effect>,
    /// r9 admission over the link's channel envelopes (§R9.7a).
    r9: R9Host,
    /// The App's link generation r9's relay traffic runs on (the Station
    /// link, the relay's messages and the push hints' flush): authenticated
    /// by Astation, or routed (§R9.7b); none while Astation authenticates
    /// an authenticated link again.
    r9_link: Option<u64>,
    /// The channel layer's generation the r9 host's channels run on
    /// (§R9.7a, "Scope of a handle"; `App::r9_channel_gen`, which an
    /// unchanged re-authentication doesn't move), and the socket it runs
    /// on (`AstationClient::socket_id`).
    channel_link: Option<u64>,
    channel_socket: u64,
    /// The host's Station link (its calls and the Station's messages,
    /// host-work-v1 §11.4): only on a host with a pinned device list.
    station: Option<Station>,
    /// The Station link is withheld because the host doesn't run under
    /// its opened list's pin (`runs_under_pin`), as the last pass said in
    /// runtime.log: a line when it begins and one when it ends.
    pin_withheld: bool,
    /// The App's record of the Station's suspension of this host's service
    /// (the delegated host-work design III.5), as the last pass read it:
    /// its origin and text, for the `Control feeds:` line.
    /// Its socket too (none: a connect's), so the line names it only as the
    /// reason of its own link's gate (review N3).
    suspension: Option<(Option<String>, String, Option<u64>)>,
    /// The App's last `service_suspended` notice the Station link took,
    /// and one taken but not applied yet (its socket and text): the
    /// Station link isn't on that socket yet.
    suspension_applied: u64,
    suspension_pending: Option<(u64, String)>,
    /// Fetch results not carried because an entry didn't read back (never
    /// expected: they came from the strict reader).
    unconverted_fetches: u64,
    /// The profile (whether it is paired, for `NO_LIST_LINE`).
    profile: Option<crate::profile::Sources>,
    /// The profile's pairing files (the device list is reopened from them).
    pairing: Option<crate::paths::PairingPaths>,
    /// The pinned host's `host_channel_key`; r9 can't serve without it.
    host_key: Option<std::sync::Arc<HostKey>>,
    host_key_error: Option<String>,
    /// The device list's entry hashes up to its head, built once per head
    /// (§R9.7b: a relay's `host_route_ok` must name one of them).
    route_chain: std::cell::RefCell<Option<std::sync::Arc<Vec<atem_client::encoding::Hash32>>>>,
    /// The loaded key's public half (b64u), to tell a re-pin's new key.
    host_pub: Option<String>,
    /// Envelopes of an ended link generation dropped so far.
    stale_envelopes: u64,
    /// The device-list files as last opened (a change reopens them).
    list_stamp: Vec<Option<(u64, u64, i64, i64)>>,
    /// The sessions' repo keys and named groups, as their worker records
    /// say: with the groups' repos documents, what decides the group a
    /// session belongs to (designs/groups.md §4).
    repos: SessionRepos,
    /// The repos documents of this host's groups (`group_documents`).
    documents: super::group_documents::GroupDocuments,
    /// Sessions whose worker record (and repo key) wasn't read yet.
    group_unread: HashMap<String, Instant>,
    /// The `config.toml` `display_name` last logged as ignored (one
    /// runtime.log line per value, not one per reload).
    display_name_ignored: Option<String>,
    /// Unlock custody's rotation driver (#234, the custody plan's row 9):
    /// it runs while custody runs (`custody_runs`), its agent requests off
    /// the pass (`custody/pass.rs`).
    pub(super) custody: crate::runtime::custody::Custody,
    /// Unlock custody's r9 carrier (#234, the custody plan's row 11): the
    /// unlock record `atem cred unlock` shares with this bridge, the hints
    /// waiting for the link and the grants with the cred agent
    /// (`custody/unlock_pass.rs`).
    unlock: crate::runtime::custody::carrier::Carrier,
    /// K rotation v2 (#234): the custodians' `key_get` and `key_put`, what
    /// counts as the cred agent last said, the `key_needed` hints'
    /// episodes and the migration (`keys/pass.rs`).
    pub(super) keys: crate::runtime::keys::Keys,
    /// The host's lock state and what goes with it (`lock_pass.rs`).
    locks: host_work_bridge::Locks,
    /// The sync of memory and skills (`memory_pass.rs`).
    memory: host_work_bridge::MemoryPass,
}

/// Where effects go: the link's client and the broker's sessions.
struct Cx<'a> {
    client: &'a AstationClient,
    sessions: &'a mut BTreeMap<SessionId, BrokerSession>,
}

/// What the status row says during a turn Atem started.
pub const TASK: &str = "Task";

/// What the status row calls the holder of a control lease.
pub(super) fn controller(principal: &str) -> &'static str {
    match principal.split(':').next() {
        Some("member") => "Astation",
        Some("service") => "Integration",
        Some("browser") => "Browser",
        Some(wire::HOST_WORK_PRINCIPAL) => TASK,
        _ => "Remote",
    }
}

/// The files a prompt's payload names, none for most.
fn named_files(payload: &Value) -> Vec<String> {
    let files = payload.get(crate::session_protocol::wire::FILES_FIELD);
    files
        .and_then(crate::session_protocol::wire::file_ids)
        .unwrap_or_default()
}

impl HostBridge {
    /// This host's display name from `config` (at the bridge's open, and a
    /// `reload` after `atem config set display_name`): the welcomes that
    /// follow name it. Never an invalid one: a configured value that fails
    /// the rule (edited by hand) is ignored, with one runtime.log line per
    /// value, and the host goes by its default (the hostname, else the
    /// atem_id's host part).
    pub(super) fn set_display_name(&mut self, config: &crate::config::AtemConfig) {
        let host = crate::identity::display_name(config);
        if let Some(line) = self.display_name_line(&host) {
            eprintln!("{line}");
        }
        self.r9.set_display_name(Some(host.name));
    }

    /// The runtime.log line `host` calls for: one for a newly ignored
    /// configured value, none again for the same value.
    fn display_name_line(&mut self, host: &crate::identity::HostName) -> Option<String> {
        let Some((value, why)) = &host.ignored else {
            self.display_name_ignored = None;
            return None;
        };
        if self.display_name_ignored.as_deref() == Some(value.as_str()) {
            return None;
        }
        self.display_name_ignored = Some(value.clone());
        Some(crate::identity::ignored_line(value, why, &host.name))
    }

    /// Opens the journal in `dir` (one broker per config dir: another
    /// process holding it is an error), takes the next runtime epoch and
    /// builds the host under `profile`'s current identity.
    pub fn open(
        dir: &Path,
        profile: Option<&crate::profile::Sources>,
        clock: Clock,
    ) -> anyhow::Result<Self> {
        let journal = FileJournal::open(dir).map_err(|e| anyhow::anyhow!(e.0))?;
        // r8 §H: the previous run ended cleanly only if the journal's
        // clean-close record names its epoch, read before this run takes
        // the next one (which supersedes the record in any case).
        let epoch_pairing = profile.map(|p| &p.paths.pairing);
        let previous = match current_runtime_epoch(dir, epoch_pairing)? {
            PreviousEpoch::Known(previous) => previous,
            PreviousEpoch::Lost => {
                // No epoch matches: no clean close, no clean checkpoint
                // (queued work is rejected, recovery waits resume from the
                // last persisted time).
                eprintln!(
                    "atem runtime: {} is missing next to the session journal's state; \
                     the previous run is treated as not closed cleanly and this run takes \
                     an epoch above every one a surviving file names",
                    dir.join(RUNTIME_EPOCH_FILE).display()
                );
                0
            }
        };
        let epoch = next_runtime_epoch(dir, epoch_pairing)?;
        let mut identity = profile.map(start_identity).unwrap_or(Identity {
            account_id: UNPAIRED.into(),
            atem_device_id: UNPAIRED.into(),
            host_trust_gen: 0,
        });
        // r9: with a device list the host is the one it pins (§R9.2).
        if let Some((account, pin)) = profile.and_then(|p| membership::peek_pin(&p.paths.pairing))
            && wire::is_opaque_id(&account)
            && wire::is_opaque_id(&pin.host_id)
        {
            identity = Identity {
                account_id: account,
                atem_device_id: pin.host_id,
                host_trust_gen: pin.host_trust_gen.max(identity.host_trust_gen),
            };
        }
        let mut host = Self::build(journal, &identity, epoch, previous, &clock)?;
        // Host-work's start check (session-v1 R9.14 item 3) whenever a
        // session host is built: `restart_at` and `rebind` keep it, so every
        // host-work request of this run is checked against the view (none
        // installed would withdraw them all). The drive hook (debug builds)
        // replaces it with its own verdicts once host-work's attachment
        // exists.
        let start_view = Arc::new(std::sync::Mutex::new(StartView::new(
            &identity.atem_device_id,
        )));
        host.set_start_check(Box::new(DelegatedStart(start_view.clone())));
        // r9 §R9.3: the device list is opened before any remote admission
        // and before recovered work is resolved; its start fences go
        // through the host's §H fence now (only durable generations: no
        // attachment exists yet).
        let (membership, membership_error, membership_effects) = match profile {
            Some(profile) => {
                let mut fences = HostFences::new(&mut host);
                // The host encryption key: a carriage record the open replays
                // stamps a rotation's application with the clock's record
                // (review L1).
                let watch =
                    host_work_bridge::start_watch(dir.parent().unwrap_or(dir).to_path_buf());
                let opened = MembershipHost::open_watched(
                    &profile.paths.pairing,
                    dir,
                    epoch,
                    &host_now(),
                    &mut fences,
                    Some(watch),
                );
                let effects = fences.effects;
                match opened {
                    Ok(Some((membership, fenced))) => {
                        if !fenced.is_empty() {
                            eprintln!(
                                "atem runtime: device list: replayed {} fence(s) at start",
                                fenced.len()
                            );
                        }
                        (Some(membership), None, effects)
                    }
                    Ok(None) => (None, None, effects),
                    Err(error) => {
                        eprintln!(
                            "atem runtime: device list: {error}; r9 remote access is refused"
                        );
                        (None, Some(error), effects)
                    }
                }
            }
            None => (None, None, Vec::new()),
        };
        let pairing = profile.map(|p| p.paths.pairing.clone());
        // §R9.6: the pairing directory vouches for the revoked grants'
        // files (its copy of their bound, and a pinned list's floor).
        let vouch = pairing
            .as_ref()
            .map(|p| crate::session_protocol::r9::PairingVouch {
                copy: p.revoked_floor.clone(),
                pin_floor: membership::pin_wall_floor(p),
            });
        let (host_key, host_key_error) = match (&membership, &pairing) {
            (Some(m), Some(pairing)) => {
                match membership::host_channel_seed(pairing, m.own_host(), &m.pin_of().host_id) {
                    Ok(seed) => (Some(std::sync::Arc::new(HostKey::new(&seed))), None),
                    Err(error) => {
                        eprintln!(
                            "atem runtime: device list: {error}; r9 remote access is refused"
                        );
                        (None, Some(error))
                    }
                }
            }
            _ => (None, None),
        };
        // The host encryption key (designs/offline-tasks.md §3.1): every pin keeps its ceremony's encryption key (host-work-v1
        // §11.5), so a pinned host holds none for its generation only when
        // it was pinned before that change, or its key file was lost or
        // moved aside since: it makes one now.
        if membership.is_some()
            && let Some(pairing) = &pairing
        {
            host_enc_lines(crate::session_protocol::r9::host_enc::ensure(
                pairing,
                dir,
                host.context().host_trust_gen,
            ));
        }
        // The start view is told the list's state at every change (Decision
        // 16) and its deferral is kept on disk.
        let mut membership = membership;
        if let Some(m) = membership.as_mut() {
            m.set_publisher(list_publisher(&start_view));
            // The host encryption key: a commit that sets this host's
            // pending encryption key stamps its application first.
            m.set_commit_watch(host_work_bridge::commit_watch(&start_view));
        }
        // A paired host with no device list serves no remote session:
        // runtime.log says so once now.
        let listed = membership.is_some() || membership_error.is_some();
        if !listed && profile.is_some_and(paired) {
            say_no_list();
        }
        // §R9.5: the previous run's clean checkpoint names its epoch.
        let checkpoint_clean = membership
            .as_ref()
            .map(|m| m.previous_checkpoint() == Some(previous));
        if checkpoint_clean == Some(false) {
            eprintln!(
                "atem runtime: device list: the previous run (epoch {previous}) left no clean checkpoint; recovery waits resume from the last persisted time"
            );
        }
        let host_pub = host_key
            .as_ref()
            .and(pairing.as_ref())
            .and_then(membership::peek_host_pub);
        let list_stamp = pairing
            .as_ref()
            .map(membership::list_stamp)
            .unwrap_or_default();
        // The rotation driver's agent: the running one (never started for
        // it); none in unit tests unless one gives its own.
        #[cfg(not(test))]
        let custody_agent: Arc<dyn crate::runtime::custody::jobs::AgentSource> =
            Arc::new(crate::runtime::custody::jobs::RunningAgent {
                lock: profile
                    .map(|p| p.paths.cred.agent_lock.clone())
                    .unwrap_or_default(),
                plain: profile
                    .map(|p| p.paths.cred.device_keys.clone())
                    .unwrap_or_default(),
                origin: dir
                    .parent()
                    .unwrap_or(dir)
                    .join(crate::runtime::custody::ORIGIN_FILE),
            });
        #[cfg(test)]
        let custody_agent: Arc<dyn crate::runtime::custody::jobs::AgentSource> =
            Arc::new(crate::runtime::custody::jobs::NoAgent);
        // K rotation v2's agent jobs and migration: the same running agent
        // (none in unit tests unless one gives its own).
        let keys_migrator: Arc<dyn crate::runtime::keys::Migrator> = match profile {
            #[cfg(not(test))]
            Some(src) => Arc::new(crate::runtime::keys::RelayMigrator {
                src: src.clone(),
                source: custody_agent.clone(),
            }),
            _ => Arc::new(crate::runtime::keys::NoMigrator),
        };
        let keys = crate::runtime::keys::Keys::new(custody_agent.clone(), keys_migrator);
        // The lock state: the same agent, and the Station's newest lock
        // statement (neither in unit tests unless one gives its own).
        #[cfg(not(test))]
        let cred_reads = Arc::new(host_work_bridge::StationReads);
        #[cfg(test)]
        let cred_reads = Arc::new(host_work_bridge::NoReads);
        let locks = host_work_bridge::Locks::new(
            custody_agent.clone(),
            cred_reads,
            profile.map(|p| p.paths.cred.clone()),
        );
        // The sync of memory and skills (none in unit tests).
        let syncs = profile.is_some() && !cfg!(test);
        let memory = host_work_bridge::MemoryPass::new(
            syncs.then(|| Arc::new(host_work_bridge::StationSync::default()) as Arc<_>),
        );
        // The groups' repos documents: the Station's, opened by the same
        // agent (neither in unit tests unless one gives its own).
        #[cfg(not(test))]
        let station: Arc<dyn super::group_documents::DocumentSource> =
            Arc::new(super::group_documents::StationDocuments);
        #[cfg(test)]
        let station: Arc<dyn super::group_documents::DocumentSource> =
            Arc::new(super::group_documents::NoStation);
        let documents = super::group_documents::GroupDocuments::new(
            dir.parent().unwrap_or(dir),
            station,
            custody_agent.clone(),
        );
        let mut bridge = Self {
            custody: crate::runtime::custody::Custody::new(custody_agent),
            keys,
            locks,
            memory,
            local: None,
            host_work: None,
            start_view,
            work: host_work_bridge::State::open(dir, profile.is_some()),
            repos: SessionRepos::default(),
            documents,
            group_unread: HashMap::new(),
            display_name_ignored: None,
            unlock: crate::runtime::custody::carrier::Carrier::new(
                crate::runtime::custody::unlock::Unlocks::new(),
            ),
            r9: {
                let mut r9 = R9Host::with_pairing(r9host::Limits::default(), Some(dir), vouch);
                // No service holds session-v1 until the control state is
                // loaded and read (ruling T35c).
                r9.start_services_unchecked();
                if let Some(pairing) = &pairing {
                    r9.set_store_paths(pairing.clone(), dir.to_path_buf());
                }
                r9
            },
            r9_link: None,
            channel_link: None,
            channel_socket: 0,
            station: None,
            pin_withheld: false,
            suspension: None,
            suspension_applied: 0,
            suspension_pending: None,
            unconverted_fetches: 0,
            profile: profile.cloned(),
            pairing,
            host_key,
            host_pub,
            stale_envelopes: 0,
            host_key_error,
            route_chain: Default::default(),
            list_stamp,
            host,
            dir: dir.to_path_buf(),
            clock,
            considered: None,
            last_advance: 0,
            list_due: false,
            last_host: (0, 0),
            capture_checked: Instant::now(),
            recovered: false,
            per: BTreeMap::new(),
            restore: HashSet::new(),
            streams: HashMap::new(),
            chats: HashMap::new(),
            history_key: HistoryKey::random(),
            submitters: HashMap::new(),
            prompts: HashMap::new(),
            files: ChatFiles::open(dir.parent().unwrap_or(dir), FileLimits::default()),
            task_turns: Default::default(),
            prompt_tags: Default::default(),
            last_messages: Default::default(),
            loads: Default::default(),
            commands: command_pass::OwnerCommands::marked_in(
                profile.map(|p| p.paths.running_commands.clone()),
            ),
            waiting: Default::default(),
            view_pauses: Default::default(),
            pauses_loaded: HashSet::new(),
            pauses_dirty: HashSet::new(),
            pauses_retry_at: None,
            interrupts: HashMap::new(),
            pending: HashMap::new(),
            interrupt_reports: Vec::new(),
            #[cfg(debug_assertions)]
            drive_interrupt_reports: Vec::new(),
            #[cfg(debug_assertions)]
            host_interrupt_writes: 0,
            #[cfg(debug_assertions)]
            test_pastes: HashMap::new(),
            reconciling: BTreeMap::new(),
            #[cfg(debug_assertions)]
            drive_go: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            approvals: HashMap::new(),
            revokes: HashMap::new(),
            listed,
            membership,
            membership_error,
            #[cfg(test)]
            list_pinned_in_test: false,
            membership_effects,
        };
        for ((sid, file_id), principal) in bridge.files.ready() {
            bridge.host.file_ready(&sid, &file_id, &principal);
        }
        // Every welcome names the host (designs/atem-identity.md).
        if let Some(profile) = profile {
            bridge.set_display_name(&profile.config);
        }
        // A request handled before the first pass is judged by the kept
        // documents too: a launch that names a group, or an agent's
        // `atem cred` that started this runtime.
        bridge.documents_pass();
        Ok(bridge)
    }

    /// A session-journal write failed: nothing is admitted until a restart
    /// (`atem status`).
    pub fn journal_halted(&self) -> bool {
        self.host.journal_halted()
    }

    fn build(
        journal: FileJournal,
        identity: &Identity,
        runtime_epoch: u64,
        previous_epoch: u64,
        clock: &Clock,
    ) -> anyhow::Result<SessionHost<FileJournal>> {
        let ctx = HostContext {
            account_id: identity.account_id.clone(),
            atem_device_id: identity.atem_device_id.clone(),
            host_trust_gen: identity.host_trust_gen,
            runtime_gen: uuid::Uuid::new_v4().to_string(),
            runtime_epoch,
        };
        let default = HostConfig::default();
        let config = HostConfig {
            wall_offset_ms: host_now().wall_ms.saturating_sub(clock.now()),
            ..default
        };
        SessionHost::open(ctx, config, journal, random_ids(), Some(previous_epoch))
            .map_err(|e| anyhow::anyhow!(e.0))
    }

    /// At an orderly stop (signal, idle exit, replacement), after the last
    /// pass: the delegated clock's last reading (host-work-v1 §11.6), and
    /// the journal's clean-close record, if it is healthy (r8 §H).
    pub fn close_cleanly(&mut self) {
        self.work_close();
        if let Some(membership) = self.membership.as_mut()
            && membership.close(&host_now())
        {
            eprintln!("atem runtime: device list checkpointed");
        }
        if self.host.close_cleanly() {
            eprintln!("atem runtime: session journal closed cleanly");
        } else {
            eprintln!(
                "atem runtime: session journal not closed cleanly (a write failed in this run)"
            );
        }
    }

    /// Why remote sessions are disabled since the start, if they are (the
    /// recovered requests couldn't be resolved durably).
    pub fn host_error(&self) -> Option<String> {
        self.host
            .start_error()
            .map(|e| format!("remote sessions disabled: {e}; restart Atem"))
    }

    /// The r9 device list: none (not paired for r9), open (Task 7 admits
    /// through it), or failed to open (Task 7 refuses r9 admission;
    /// `host_error` doesn't report it).
    #[cfg(test)]
    pub fn device_list(&self) -> membership::DeviceList {
        use membership::DeviceList;
        match (&self.membership, &self.membership_error) {
            (Some(_), _) => DeviceList::Open,
            (None, Some(_)) => DeviceList::Failed,
            (None, None) => DeviceList::None,
        }
    }

    /// Applies a carried suffix or window to the device list (§R9.3: one
    /// step of the pass, before the carrier's admission) and performs its
    /// fences: removed principals' attachments fenced, leases revoked,
    /// queued work rejected (r8 §H); on a write fault the same in memory and
    /// the journal halts. `None` without a device list.
    fn carry(&mut self, carried: &[StrictValue], cx: &mut Cx) -> Option<CarriageResult> {
        let membership = self.membership.as_mut()?;
        let mut fences = HostFences::new(&mut self.host);
        let result = membership.apply_carriage(carried, &host_now(), &mut fences);
        let effects = fences.effects;
        self.exec(effects, cx);
        self.sync_all(cx);
        Some(result)
    }

    /// Applies the entries the Station answered to a `membership_fetch`, as
    /// any carriage. Where it stopped at a deferred entry, if it did:
    /// nothing past it applies before its wait ends.
    fn carry_fetched(&mut self, entries: &[atem_client::SignedObject], cx: &mut Cx) -> Option<u64> {
        // Every entry or none: a carriage is never shortened.
        let carried: Result<Vec<StrictValue>, _> = entries
            .iter()
            .map(|e| StrictValue::parse(e.to_json().to_string().as_bytes(), usize::MAX))
            .collect();
        let Ok(carried) = carried else {
            self.unconverted_fetches += 1;
            if self.unconverted_fetches.is_power_of_two() {
                eprintln!(
                    "atem runtime: {} device-list fetch result(s) not carried (an entry didn't read back)",
                    self.unconverted_fetches
                );
            }
            return None;
        };
        let result = self.carry(&carried, cx)?;
        let effects = self.r9_call(|r9, parts| r9.carried(&result, None, parts));
        self.r9_exec(effects, cx);
        result.deferred_at()
    }

    /// Every pass, in debug builds: a test carriage
    /// (`ATEM_TEST_MEMBERSHIP_FAULTS/carry.json`, as the host's own relay
    /// fetch), whatever the clocks do (release builds: never one).
    fn test_carriage(&mut self, cx: &mut Cx) {
        if self.membership.is_none() {
            return;
        }
        if let Some(text) = super::test_hooks::membership_carry() {
            let entries = StrictValue::parse(text.as_bytes(), usize::MAX)
                .ok()
                .and_then(|v| v.get("entries"))
                .and_then(|e| e.items());
            let line = match entries {
                Some(entries) => match self.carry(&entries, cx) {
                    Some(result) => {
                        let carried = self.r9_call(|r9, parts| r9.carried(&result, None, parts));
                        self.r9_exec(carried, cx);
                        format!(
                            "{:?} head={} fences={}",
                            result.carried,
                            self.membership.as_ref().map_or(0, |m| m.head().seq),
                            result.fences.len()
                        )
                    }
                    None => "no device list".into(),
                },
                None => "unreadable carry.json".into(),
            };
            super::test_hooks::membership_carried(&line);
        }
    }

    /// The device list's 100 ms pass: recovery waits on the host clock, the
    /// time waited persisted.
    fn membership_pass(&mut self, cx: &mut Cx) {
        self.reopen_list_if_changed(cx);
        if self.membership.is_none() {
            return;
        }
        let pending = std::mem::take(&mut self.membership_effects);
        if !pending.is_empty() {
            self.exec(pending, cx);
        }
        if self
            .membership
            .as_ref()
            .is_some_and(MembershipHost::unpaired)
        {
            // `atem unpair` removed the device list: this host has none now,
            // and every channel ends.
            self.membership = None;
            self.sync_list_view();
            self.host_key = None;
            self.host_pub = None;
            self.restart_channels(cx);
            self.sync_listed();
        }
        let Some(membership) = self.membership.as_mut() else {
            return;
        };
        let mut fences = HostFences::new(&mut self.host);
        let now = host_now();
        let changes = membership.advance(&now, &mut fences);
        // Paired during the account's recovery (#234 item 2): once it took
        // effect here, the entries held behind it apply (this host's own
        // `add_host` among them), as any carriage.
        let held = membership.apply_held(&now, &mut fences);
        let effects = fences.effects;
        if !effects.is_empty() {
            self.exec(effects, cx);
            self.sync_all(cx);
        }
        if let Some(result) = held {
            let carried = self.r9_call(|r9, parts| r9.carried(&result, None, parts));
            self.r9_exec(carried, cx);
        } else if !changes.is_empty() {
            self.r9_call(|r9, parts| r9.announce(parts));
        }
    }

    // ── r9 (§R9.7a) ──

    /// An envelope of another channel generation (it arrived on a link
    /// since replaced): its channel ended with that generation; dropped,
    /// counted in runtime.log.
    fn stale_envelope(&mut self, link_gen: u64) {
        self.stale_envelopes += 1;
        if self.stale_envelopes.is_power_of_two() {
            eprintln!(
                "atem runtime: r9: {} envelope(s) of an ended link generation dropped (the last of generation {link_gen})",
                self.stale_envelopes
            );
        }
    }

    /// Every channel ends while the socket stays up (a re-pin or unpair, or
    /// a re-authentication under another host identity: `sync_identity`):
    /// each live handle gets `close{closed}` on the link, the channel
    /// generation goes on (envelopes of this pass are still served).
    fn restart_channels(&mut self, cx: &mut Cx) {
        // The old pin's approvals and their hints go with it (§R9.9: a
        // hint is bound to the account, genesis and host trust generation),
        // and the key needs it tracked (review 2 of PR B, M1).
        self.r9.reset_push();
        self.keys.reset_identity();
        // The closes are queued in the engine with the ones already there
        // and sent on this socket by the pass's flush.
        let effects = self.r9_call(|r9, parts| r9.restart(parts));
        if let Some(link_gen) = self.channel_link {
            let up = self.r9_call(|r9, parts| r9.link_up(link_gen, parts));
            self.r9_exec(up, cx);
        }
        self.r9_exec(effects, cx);
    }

    /// The device list for `atem status`, `atem agent list` and the status
    /// row: `None` without one. Failed is shown too (`host_error` doesn't
    /// report it: the session host still runs for local agents, and
    /// `atem status`'s Authorization line points to this one).
    pub fn device_list_status(&self) -> Option<crate::runtime::protocol::DeviceListStatus> {
        let now = host_now();
        let mut status = device_list_status_of(
            self.membership.as_ref(),
            self.membership_error
                .as_deref()
                .or(self.host_key_error.as_deref()),
            self.r9.status().attachments,
            &now,
        )?;
        let push = self.r9.push_status(now.wall_ms);
        status.push_pending = push.pending;
        status.push_oldest_ms = push.oldest_ms;
        Some(status)
    }

    /// Whether the relay link answers a `host_challenge` now (§R9.7b): only
    /// with a pinned device list that can serve (not frozen, faulted or
    /// held; the journal not halted; the host channel key loaded) and that
    /// still holds this host (no `remove_host` of it), at its head. Push's
    /// suppression rules (§R9.9) with the same words.
    pub(super) fn route_state(&self) -> RouteState {
        if self.host.journal_halted() {
            return RouteState::Off("journal halted");
        }
        if self.membership_error.is_some() {
            return RouteState::Off("device list failed");
        }
        let Some(m) = &self.membership else {
            return RouteState::Off(r9host::push::NO_LIST);
        };
        if m.unpaired() {
            return RouteState::Off(r9host::push::NO_LIST);
        }
        // The list's own state first: "removed" is a reading of an open
        // committed head.
        if m.is_frozen() {
            return RouteState::Off("device list frozen");
        }
        if m.faulted().is_some() {
            return RouteState::Off("device list faulted");
        }
        if m.held().is_some() {
            return RouteState::Off("device list held");
        }
        // Paired during the account's recovery (#234 item 2), like
        // "removed" a reading of an open committed head: its own `add_host`
        // is held behind the recovery, not in its committed list yet (or
        // never applies), so no proof until it is.
        if let Some(wait) = m.recovery_wait(&host_now()) {
            return RouteState::Off(wait.route());
        }
        // Removed from its own list (a `remove_host` of it committed; its
        // key no longer the list's after a restart, so before the key's
        // check): a proof would be refused (`unknown_host`), so none is
        // signed and nothing reconnects for one.
        if m.removed(&host_now()).is_some() {
            return RouteState::Off(crate::session_protocol::membership::HOST_REMOVED);
        }
        let Some(key) = &self.host_key else {
            return RouteState::Off("no host channel key");
        };
        let log = m.membership();
        let head = m.head();
        let mut cached = self.route_chain.borrow_mut();
        let current = cached.as_ref().is_some_and(|chain| {
            usize::try_from(head.seq).is_ok_and(|n| chain.len() == n)
                && chain.last() == Some(&head.hash)
        });
        if !current {
            *cached = Some(std::sync::Arc::new(
                log.entries().iter().map(|e| e.hash()).collect(),
            ));
        }
        let chain = cached.clone().expect("built above");
        RouteState::Ready {
            held: m.needs_update().is_some(),
            id: RouteIdentity {
                account_id: log.account_id().to_owned(),
                genesis_hash: log.genesis_hash(),
                host_id: m.pin_of().host_id.clone(),
                head,
                chain,
            },
            key: key.clone(),
        }
    }

    /// Runs `f` on the r9 host with this bridge's session host, device
    /// list and clocks.
    fn r9_call<T>(&mut self, f: impl FnOnce(&mut R9Host, &mut R9Parts<'_, FileJournal>) -> T) -> T {
        let list = match (
            &mut self.membership,
            &self.membership_error,
            &self.host_key,
            &self.host_key_error,
        ) {
            (_, Some(error), _, _) => r9host::DeviceList::Failed(error),
            (Some(m), None, Some(key), _) => r9host::DeviceList::Open { m, key: &**key },
            (Some(_), None, None, Some(error)) => r9host::DeviceList::Failed(error),
            (Some(_), None, None, None) => r9host::DeviceList::Failed("no host channel key"),
            (None, None, _, _) => r9host::DeviceList::None,
        };
        let mut parts = R9Parts {
            host: &mut self.host,
            list,
            now: R9Now {
                mono: self.clock.now(),
                host: host_now(),
                boot_ms: super::host_clock::os::boot_ns() / 1_000_000,
            },
        };
        let out = f(&mut self.r9, &mut parts);
        self.forget_ended();
        // A channel opened or closed: the natives' gates follow it.
        self.refresh_gates();
        out
    }

    /// What the start view reads of the r9 engine: the caught-up natives
    /// (design I.5.8, "Native senders"), those holding an open channel whose
    /// `hello` carriage brought the host up to their own head
    /// (`R9Host::native_caught_up`), and the revoked browser grants
    /// (`R9Host::revoked_grants`).
    fn refresh_gates(&mut self) {
        let natives = self
            .r9
            .caught_up_natives()
            .into_iter()
            .map(|(principal, _)| principal)
            .collect();
        let revoked = self.r9.revoked_grants();
        let mut view = self.start_view();
        view.gates.set_caught_up(natives);
        view.revoked_grants = revoked;
    }

    /// The start view, locked (a poisoned lock is taken as it is: the view
    /// holds no invariant a panic could break halfway).
    pub(super) fn start_view(&self) -> std::sync::MutexGuard<'_, StartView> {
        self.start_view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The start view's device list follows `self.membership`: a list that
    /// opened tells it its state at every change (a new one is given the
    /// publisher here), and none (unpaired, failed, being reopened) leaves
    /// it without one, so no task starts.
    fn sync_list_view(&mut self) {
        match self.membership.as_mut() {
            Some(m) if m.has_publisher() => {}
            Some(m) => {
                m.set_publisher(list_publisher(&self.start_view));
                m.set_commit_watch(host_work_bridge::commit_watch(&self.start_view));
            }
            None => self.start_view().list = None,
        }
    }

    /// The session host's effects of an r9 call.
    fn r9_exec(&mut self, effects: Vec<Effect>, cx: &mut Cx) {
        self.exec(effects, cx);
        self.sync_all(cx);
    }

    /// Approval cards and session rules are shown to (and answerable by)
    /// an attachment with `control`; an r9 principal also needs the
    /// `approval` op when it is scoped (§R9.6: a service without it gets
    /// no cards).
    fn shows_cards(&self, attachment: &str) -> bool {
        self.host.attachment_can(attachment, Permission::Control)
            && (!self.r9.owns(attachment) || self.r9.sees_approvals(attachment))
    }

    /// A session the runtime just added (launched or adopted), before any
    /// pass registered it: its repo key and its workspace are read
    /// now from its worker's record, written before the worker's `hello`,
    /// so a task sent right after a launch finds it by its group; a pass
    /// would learn them only after requests handled in between.
    pub fn session_added(&mut self, sid: &SessionId) {
        if let Some(state) = self.dir.parent()
            && let Ok(record) =
                super::worker::read_record(&super::worker::record_path(state, sid.as_str()))
        {
            self.repos
                .session(sid.as_str(), record.repo_key, record.group_id);
            if let Some(id) = record.workspace_id {
                self.workspace_used(&id);
            }
        }
    }

    /// A session the runtime removed: its repo key and group go with it
    /// when the session host never got it (no pass registered it); one it
    /// has keeps them until the pass sent its removal (`sync_sessions`), so
    /// the removal reaches whoever saw it. Its workspace, if any, was used
    /// until now.
    pub fn session_removed(&mut self, sid: &SessionId, workspace: Option<&str>) {
        if !self.per.get(sid.as_str()).is_some_and(|p| p.registered) {
            self.repos.forget(sid.as_str());
            self.host.forget_group(sid.as_str());
        }
        if let Some(id) = workspace {
            self.workspace_used(id);
        }
    }

    /// What this host judges a group by now: its committed list and the
    /// repos documents it holds.
    pub(super) fn groups(&self) -> Groups<'_> {
        Groups {
            list: self
                .membership
                .as_ref()
                .filter(|m| !m.unpaired())
                .map(|m| m.membership()),
            repos: self.documents.held(),
            host_id: &self.host.context().atem_device_id,
        }
    }

    /// [`HostBridge::groups`] as they stand, for a terminal's launch.
    pub fn local_groups(&self) -> LocalGroups {
        let groups = self.groups();
        LocalGroups {
            list: groups.list.cloned(),
            repos: self.documents.held().clone(),
            host_id: groups.host_id.into(),
        }
    }

    /// The group session `sid` belongs to now (its id).
    pub(super) fn group_of(&self, sid: &str) -> Option<String> {
        let repo_key = self.repos.key_of(sid).unwrap_or_default();
        self.groups().of(repo_key, self.repos.named_of(sid))
    }

    /// Where the credentials of session `sid` are looked up from now, or
    /// why that can't be told yet (its record or a group's repos not read).
    pub fn credential_place(&self, sid: &str) -> Result<Place, String> {
        let repo_key = self.repos.repo_of(sid).flatten();
        self.place_in(sid, repo_key, self.repos.named_of(sid))
    }

    /// [`HostBridge::credential_place`] of session `sid` whose workspace has
    /// `repo_key` (none: it couldn't be read), its launch naming `named`.
    pub(super) fn place_in(
        &self,
        sid: &str,
        repo_key: Option<&str>,
        named: Option<&str>,
    ) -> Result<Place, String> {
        self.groups().place_of(sid, repo_key, named)
    }

    /// The groups' repos documents (`group_documents`): those held given
    /// to the start check when they change.
    fn documents_pass(&mut self) {
        let membership = self.membership.as_ref().filter(|m| !m.unpaired());
        // Held at an unknown action, a host makes no Station call but the
        // device list's (designs/groups.md §8).
        let may_fetch = membership.is_some_and(|m| m.needs_update().is_none());
        let changed = self.documents.pass(
            membership.map(|m| m.membership()),
            &self.host.context().atem_device_id,
            self.keys.held(),
            may_fetch,
            Instant::now(),
        );
        if changed {
            self.start_view().repos = self.documents.held().clone();
        }
    }

    /// `atem status`'s `Groups:` line, while a list is pinned.
    pub fn groups_status(&self) -> Option<String> {
        let groups = self.groups();
        Some(self.documents.status(groups.list?, groups.host_id))
    }

    /// The group each session belongs to (designs/groups.md §4): once
    /// a session's changes, the session host is given it (its copy, which
    /// decides who the session's changes go to and what r9 lets through),
    /// so attachments whose `groups` scope now holds the session get its
    /// descriptor and those whose scope lost it get a `sessions` snapshot
    /// without it (§4 "Scope gap", §R9.6; out-of-scope ones still get
    /// nothing).
    fn group_pass(&mut self, cx: &mut Cx) {
        self.documents_pass();
        if !self.group_unread.is_empty()
            && let Some(state) = self.dir.parent().map(Path::to_path_buf)
        {
            // A record not there yet (or unreadable) is looked for again
            // every `RECORD_RETRY`, not every pass.
            let now = Instant::now();
            let due: Vec<String> = self
                .group_unread
                .iter()
                .filter(|(_, at)| now >= **at)
                .map(|(sid, _)| sid.clone())
                .collect();
            for sid in due {
                let path = super::worker::record_path(&state, &sid);
                match super::worker::read_record(&path) {
                    Ok(record) => {
                        self.group_unread.remove(&sid);
                        self.repos.session(&sid, record.repo_key, record.group_id);
                    }
                    Err(_) => {
                        self.group_unread.insert(sid, now + RECORD_RETRY);
                    }
                }
            }
        }
        // Before the changes: a message that waits on a session whose group
        // can't be told isn't out of its sender's scope.
        for sid in self.host.sessions_keeping() {
            let named = self.repos.named_of(&sid);
            let key = self.repos.key_of(&sid).unwrap_or_default();
            let untold = self.group_unread.contains_key(&sid)
                || self.groups().untold(key, named, |_| true).is_some();
            self.host.group_untold(&sid, untold);
        }
        // Every session whose group changed, handed over at once: an
        // attachment that lost sight of any gets one snapshot.
        let changes: Vec<(String, Option<String>)> = self
            .per
            .iter()
            .filter(|(_, per)| per.registered)
            .filter_map(|(sid, _)| {
                let group = self.group_of(sid);
                (self.host.session_group(sid) != group.as_deref()).then(|| (sid.clone(), group))
            })
            .collect();
        if !changes.is_empty() {
            self.host.registry_rescope_all(changes);
            let effects = self.host.take_effects();
            self.r9_exec(effects, cx);
        }
    }

    /// The broker's side of the r9 attachments that ended, however they did:
    /// their streams, conversations and remote writes go.
    fn forget_ended(&mut self) {
        for attachment in self.r9.take_ended() {
            self.streams.retain(|(att, _), _| *att != attachment);
            self.last_messages.forget_attachment(&attachment);
            self.loads.forget_attachment(&attachment);
            for chats in self.chats.values_mut() {
                chats.map.retain(|_, c| c.attachment != attachment);
            }
            for per in self.per.values_mut() {
                per.remote.retain(|w| w.attachment != attachment);
            }
        }
    }

    /// Channels run on the channel layer's generation of the link: a new
    /// one (a new socket's link) starts a new set (the old one's channels
    /// all closed, §R9.7a 6). An unchanged re-authentication over the same
    /// socket keeps the generation, and so the channels (Atem's amendment
    /// of item 6 at Astation's request, #120 7669966860).
    fn sync_channel_link(&mut self, want: Option<u64>, cx: &mut Cx) {
        // A generation is one socket's: another socket under the same
        // number is a new one too.
        if want == self.channel_link
            && (want.is_none() || cx.client.socket_id() == self.channel_socket)
        {
            return;
        }
        // The link no longer carries channels on a socket that is still up
        // (a Station switch's block), or a new generation: the router
        // learns each channel ended (§R9.7a 6), the closes handed to that
        // socket now, before anything of the new generation; what it can't
        // take now is dropped and counted (N9). A socket that is gone takes
        // everything with it.
        // Live: the generation's own socket is still up (a reconnect made a
        // new socket, and the old generation's closes never go on it).
        let live = !cx.client.is_ws_closed() && cx.client.socket_id() == self.channel_socket;
        let client = cx.client;
        let mut effects = self.r9_call(|r9, parts| {
            if live {
                r9.end_generation(parts, &mut |text| client.try_send_channel(text))
            } else {
                r9.link_down(parts)
            }
        });
        if let Some(link_gen) = want {
            effects.extend(self.r9_call(|r9, parts| r9.link_up(link_gen, parts)));
        }
        self.channel_link = want;
        self.channel_socket = cx.client.socket_id();
        self.r9_exec(effects, cx);
    }

    /// The host's Station link follows the r9 link (host-work-v1 §11.4):
    /// only on a host with a pinned device list
    /// ([`HostBridge::custody_runs`]); otherwise the bridge has none and the
    /// Station's messages are dropped, as before. A new generation starts
    /// afresh, its kind and the selected Station's origin taken then.
    fn sync_station_link(&mut self, app: &App) {
        if !self.custody_runs() {
            // The rotation driver starts afresh when custody runs again.
            self.custody.stop();
            self.station = None;
            self.suspension = None;
            return;
        }
        // The Station's suspension, as the App recorded it (III.5).
        self.suspension = app
            .service_suspension
            .as_ref()
            .map(|s| (s.origin.clone(), s.text.clone(), s.socket()));
        // No link carries a Station link while the host doesn't run under its
        // list's pin yet (a pin read mid-write, taken at the next pass): the
        // link's association is never taken under that passing identity, whose
        // end would read as the host's identity changing on its link (§11.4)
        // and reconnect it. Withheld for the pin: said in runtime.log as it
        // begins (with what differs: a mismatch that lasts, the trust store's
        // verified entry against the list's pin, would otherwise leave custody
        // and the feeds idle unexplained) and as it ends, never each pass.
        let mismatch = self.pin_mismatch();
        if mismatch.is_some() != self.pin_withheld {
            self.pin_withheld = mismatch.is_some();
            say_pin_withheld(match &mismatch {
                Some(why) => format!(
                    "atem runtime: Station link withheld: {why}; custody and the control feeds wait until the host runs under the pin"
                ),
                None => {
                    "atem runtime: Station link no longer withheld for the device list's pin".into()
                }
            });
        }
        let link_gen = self.r9_link.filter(|_| mismatch.is_none());
        self.station.get_or_insert_with(Station::new);
        // The identity first: a new socket is authenticated under the
        // host's identity now (§11.4 "An identity change").
        self.station_identity();
        let clocks = host_work_bridge::sync_clocks();
        let channels_up = self.channel_link.is_some();
        let station = self.station.get_or_insert_with(Station::new);
        // The pass's clocks first: a new link generation begins now.
        station.on_clocks(clocks);
        station.sync_link(
            link_gen,
            app.astation_client.socket_id(),
            || station_link_kind(app),
            || app.astation_client.selected_station_origin(),
        );
        // What the link tells of the native mailbox's announcement
        // (designs/offline-tasks.md §3.7): the route on its socket (a
        // Station's challenge or verdict, a proof, the `host_features`
        // announcements handed to it), and whether the channel layer is up
        // (with no Station link, a caught-up channel can exist only then).
        station.on_route(app.astation_client.route_contact());
        station.on_channels(channels_up);
        // The native mailbox's rows as committed, before its gate part goes
        // to the start view with the feed's (designs/offline-tasks.md §3.7).
        self.mail_observe_of(crate::runtime::delegated::mailbox::MailboxKind::Native);
        // The gate follows the link and the time (60 s without `heads`)
        // at every pass, whatever the Station sends.
        self.feed_advance(clocks);
        self.refresh_fetch_view();
    }

    /// The start view's copy of the host's own fetch on its Station link
    /// (the gates' device-list part, design I.5.8), after the link or its
    /// fetch changed. The list it is judged against is the view's own, as
    /// it commits.
    fn refresh_fetch_view(&self) {
        let fetch = self.station.as_ref().and_then(Station::list_fetch);
        self.start_view().fetch = fetch;
    }

    /// The device list's deferral, as the fetch reads it: the deferred
    /// entry's `seq` (design I.4.3).
    fn list_deferral(&self) -> Option<u64> {
        self.membership
            .as_ref()
            .and_then(MembershipHost::deferred_stop)
            .map(|d| d.seq)
    }

    /// The Station's messages of this pass, as received, each with the route
    /// counts on its socket when it was read, and the host's calls
    /// ([`Self::station_pass_at`], at the pass's clocks). Nothing on
    /// a host with no Station link (no list pinned: the messages are
    /// dropped, and no clock is read).
    fn station_pass(&mut self, messages: Vec<(String, Option<RouteContact>)>, cx: &mut Cx) {
        if self.station.is_none() {
            return;
        }
        self.station_pass_at(messages, host_work_bridge::sync_clocks(), cx);
    }

    /// The Station's messages of this pass, as received (each with the
    /// route counts it was read under: a `heads` is judged by them, not by
    /// the route's counts at this pass, designs/offline-tasks.md §3.7), at
    /// the pass's clocks `now`, and the host's calls: the device list's
    /// fetch (design I.5.8, session-v1 R9.3) and the feed sync's (its tick
    /// after the messages). A fetch result is applied as any carriage, with
    /// no more trust than any carrier: the list's own verification
    /// (`carry`), then the r9 engine's effects (`R9Host::carried`: fences,
    /// push recipients, `membership_head`). Calls go on the link's control
    /// queue, as the relay's push messages.
    fn station_pass_at(
        &mut self,
        messages: Vec<(String, Option<RouteContact>)>,
        now: Clocks,
        cx: &mut Cx,
    ) {
        // An identity the pass took before its Station messages (a re-pin
        // read with the pass's first requests) ends the link's association
        // before any of them is read (§11.4 "An identity change").
        self.station_identity();
        let applied = self.membership.as_ref().map(MembershipHost::head);
        let deferred = self.list_deferral();
        let Some(station) = self.station.as_mut() else {
            return;
        };
        // The pass's clocks for what the link tells of the native mailbox
        // (its `heads` stamped with them).
        station.on_clocks(now);
        let mut calls: Vec<StationCall> = station
            .tick(now.mono_ms, applied, deferred)
            .into_iter()
            .map(StationCall::Fetch)
            .collect();
        for (text, stamp) in messages {
            let applied = self.membership.as_ref().map(MembershipHost::head);
            let deferred = self.list_deferral();
            // The mailbox's committed cursor before its message (a `heads`
            // compares its head with it).
            self.mail_observe();
            let Some(station) = self.station.as_mut() else {
                return;
            };
            let inbound = station.receive_stamped(&text, stamp, applied, deferred);
            // A `heads` may name a head beyond the list: the gate's
            // device-list part follows before anything else runs; so does
            // its feed part after a refusal (Decision 16).
            self.refresh_fetch_view();
            self.publish_feed_gates();
            match inbound {
                StationInbound::Nothing => {}
                // The host's mailboxes (host-work-v1 §11.5;
                // designs/offline-tasks.md §3.2), each message for its client.
                StationInbound::Mailbox(to, message) => self.mail_inbound(to, message),
                // The gates closed already (Decision 20); the
                // acknowledgments' book holds what it owes (Task 36).
                StationInbound::AckRefused => self.ack_refused(),
                // Unlock custody's answers (#234): for the rotation driver.
                StationInbound::Custody(answered) => self.custody_answered(answered),
                // The fetch took the announced list head; the feed sync
                // takes its feeds (§11.4).
                StationInbound::Heads(heads, fetch) => {
                    // A fresh fetch's start, for custody (its retries after a
                    // `not_a_custodian`).
                    self.custody.driver.on_heads();
                    calls.extend(fetch.map(StationCall::Fetch));
                    calls.extend(self.feed_heads(&heads));
                    self.publish_feed_gates();
                    // The mailbox head the link took (rule 6): a reset
                    // marked.
                    self.mail_step();
                }
                StationInbound::Page(page) => {
                    calls.extend(self.feed_page(page));
                    // The page's gate, as it committed (Decision 16).
                    self.publish_feed_gates();
                }
                StationInbound::Carry(entries) => {
                    let stopped_at = self.carry_fetched(&entries, cx);
                    let after = self.membership.as_ref().map(MembershipHost::head);
                    if let (Some(before), Some(after), Some(station)) =
                        (applied, after, self.station.as_mut())
                        && let Some(call) = station.fetch.carried(&before, &after, stopped_at)
                    {
                        calls.push(StationCall::Fetch(call));
                    }
                }
            }
        }
        // The feed sync's tick after the pass's messages: a page that came
        // before its call's 35 s deadline answers it first, never drained
        // as a retired call's (Task 33 re-review 3, m1; ruling C1b-a).
        calls.extend(self.feed_tick(now));
        self.mail_tick(now.mono_ms);
        // The device list may have moved (a carriage): pending control
        // records are applied again.
        self.feeds_reverify();
        // What the records' effects asked once they committed (design
        // I.5.5): withdrawals, fences, intents; then the services'
        // admission as the committed standings have it (a hold's fence).
        self.effects_pass(cx);
        // The acknowledgments due (Task 36, §11.4): after the records'
        // commits and their followups (a revoke's or a hold's session-v1
        // fence), so a result goes once its effects are durable and its
        // fence ran.
        let acks = self.acks_due();
        let mail = self.mail_outgoing();
        // Unlock custody's puts unanswered for 35 s retired, after the
        // pass's messages, so an answer read in its put's deadline pass
        // answers it (ruling C1b-a, as the feed sync and the mailboxes);
        // then the rotation driver's pass (its copies handed in), and its
        // puts due.
        if let Some(station) = self.station.as_mut() {
            station.custody.tick(now.mono_ms);
        }
        self.custody_drive(now.mono_ms);
        // Held at an action this build doesn't know (designs/groups.md
        // §8): the device list's fetch is the host's only Station call.
        let fetch_only = self
            .membership
            .as_ref()
            .is_some_and(|m| m.needs_update().is_some());
        let Some(station) = self.station.as_mut() else {
            return;
        };
        // A `control_sync` goes only while it is the live call: one retired
        // in this same pass is never sent (ruling C1b-b, m2).
        let mut syncs = Vec::new();
        let mut calls: Vec<StationCall> = calls
            .into_iter()
            .filter_map(|call| match call {
                StationCall::Sync(sync) => {
                    syncs.push(sync);
                    None
                }
                fetch => Some(fetch),
            })
            .collect();
        calls.extend(
            station
                .feed
                .outgoing(syncs)
                .into_iter()
                .map(StationCall::Sync),
        );
        calls.extend(mail);
        calls.extend(
            station
                .custody
                .outgoing()
                .into_iter()
                .map(StationCall::CustodyPut),
        );
        // Only on the Station link.
        let linked = station.link().is_some();
        let mut custody_put = false;
        for call in calls {
            let sent = linked
                && (!fetch_only || matches!(call, StationCall::Fetch(_)))
                && call
                    .to_text()
                    .is_some_and(|text| cx.client.try_send_wire(text).is_ok());
            custody_put |= sent && matches!(call, StationCall::CustodyPut(_));
            if !sent {
                match call {
                    StationCall::Fetch(_) => station.fetch.unsent(),
                    StationCall::Sync(sync) => station.feed.unsent(&sync.request_id),
                    // Its client's (the other has no such call: a no-op).
                    StationCall::MailboxSync(sync) => {
                        station.mailbox.unsent(&sync.request_id);
                        station.native.unsent(&sync.request_id);
                    }
                    StationCall::MailboxDone(done) => {
                        station.mailbox.done_unsent(&done.request_id);
                        station.native.done_unsent(&done.request_id);
                    }
                    StationCall::MailboxPut(put) => station.puts.unsent(&put.request_id),
                    StationCall::CustodyPut(put) => station.custody.unsent(&put.request_id),
                }
            }
        }
        // Debug builds: the runtime is killed here, a custody put handed to
        // the link and its answer not read (tests/custody_binary.rs).
        #[cfg(not(test))]
        if custody_put {
            crate::runtime::test_hooks::crash_point(
                "crash_after_custody_put",
                "crash_after_custody_put (a custody put went, its answer not read)",
            );
        }
        #[cfg(test)]
        let _ = custody_put;
        // The acks the link took are marked sent; one it didn't take, or
        // the shared builder refuses (logged: the first, then at powers of
        // two), stays due.
        let mut acked = Vec::new();
        for due in acks {
            let Some(text) = self.ack_text(&due) else {
                continue;
            };
            if linked && !fetch_only && cx.client.try_send_wire(text).is_ok() {
                acked.push(due);
            }
        }
        // Debug builds: the runtime is killed here, results handed to the
        // link and not marked sent (VII.A test 7).
        #[cfg(not(test))]
        if acked.iter().any(|due| !due.ack.results.is_empty()) {
            crate::runtime::test_hooks::crash_point(
                "crash_after_ack_handoff",
                "after handing acknowledgments to the link, before their sent marks",
            );
        }
        self.acks_sent(&acked);
        self.publish_feed_gates();
        self.refresh_fetch_view();
    }

    /// The device list changed on disk while the runtime runs (a pairing
    /// pinned one, `atem unpair` removed it, a re-pin replaced it): it is
    /// opened again, the session host takes the pin's identity, and every
    /// channel starts over.
    fn reopen_list_if_changed(&mut self, cx: &mut Cx) {
        let Some(pairing) = self.pairing.clone() else {
            return;
        };
        let stamp = membership::list_stamp(&pairing);
        if stamp == self.list_stamp {
            return;
        }
        // A pin is written file by file, under the pairing's lock: while that
        // is held the files are half of one, and the next pass looks again.
        // (Never waited for: a pairing holds it over calls to the cred agent.
        // One that can't be taken at all, the open below says.)
        let whole = match crate::memory::trust::TrustStore::try_lock(&pairing.trust_gen) {
            Ok(None) => return,
            lock => lock,
        };
        self.list_stamp = stamp;
        // Our own writes move the stamp too: only another pin matters.
        let pinned = membership::peek_pin_genesis(&pairing);
        let host_pub = membership::peek_host_pub(&pairing);
        drop(whole);
        let same = match (&self.membership, &pinned) {
            (Some(m), Some((account, pin, genesis))) => {
                !m.unpaired()
                    && m.membership().account_id() == account
                    && m.pin_of() == pin
                    && m.membership().genesis_hash().to_hex() == *genesis
                    && (self.host_key.is_none() || host_pub == self.host_pub)
                    // The host runs under the pin's identity (the opened
                    // pin is the one read, so the opened list's check is
                    // this pin's): one written between the look here and the
                    // open below opens after the older account, device or
                    // trust generation was taken, and is taken again here.
                    && self.runs_under_pin()
            }
            (None, None) => {
                self.membership_error.is_none() && !membership::has_device_list_files(&pairing)
            }
            _ => false,
        };
        if same {
            // The same pin (our own writes moved the stamp): never reopened
            // (that would drop the run's in-memory state: a fault, a hold);
            // only a host key that was missing is looked for again.
            if self.host_key.is_none()
                && let Some(m) = &self.membership
            {
                match membership::host_channel_seed(&pairing, m.own_host(), &m.pin_of().host_id) {
                    Ok(seed) => {
                        self.host_key = Some(std::sync::Arc::new(HostKey::new(&seed)));
                        self.host_pub = membership::peek_host_pub(&pairing);
                        self.host_key_error = None;
                    }
                    Err(error) => self.host_key_error = Some(error),
                }
            }
            return;
        }
        eprintln!("atem runtime: device list: changed on disk; opening it again");
        self.restart_channels(cx);
        let pinned = pinned.map(|(account, pin, _)| (account, pin));
        self.membership = None;
        // No task starts while the list is reopened.
        self.sync_list_view();
        self.membership_error = None;
        self.host_key = None;
        self.host_key_error = None;
        if let Some((account, pin)) = &pinned
            && wire::is_opaque_id(account)
            && wire::is_opaque_id(&pin.host_id)
        {
            let identity = Identity {
                account_id: account.clone(),
                atem_device_id: pin.host_id.clone(),
                host_trust_gen: pin.host_trust_gen,
            };
            if !self.adopt_identity(&identity, cx) {
                self.membership_error =
                    Some("the device list names an older host trust generation".into());
            }
        }
        if self.membership_error.is_none() {
            // Debug builds: a test finishes a pin's writes here (the pin
            // above read before them, the list below after).
            super::test_hooks::reopen_hold();
            #[cfg(test)]
            run_reopen_hook(&BEFORE_OPEN, &pairing);
            let epoch = self.host.context().runtime_epoch;
            let mut fences = HostFences::new(&mut self.host);
            let watch = host_work_bridge::commit_watch(&self.start_view);
            let opened = MembershipHost::open_watched(
                &pairing,
                &self.dir,
                epoch,
                &host_now(),
                &mut fences,
                Some(watch),
            );
            #[cfg(test)]
            run_reopen_hook(&AFTER_REOPEN, &pairing);
            let effects = fences.effects;
            match opened {
                Ok(Some((m, _))) => {
                    match membership::host_channel_seed(&pairing, m.own_host(), &m.pin_of().host_id)
                    {
                        Ok(seed) => {
                            self.host_key = Some(std::sync::Arc::new(HostKey::new(&seed)));
                            self.host_pub = membership::peek_host_pub(&pairing);
                        }
                        Err(error) => {
                            eprintln!("atem runtime: device list: {error}");
                            self.host_key_error = Some(error);
                        }
                    }
                    eprintln!(
                        "atem runtime: device list: opened at seq {} for {}",
                        m.head().seq,
                        m.pin_of().host_id
                    );
                    // The host encryption key: a new pin brings its ceremony's
                    // encryption key (host-work-v1 §11.5); one is made here
                    // only if the key file was lost or moved aside since.
                    host_enc_lines(crate::session_protocol::r9::host_enc::ensure(
                        &pairing,
                        &self.dir,
                        self.host.context().host_trust_gen,
                    ));
                    self.membership = Some(m);
                    self.sync_list_view();
                }
                Ok(None) => {}
                Err(error) => {
                    eprintln!("atem runtime: device list: {error}; r9 remote access is refused");
                    self.membership_error = Some(error);
                }
            }
            self.exec(effects, cx);
        }
        // The stamp stays the one read before opening: a pin still being
        // written (its key and applied head first, the list last) changes
        // it again, and the next pass opens the finished list.
        self.sync_listed();
    }

    /// Reads whether the host has a device list; when it goes away while the
    /// host is still paired, runtime.log says why remote sessions aren't
    /// served.
    fn sync_listed(&mut self) {
        let listed = self.membership.is_some() || self.membership_error.is_some();
        if self.listed && !listed && self.profile.as_ref().is_some_and(paired) {
            say_no_list();
        }
        self.listed = listed;
    }

    /// An r9 channel is mid-admission (§R9.7b: the route reconnect waits).
    pub fn r9_admitting(&self) -> bool {
        self.r9.admitting()
    }

    /// A verification just pinned a device list: the next pass reads it
    /// (its device-list check, whatever its 100 ms cadence), so the route
    /// state that pass leaves is the new list's (§R9.7b).
    pub fn check_list(&mut self) {
        self.list_due = true;
    }

    /// Who holds `session_id`'s lease, as the status row names it
    /// (`SessionSummary::remote_control`).
    pub fn controller(&self, session_id: &str) -> Option<&'static str> {
        self.host.lease_principal(session_id).map(controller)
    }

    /// How many chat messages wait for `session_id`'s agent.
    pub fn messages_waiting(&self, session_id: &str) -> usize {
        self.host.kept(session_id).len()
    }

    /// An adopted worker's input epoch against the journal (before the
    /// session is registered): one beyond the reserved block was never
    /// granted by a broker of this journal, so the session is
    /// `recovery_required`; below the floor it is raised to it.
    pub fn check_adoption(&mut self, session: &mut BrokerSession) {
        let sid = session.id.to_string();
        if session.is_live() {
            let floor = self.host.lease_floor(&sid);
            let hello = session.input_epoch();
            if hello > floor.saturating_add(LEASE_EPOCH_BLOCK) {
                session.refuse_adoption("its input epoch is ahead of the journal");
            } else if floor > hello {
                let _ = session.raise_input_epoch_to(floor);
            }
        }
        self.restore.insert(sid);
    }

    /// Whether `pid` is the shell of a command from Astation's CMD tab.
    pub fn runs_command(&self, pid: u32) -> bool {
        self.commands.runs.is_shell(pid)
    }

    /// Local frontend input: revokes any remote lease (a new input epoch,
    /// sent to the worker first when a lease was held or remote bytes were
    /// sent), then writes `bytes` (none for a reclaim). Local writes in
    /// flight — typing, a mark task's prompt — are never dropped by it, so
    /// the worker's epoch only moves with remote control (within the
    /// journal's reserved block).
    pub fn local_input(
        &mut self,
        sid: &SessionId,
        bytes: Vec<u8>,
        client: &AstationClient,
        sessions: &mut BTreeMap<SessionId, BrokerSession>,
    ) -> anyhow::Result<()> {
        let mut cx = Cx { client, sessions };
        if !self.per.get(sid.as_str()).is_some_and(|p| p.registered) {
            // Not a host session (yet): write as is.
            if bytes.is_empty() {
                // No remote lease can exist: nothing to reclaim.
                return Ok(());
            }
            let session = cx
                .sessions
                .get_mut(sid)
                .ok_or_else(|| anyhow::anyhow!("The session has ended"))?;
            return session.write(&bytes);
        }
        // Scrolling through a task's turn, or a look at its window, doesn't
        // end its control.
        if crate::pty_session::is_no_key(&bytes) && self.controller(sid.as_str()) == Some(TASK) {
            let session = cx
                .sessions
                .get_mut(sid)
                .ok_or_else(|| anyhow::anyhow!("The session has ended"))?;
            return session.write(&bytes);
        }
        let effects = self.host.local_input(sid.as_str(), bytes);
        let mut result = Ok(());
        for effect in effects {
            if let Effect::PtyWrite {
                session_id,
                bytes,
                origin: Origin::Local,
            } = &effect
            {
                self.sync_epoch(session_id, &mut cx);
                if bytes.is_empty() {
                    continue;
                }
                if let Some(session) =
                    SessionId::parse(session_id).and_then(|id| cx.sessions.get_mut(&id))
                {
                    result = session.write(bytes);
                }
                continue;
            }
            self.exec(vec![effect], &mut cx);
        }
        self.sync_all(&mut cx);
        result
    }

    /// One pass: the link, the sessions, the messages the App received, what
    /// the workers reported, timers, writes, frames and chat.
    pub fn tick(
        &mut self,
        app: &mut App,
        sessions: &mut BTreeMap<SessionId, BrokerSession>,
        adopting: bool,
    ) {
        self.work_config();
        // Displayed times (descriptors, receipts, `welcome.server_time`)
        // follow the host clock, which moves while the machine sleeps.
        self.host
            .set_wall_offset(host_now().wall_ms.saturating_sub(self.clock.now()));
        #[cfg(debug_assertions)]
        if let Some(hold) = super::test_hooks::hold_dispatch() {
            self.host.hold_dispatch(hold);
        }
        if self.capture_checked.elapsed() >= CAPTURE_CHECK {
            self.capture_checked = Instant::now();
            // `atem unpair` (or a new pairing) changed the pairing this link
            // authenticated under, even if no `reload` reached the runtime:
            // drop the link (Astation authenticating it again included).
            app.drop_link_if_pairing_changed();
        }
        // III.5: the Station's suspension the App read is applied to the
        // Station link on its socket before this pass dispatches anything
        // or takes the link as it is now (the Station closes it right
        // after the notice).
        self.station_suspension(app);
        let client = &app.astation_client;
        let mut cx = Cx { client, sessions };
        self.sync_identity(app_link(app), &mut cx);
        self.sync_message_senders();
        // The pauses first: a message may be given as soon as its session is
        // known, and only they say that a task's turn still runs there.
        self.load_prompt_tags(&cx);
        self.sync_sessions(&mut cx);
        // Before any page or message of this pass goes (task turns, the
        // feature `chat.task_turns`).
        self.mark_task_turns(&mut cx);
        self.sync_local(&mut cx);
        if !adopting && !self.recovered {
            self.recovered = true;
            let effects = self.host.recover();
            self.exec(effects, &mut cx);
            if let Some(error) = self.host_error() {
                eprintln!("atem runtime: {error}");
            }
        }
        // After the start's recovery, so recovered work meets the sessions
        // adopted by then.
        if self.recovered {
            // Host-work's executing prompts whose adopted chat arrived.
            self.reconcile_host_work(&mut cx);
            self.sync_host_work(&mut cx);
            #[cfg(debug_assertions)]
            self.drive_pass(&mut cx);
        }
        // The App's link for r9's relay traffic and the Station link
        // (a re-authentication moves it, as before), then the channels'
        // own generation (an unchanged re-authentication keeps it).
        self.r9_link = r9_app_link(app);
        self.sync_channel_link(r9_channel_link(app), &mut cx);
        self.sync_station_link(app);
        // Unlock custody's carrier (`host.unlock`) is served while custody
        // runs, before any channel of this pass is welcomed or asks.
        self.r9.set_unlock_feature(self.custody_runs());
        // K rotation v2's carrier (`host.keys`): every welcome on a host
        // with a pinned list, hosting on or off.
        self.r9.set_keys_feature(self.custody_list());
        // The lock state (`host.creds`), in every welcome to a native.
        self.give_cred(&cx);
        // A notice for a link this pass just synced (installed or
        // authenticated again in the notice's tick): applied before the
        // pass reads the Station's messages on it. The order (the first call
        // before host work dispatches, this one right after the link sync
        // and before `take_station_messages`) is what
        // `a_notice_read_as_a_link_is_installed_or_authenticated_again_still_applies`
        // replays (review I-1).
        self.station_suspension(app);
        // The services' r9 admission as the control state stands, before
        // any `hello` of this pass (ruling T35c).
        self.sync_services(&mut cx);
        if !adopting && app.hosted.as_ref().is_some_and(|h| !h.channels.is_empty()) {
            // A pin made just now (by a pairing in this runtime) is seen by
            // the very next channel, never after it.
            self.reopen_list_if_changed(&mut cx);
            // The control state a pin just made asks for, before any
            // service's `hello` under it.
            self.sync_services(&mut cx);
        }
        if !adopting && let Some(hosted) = app.hosted.as_mut() {
            let channels: Vec<(u64, String)> = hosted.channels.drain(..).collect();
            hosted.channel_bytes = 0;
            let overflow = std::mem::take(&mut hosted.channel_overflow);
            for (link_gen, text) in channels {
                #[cfg(debug_assertions)]
                if super::test_hooks::no_init_limit() {
                    self.r9.reset_init_limiter();
                }
                if Some(link_gen) == self.channel_link {
                    self.channel_envelope(&text, &mut cx);
                } else {
                    self.stale_envelope(link_gen);
                }
            }
            for (link_gen, text, stamp) in std::mem::take(&mut hosted.relay) {
                // §R9.9: the relay's `push_ack` on the link it was sent on;
                // §11.4: the Station's messages to this host (below), each
                // with the route counts it was read under.
                if Some(link_gen) == self.r9_link {
                    self.r9.relay_message_stamped(&text, Some(stamp));
                }
            }
            let station = self.r9.take_station_stamped();
            self.station_pass(station, &mut cx);
            self.lift_suspension(&mut app.service_suspension);
            for (link_gen, handle, why) in overflow {
                if Some(link_gen) == self.channel_link {
                    let effects = self.r9_call(|r9, parts| r9.refuse_unread(&handle, why, parts));
                    self.r9_exec(effects, &mut cx);
                } else {
                    self.stale_envelope(link_gen);
                }
            }
        }
        #[cfg(debug_assertions)]
        self.chat_paste_pass(&mut cx);
        let mut files = FilesPass::default();
        let waits = |(sid, id): &(String, String)| self.host.file_waits(sid, id);
        (self.files).pass(host_now().wall_ms, &waits, &mut files);
        self.files_done(files, &mut cx);
        self.worker_reports(&mut cx);
        let now = self.clock.now();
        let host = host_now();
        let host_moved = host.wall_ms >= self.last_host.0 + ADVANCE_EVERY
            || host.mono_ms >= self.last_host.1 + ADVANCE_EVERY
            || host.mono_ms < self.last_host.1;
        if now >= self.last_advance + ADVANCE_EVERY || host_moved {
            self.last_advance = now;
            self.last_host = (host.wall_ms, host.mono_ms);
            let effects = self.host.advance(now);
            self.exec(effects, &mut cx);
            self.finished_hand_offs(&mut cx);
            self.membership_pass(&mut cx);
            let effects = self.r9_call(|r9, parts| r9.tick(parts));
            self.r9_exec(effects, &mut cx);
        } else if self.list_due {
            // A verification just pinned a list (`check_list`): this pass's
            // route state is made from it.
            self.membership_pass(&mut cx);
        }
        self.list_due = false;
        if self.host_work.is_some() {
            self.renew_host_work_leases(&cx);
            let effects = self.host.take_effects();
            self.exec(effects, &mut cx);
        }
        self.test_carriage(&mut cx);
        self.sync_local(&mut cx);
        self.work_config();
        self.group_pass(&mut cx);
        self.sync_all(&mut cx);
        if !adopting {
            self.work_pass(&mut cx);
        }
        // §R9.9: the native tasks admitted or settled by now get their
        // `task_status` hints before this pass's relay flush.
        self.task_hint_pass();
        // The lock state, once every session was adopted: who may be served
        // is judged by which run. Before the unlocks it may end.
        if !adopting {
            // Its removal first, when the Station that refused it told it.
            for page in std::mem::take(&mut app.removal) {
                self.carry_fetched(&page, &mut cx);
            }
            self.lock_pass(app.connect_retry.unknown_host(), &mut cx);
            self.memory_pass(&cx);
        }
        // Unlock custody's carrier (#234): its hints, expiry and the
        // custodians' ops, before this pass's relay flush.
        self.unlock_pass();
        // K rotation v2 (#234): the custodians' key ops, what counts, the
        // migration and the `key_needed` hints, before this pass's relay
        // flush.
        self.keys_pass();
        self.drain_remote(&mut cx);
        self.view_pause_pass(&cx);
        // Each session's newest message as each viewer sees it, once this
        // pass's chat, cards and registrations are in.
        self.last_message_pass(&mut cx);
        self.waiting_pass(&mut cx);
        // Once every session was adopted: the first reading has their disks.
        if !adopting {
            self.load_pass(&cx);
        }
        self.command_pass(&mut cx);
        self.frames(&mut cx);
        self.heartbeats(&mut cx);
        let effects = self.r9_call(|r9, parts| r9.reap(parts));
        self.r9_exec(effects, &mut cx);
        // Only for the state dump (PR 5 review M9).
        #[cfg(debug_assertions)]
        let chats = super::test_hooks::state_dump()
            .is_some()
            .then(|| chat_dump(&cx));
        let client = cx.client;
        self.r9.flush(&mut |text| client.try_send_channel(text));
        if self.r9_link.is_some() {
            self.r9
                .flush_relay(&mut |text| client.try_send_wire(text).is_ok());
        }
        self.r9.end_pass();
        // §R9.7b: the relay link answers challenges at this pass's state;
        // able to again (pinned, reconciled): its link proves its route.
        if crate::session_protocol::r9::route::set(&app.host_route, self.route_state()) {
            app.route_reconnect = Some(std::time::Instant::now());
        }
        // §11.4 "An identity change" (on a pinned host: the Station link is
        // there only then): the host's identity moved while its link was up (a re-verify on the live link, this pass's re-pin
        // included), or while Astation authenticated the link again (its
        // Station link down until Astation answers, on the same socket):
        // that socket is reconnected once, after the re-authentication, so
        // the next link is authenticated, and proves its route, under the
        // new identity. Only the App's socket now: one already gone needs
        // nothing. Its route proof (a fresh challenge on the relay, §R9.7b)
        // answers nothing more on that socket meanwhile, and a relay link's
        // reader that found another identity on its socket at a fresh
        // challenge is reconnected the same way.
        self.station_identity();
        let socket = app.astation_client.socket_id();
        let moved = self
            .station
            .as_ref()
            .and_then(|station| station.feed.moved_socket())
            .filter(|moved| *moved == socket);
        if moved.is_some() {
            app.astation_client.retire_route();
        }
        let retired = app.astation_client.relay_route_retired().then_some(socket);
        if let Some(socket) = moved.or(retired)
            && app.identity_reconnect.is_none_or(|(_, s)| s != socket)
        {
            app.identity_reconnect = Some((std::time::Instant::now(), socket));
        }
        #[cfg(debug_assertions)]
        self.dump_state(chats);
    }

    /// Debug builds (`ATEM_TEST_STATE_DUMP`): the state the r9 fixtures
    /// assert, written after each pass with the pass number
    /// (`tests/r9_runner`).
    #[cfg(debug_assertions)]
    fn dump_state(&mut self, chats: Option<Value>) {
        use serde_json::json;
        let Some(file) = super::test_hooks::state_dump() else {
            return;
        };
        let head =
            |h: atem_client::membership::Head| json!({"seq": h.seq, "hash": h.hash.to_hex()});
        let (receipt_ids, session_ids, principals) = self.host.debug_ids();
        let receipts: serde_json::Map<String, serde_json::Value> = receipt_ids
            .iter()
            .filter_map(|rid| {
                let r = serde_json::to_value(self.host.receipt(rid)?).ok()?;
                Some((
                    rid.clone(),
                    json!({"state": r["state"], "detail": r["detail"]}),
                ))
            })
            .collect();
        let leases: serde_json::Map<String, serde_json::Value> = session_ids
            .iter()
            .map(|sid| {
                (
                    sid.clone(),
                    json!({"holder": self.host.lease_holder(sid),
                           "epoch": self.host.lease_epoch(sid)}),
                )
            })
            .collect();
        let visible: serde_json::Map<String, serde_json::Value> = self
            .r9
            .attachment_ids()
            .into_iter()
            .map(|att| {
                let n = self.host.receipts_visible(&att);
                (att, json!(n))
            })
            .collect();
        let status = self.r9.status();
        let ctx = self.host.context();
        let mut state = json!({
            "host": {"account_id": ctx.account_id, "atem_device_id": ctx.atem_device_id,
                     "host_trust_gen": ctx.host_trust_gen},
            "journal_halted": self.host.journal_halted(),
            "channels": status.channels,
            "attachments": status.attachments,
            "leases": leases,
            "receipts": receipts,
            "receipts_visible": visible,
            "membership_error": self.membership_error,
            "custody": self.custody.dump(),
            "station": self.station.as_ref().map(|station| {
                let mut dump = station.dump();
                // The gates' device-list part now (design I.5.8).
                dump["list_part"] = json!(self.membership.as_ref().is_some_and(|m| {
                    station.fetch.part().holds(m.membership(), self.list_deferral())
                }));
                // Natives' native mailbox part (designs/offline-tasks.md
                // §3.7), as the gate reads it.
                dump["native_part"] =
                    json!(self.native_mail_gate().part.dump());
                // The acknowledgments' book (Task 36), as committed.
                if let super::delegated::feeds::Feeds::Loaded(feeds) = &self.work.feeds {
                    dump["acks"] = json!(feeds.acks_dump());
                }
                dump
            }),
        });
        if let Some(m) = self.membership.as_ref() {
            let control_gen: serde_json::Map<String, serde_json::Value> = principals
                .iter()
                .map(|p| (p.clone(), json!(self.host.control_gen(p))))
                .collect();
            state["membership"] = json!({
                "head": head(m.head()),
                "applied": head(m.applied().head),
                "frozen": m.is_frozen(),
                "frozen_durable": m.frozen_durable(),
                "faulted": m.faulted().is_some(),
                "held": m.held().is_some(),
                "unclean": m.unclean().map(head),
                "carriage_record": m.carriage_record_present(),
                "fault_record": m.fault_record_present(),
                "control_gen": control_gen,
                "members": m.membership().members(),
                "records": m.membership().records().iter().map(|r| {
                    (r.entry_hash.to_hex(), json!(r.state().as_str()))
                }).collect::<serde_json::Map<String, serde_json::Value>>(),
                "evidence": {
                    "count": m.membership().evidence().count,
                    "reason": m.membership().evidence().recent.last().map(|r| r.reason.as_str()),
                },
                "recovery_key": atem_client::encoding::b64u(m.membership().recovery_key().as_bytes()),
                "k_backup": m.membership().k_backup().map(|k| json!({
                    "blob_version": k.blob_version, "backup_hash": k.backup_hash.to_hex()})),
            });
        }
        state["chats"] = chats.unwrap_or_default();
        state["reconciling"] = json!(self.reconciling.keys().collect::<Vec<_>>());
        // Host-work's scheduling passes and the host interrupt writes so far
        // (a broker tick isn't a scheduling pass: those run every 100 ms).
        state["host_work"] = json!({"passes": self.work.passes,
            "interrupt_writes": self.host_interrupt_writes});
        // The pass number: a reader can wait for a pass after its own
        // action (a dump from before it can't satisfy an assert).
        static PASS: AtomicU64 = AtomicU64::new(0);
        state["pass"] = json!(PASS.fetch_add(1, Ordering::SeqCst) + 1);
        let text = state.to_string();
        let tmp = file.with_extension("tmp");
        if std::fs::write(&tmp, &text).is_ok() {
            let _ = std::fs::rename(&tmp, &file);
        }
    }

    // ── The link ──

    /// A new authenticated link (generation `want`: a connect, or a
    /// re-authentication over the open socket): its verified pairing names
    /// the host's identity (`adopt_identity`: a later trust generation,
    /// another account or device). The link itself gets no session
    /// attachment.
    fn sync_identity(&mut self, want: Option<u64>, cx: &mut Cx) {
        if want == self.considered {
            return;
        }
        self.considered = want;
        if want.is_none() {
            return;
        }
        if let Some(identity) = link_identity(cx.client) {
            self.link_identity_moves(&identity, cx);
            self.adopt_identity(&identity, cx);
        }
    }

    /// The link names `identity`: when it isn't the one the host runs
    /// under (another account, device or trust generation: a rerun's
    /// rebind the link adopted, say), the channels the link carries were
    /// admitted under the host's identity and end before it moves, each
    /// live handle's `close{closed}` on this socket (session-v1 R9.7a item
    /// 6: a re-authentication with a changed host identity; Atem's
    /// amendment at Astation's request, #120 7669966860). An unchanged
    /// identity keeps them. A new socket's link ends the old socket's
    /// channels anyway (`sync_channel_link`), with nothing sent on the new
    /// one.
    fn link_identity_moves(&mut self, identity: &Identity, cx: &mut Cx) {
        let ctx = self.host.context();
        let same = identity.account_id == ctx.account_id
            && identity.atem_device_id == ctx.atem_device_id
            && identity.host_trust_gen == ctx.host_trust_gen;
        let live = self.channel_link.is_some()
            && !cx.client.is_ws_closed()
            && cx.client.socket_id() == self.channel_socket;
        if !same && live && self.r9.status().channels > 0 {
            eprintln!(
                "atem runtime: r9: the link was authenticated again under another host identity; its channels end"
            );
            self.restart_channels(cx);
        }
    }

    /// The host runs under `identity`: a later trust generation moves it on;
    /// another account or device restarts the host (new runtime generation
    /// and epoch) over the same journal. False when the link's trust
    /// generation is older than the host's.
    fn adopt_identity(&mut self, identity: &Identity, cx: &mut Cx) -> bool {
        let ctx = self.host.context().clone();
        if identity.host_trust_gen < ctx.host_trust_gen {
            eprintln!("atem runtime: the Astation link's pairing is older than this host's");
            return false;
        }
        if identity.account_id == ctx.account_id && identity.atem_device_id == ctx.atem_device_id {
            if identity.host_trust_gen > ctx.host_trust_gen {
                match self.host.change_trust_gen(identity.host_trust_gen) {
                    Ok(effects) => self.exec(effects, cx),
                    Err(error) => {
                        eprintln!("atem runtime: {error}");
                        return false;
                    }
                }
                self.drop_all_rules(cx);
            }
            return true;
        }
        let epoch = match next_runtime_epoch(&self.dir, self.pairing.as_ref()) {
            Ok(epoch) => epoch,
            Err(error) => {
                eprintln!("atem runtime: {error:#}");
                return false;
            }
        };
        let runtime_gen = uuid::Uuid::new_v4().to_string();
        match self.host.rebind(
            &identity.account_id,
            &identity.atem_device_id,
            identity.host_trust_gen,
            &runtime_gen,
            epoch,
        ) {
            Ok(effects) => {
                // Every attachment, stream and conversation belonged to the old host.
                self.streams.clear();
                self.chats.clear();
                self.submitters.clear();
                for per in self.per.values_mut() {
                    per.remote.clear();
                    per.host_epoch = u64::MAX;
                }
                self.exec(effects, cx);
                self.sync_all(cx);
                self.drop_all_rules(cx);
                true
            }
            Err(error) => {
                eprintln!(
                    "atem runtime: the session host could not take the new identity: {error}"
                );
                false
            }
        }
    }

    /// After the host was rebound or its trust moved on: every session rule
    /// was granted under the old account, device or trust generation, so
    /// every worker drops all of them (the host already cleared its copy).
    fn drop_all_rules(&mut self, cx: &mut Cx) {
        for session in cx.sessions.values() {
            let _ = session.revoke_all_approval_rules();
        }
    }

    /// What a session rule granted now is granted under.
    fn rule_grant(&self) -> RuleGrant {
        let ctx = self.host.context();
        RuleGrant {
            account_id: ctx.account_id.clone(),
            atem_device_id: ctx.atem_device_id.clone(),
            host_trust_gen: ctx.host_trust_gen,
        }
    }

    /// The attachment is an r9 channel's (or `local`'s): its messages have
    /// somewhere to go.
    fn reachable(&self, attachment: &str) -> bool {
        self.r9.owns(attachment)
            || (!attachment.is_empty() && attachment == self.local_attachment())
    }

    /// The `host-work` principal's internal attachment, while the session host
    /// has it (session-v1 R9.14 item 1).
    pub fn host_work_attachment(&self) -> Option<&str> {
        self.host_work
            .as_deref()
            .filter(|att| self.host.attachment_principal(att) == Some(wire::HOST_WORK_PRINCIPAL))
    }

    pub(super) fn local_attachment(&self) -> &str {
        self.local.as_ref().map_or("", |(attachment, _)| attachment)
    }

    /// A device list is pinned and usable to open (held or frozen counts).
    pub(super) fn list_pinned(&self) -> bool {
        #[cfg(test)]
        let listed = self.membership.is_some() || self.list_pinned_in_test;
        #[cfg(not(test))]
        let listed = self.membership.is_some();
        listed && self.membership_error.is_none()
    }

    /// A device list pinned for this host, as unlock custody counts it
    /// (#234): opened, and not one an unpairing left behind (tests' stand-in
    /// for a pinned list, `list_pinned_in_test`, runs no custody: there is
    /// no list to seal for).
    pub(super) fn custody_list(&self) -> bool {
        self.list_pinned() && self.membership.as_ref().is_some_and(|m| !m.unpaired())
    }

    /// Whether the session host runs under the opened list's pin: its
    /// account, device and (at least) trust generation. A pin read while it
    /// was still being written (its key first, the list last) can open the
    /// list before the host took the pin's identity; the next pass's
    /// reopen takes it (`reopen_list_if_changed`). True with no list.
    fn runs_under_pin(&self) -> bool {
        let Some(m) = self.membership.as_ref().filter(|m| !m.unpaired()) else {
            return true;
        };
        let pin = m.pin_of();
        let ctx = self.host.context();
        ctx.account_id == m.membership().account_id()
            && ctx.atem_device_id == pin.host_id
            && ctx.host_trust_gen >= pin.host_trust_gen
    }

    /// What the host runs under and what the opened list's pin names, when
    /// it doesn't run under the pin ([`HostBridge::runs_under_pin`]), for
    /// runtime.log.
    fn pin_mismatch(&self) -> Option<String> {
        if self.runs_under_pin() {
            return None;
        }
        let m = self.membership.as_ref()?;
        let pin = m.pin_of();
        let ctx = self.host.context();
        Some(format!(
            "the host runs as account {}, device {}, trust generation {}; its device list's pin names account {}, device {}, trust generation {}",
            ctx.account_id,
            ctx.atem_device_id,
            ctx.host_trust_gen,
            m.membership().account_id(),
            pin.host_id,
            pin.host_trust_gen
        ))
    }

    /// Unlock custody's plumbing runs (#234) on a host with a pinned device
    /// list ([`HostBridge::custody_list`]), hosting on or off: the Station
    /// link's device-list part and custody puts (`sync_station_link`) and the
    /// delegated clock (`ensure_clock`).
    pub(super) fn custody_runs(&self) -> bool {
        self.custody_list()
    }

    /// `local` still has the authority of a verified host: paired, a pinned
    /// device list (read from the list itself, `list_pinned`) that is neither
    /// frozen nor faulted, a usable session journal. Without it `sync_local`
    /// fences `local`. A new host identity, an unpairing or a device list that
    /// went unusable is a real change of authority; a plain session-journal
    /// halt fences `local` in memory only (the restart that ends the halt
    /// brings back its durable control state). A failed receipt database is not
    /// part of it (`collab_paused`).
    pub(super) fn local_authorized(&self) -> bool {
        self.host.context().account_id != UNPAIRED
            && self.list_pinned()
            && !self.host.journal_halted()
            && self.membership_error.is_none()
            && self
                .membership
                .as_ref()
                .is_none_or(|m| !m.is_frozen() && m.faulted().is_none() && m.held().is_none())
    }

    /// Local work may dispatch now: authorized, and not paused by a failed
    /// receipt database.
    pub(super) fn local_healthy(&self) -> bool {
        self.hosting_enabled() && self.local_authorized()
    }

    /// Keeps the internal local attachment. A pause leaves it (and `local`'s
    /// control generation) alone, so queued local work and return grants
    /// resume as they were; a lost authority or a new host identity fences
    /// `local` and ends the attachment. A plain session-journal halt does
    /// too, in memory only, until the restart.
    fn sync_local(&mut self, cx: &mut Cx) {
        let context = self.host.context();
        let identity = Identity {
            account_id: context.account_id.clone(),
            atem_device_id: context.atem_device_id.clone(),
            host_trust_gen: context.host_trust_gen,
        };
        let current = self.local.as_ref().is_some_and(|(att, bound)| {
            *bound == identity && self.host.attachment_principal(att) == Some("local")
        });
        if current && self.local_authorized() {
            return;
        }
        if let Some((old, _)) = self.local.take() {
            let effects = self.host.fence_principal("local", 0);
            self.exec(effects, cx);
            let effects = self.host.disconnect(&old);
            self.exec(effects, cx);
        }
        if !self.local_healthy() {
            return;
        }
        let attachment = uuid::Uuid::new_v4().to_string();
        let attach = Attach {
            client: "atem-internal-local".into(),
            principal: "local".into(),
            attachment_gen: attachment.clone(),
            permissions: vec![Permission::View, Permission::Control],
            authorization_ms: atem_client::canonical::MAX_SAFE_INTEGER
                .saturating_sub(self.clock.now()),
        };
        if let Ok(effects) = self.host.connect(attach) {
            self.local = Some((attachment.clone(), identity));
            self.exec(effects, cx);
            if self.host.welcome_r9(&attachment, self.clock.now()).is_err() {
                self.local = None;
                let effects = self.host.disconnect(&attachment);
                self.exec(effects, cx);
            }
            let effects = self.host.take_effects();
            self.exec(effects, cx);
        }
    }

    /// Keeps the `host-work` principal's internal attachment (session-v1 R9.14
    /// item 1): made through the session host's connect and welcome path as
    /// `local`'s is, with `view` and `control`, never over a link. It is new at
    /// every start (a new bridge) and after the session host dropped it (a new
    /// identity restarts the host). Unlike `local`'s it is never fenced: a
    /// frozen, faulted or held device list, or a halted journal, stops the
    /// tasks through the start check. A halted journal welcomes nobody, so a
    /// missing one waits for the restart. None is made on a host with no pinned
    /// device list: no task runs there.
    fn sync_host_work(&mut self, cx: &mut Cx) {
        if self.host_work_attachment().is_some() || !self.list_pinned() {
            return;
        }
        self.host_work = None;
        if self.host.journal_halted() {
            return;
        }
        let attachment = uuid::Uuid::new_v4().to_string();
        let attach = Attach {
            client: HOST_WORK_CLIENT.into(),
            principal: wire::HOST_WORK_PRINCIPAL.into(),
            attachment_gen: attachment.clone(),
            permissions: vec![Permission::View, Permission::Control],
            authorization_ms: atem_client::canonical::MAX_SAFE_INTEGER
                .saturating_sub(self.clock.now()),
        };
        match self.host.connect(attach) {
            Ok(effects) => {
                self.exec(effects, cx);
                match self.host.welcome_r9(&attachment, self.clock.now()) {
                    Ok(_) => {
                        self.host_work = Some(attachment);
                        #[cfg(debug_assertions)]
                        if super::test_hooks::host_work_drive_on() {
                            self.install_drive_check();
                        }
                    }
                    Err(code) => {
                        eprintln!(
                            "atem runtime: the host-work attachment was not welcomed ({code:?})"
                        );
                        let effects = self.host.disconnect(&attachment);
                        self.exec(effects, cx);
                    }
                }
                let effects = self.host.take_effects();
                self.exec(effects, cx);
            }
            Err(error) => eprintln!("atem runtime: the host-work attachment was refused: {error}"),
        }
    }

    /// The `host-work` principal's leases (session-v1 R9.14 item 1, design
    /// I.4.2): each lease its attachment holds is renewed on the runtime's
    /// own pass every 5 s (`HOST_WORK_RENEW_MS`; a lease lasts 15 s) while
    /// its turn runs (a request of it on that session is still `accepted`
    /// or `executing`), and released at the first pass after the turn ended,
    /// or after the agent took a prompt that only `delivers` something: its
    /// turn is no task's, and a chat message joins it without a takeover.
    /// If the runtime stops, the lease lapses like any other. The effects
    /// (its own replies, which go nowhere, and the viewers' `lease_changed`)
    /// wait in the session host for the pass (`take_effects`).
    fn renew_host_work_leases(&mut self, cx: &Cx) {
        let Some(att) = self.host_work_attachment().map(str::to_string) else {
            return;
        };
        let now = self.clock.now();
        for sid in self.host.leases_of(&att) {
            if self.host.has_open_request(wire::HOST_WORK_PRINCIPAL, &sid)
                && !self.delivery_taken(&sid, cx)
            {
                // Last granted or renewed `LEASE_MS - deadline + now` ago.
                let due = self.host.lease_deadline(&sid).is_some_and(|deadline| {
                    now.saturating_add(LEASE_MS - HOST_WORK_RENEW_MS) >= deadline
                });
                if due {
                    let _ = self.host.renew(&att, &sid, now);
                }
            } else {
                let _ = self.host.release(&att, &sid, now);
            }
        }
    }

    /// Whether host work's open prompt on `sid` only `delivers` something,
    /// and the agent took it (its text is written, its turn runs).
    fn delivery_taken(&self, sid: &str, cx: &Cx) -> bool {
        use super::prompt_tags::ChatSigns;
        let session = SessionId::parse(sid).and_then(|id| cx.sessions.get(&id));
        let open = |p: &&super::prompt_tags::Pause| {
            (self.host.receipt(&p.receipt_id)).is_some_and(|r| {
                matches!(r.state, ReceiptState::Accepted | ReceiptState::Executing)
            })
        };
        (self.view_pauses.get(sid).zip(session)).is_some_and(|(pauses, s)| {
            // One at a time: the last one made is the open one.
            pauses
                .iter()
                .rfind(open)
                .is_some_and(|p| p.delivers && chat_signs(s, &p.tag) == ChatSigns::Running)
        })
    }

    // ── Messages ──

    /// `message` to `attachment`: into its r9 channel (the only remote
    /// attachments there are); nothing leaves for an internal one.
    fn send(&mut self, attachment: &str, message: &Envelope) {
        if self.r9.owns(attachment) {
            let host_id = self.host.context().atem_device_id.clone();
            // Filtered with the session host's own copy of the sessions'
            // groups, the one its `session_changed` are decided with.
            self.r9.deliver(
                attachment,
                message,
                &r9host::HostGroups(&self.host),
                &host_id,
                host_now().mono_ms,
            );
        }
    }

    /// A chat-v1 envelope to `attachment`'s r9 channel.
    fn send_chat(&mut self, attachment: &str, mut env: ChatEnvelope, cx: &mut Cx) {
        if !self.r9.owns(attachment) {
            return;
        }
        self.add_waiting(&mut env);
        let sid = env.agent_id.clone();
        let mut text = serde_json::to_string(&AstationMessage::AgentChat(env))
            .expect("chat envelopes serialize");
        // The live framing tags are for `control` only (`prompt_tags`): the
        // same-length placeholder keeps every count and position.
        // Only a session the broker has is read (an envelope's `agentId` can
        // be a refused request's raw text, never a path).
        if !self.host.attachment_can(attachment, Permission::Control) {
            if let Some(state) = self.dir.parent()
                && SessionId::parse(&sid).is_some_and(|id| cx.sessions.contains_key(&id))
            {
                self.prompt_tags.load(state, &sid);
            }
            if let Some(redacted) = self.prompt_tags.redact(&sid, &text) {
                text = redacted;
            }
        }
        let host_id = self.host.context().atem_device_id.clone();
        self.r9.deliver_family(
            attachment,
            &sid,
            &text,
            &r9host::HostGroups(&self.host),
            &host_id,
            host_now().mono_ms,
        );
    }

    // ── Effects ──

    fn exec(&mut self, effects: Vec<Effect>, cx: &mut Cx) {
        for effect in effects {
            match effect {
                Effect::Send {
                    attachment,
                    mut message,
                } => {
                    crate::session_protocol::host::fill_results(&mut message, |target, result| {
                        session_of(cx, &target.session_id)
                            .filter(|s| s.chat.generation() == target.process_gen)
                            .map(|s| {
                                history::turn_replies(
                                    &s.chat,
                                    &result.turn_id,
                                    &result.user_message_id,
                                )
                            })
                    });
                    // Each viewer's own newest message (`session.last_message`).
                    self.fill_last_messages(&attachment, &mut message, cx);
                    self.send(&attachment, &message)
                }
                // A fenced attachment: an r9 channel's closes (also with no
                // reply, r8 §I.4: a refusal the host couldn't record), an
                // internal one is gone. The link has none to close.
                Effect::Close { attachment } => {
                    if !attachment.is_empty() && attachment == self.local_attachment() {
                        self.local = None;
                        continue;
                    }
                    if self.host_work.as_deref() == Some(attachment.as_str()) {
                        self.host_work = None;
                        continue;
                    }
                    if self.r9.owns(&attachment) {
                        self.r9.close_attachment(&attachment, host_now().mono_ms);
                        self.forget_ended();
                    }
                }
                Effect::PtyWrite {
                    session_id,
                    bytes,
                    origin,
                } => match origin {
                    Origin::Local => {
                        self.sync_epoch(&session_id, cx);
                        if let Some(session) = session_of(cx, &session_id) {
                            let _ = session.write(&bytes);
                        }
                    }
                    Origin::Remote {
                        input_epoch,
                        attachment,
                        stream_id,
                        sequence,
                    } => {
                        if let Some(per) = self.per.get_mut(&session_id) {
                            per.remote.push_back(RemoteWrite {
                                bytes,
                                host_epoch: input_epoch,
                                attachment,
                                stream_id,
                                sequence,
                            });
                        }
                    }
                },
                Effect::Resize {
                    session_id,
                    rows,
                    cols,
                } => {
                    if let Some(session) = session_of(cx, &session_id) {
                        let _ = session.resize(rows, cols);
                    }
                }
                Effect::Stop { session_id } => {
                    if let Some(session) = session_of(cx, &session_id) {
                        let _ = session.stop();
                    }
                }
                Effect::StreamOpened {
                    attachment,
                    session_id,
                    stream_id,
                } => {
                    let generation = self
                        .host
                        .descriptor_of(&session_id)
                        .map(|d| d.process_gen)
                        .unwrap_or_default();
                    self.streams.insert(
                        (attachment, session_id.clone()),
                        FrameStream::new(&session_id, &generation, &stream_id),
                    );
                }
                Effect::StreamClosed {
                    attachment,
                    session_id,
                    stream_id,
                } => {
                    let key = (attachment, session_id);
                    if self
                        .streams
                        .get(&key)
                        .is_some_and(|s| s.stream_id == stream_id)
                    {
                        self.streams.remove(&key);
                    }
                }
                Effect::Forward {
                    attachment,
                    session_id,
                    message,
                } => self.forward(&attachment, &session_id, &message, cx),
                Effect::File {
                    attachment,
                    re,
                    session_id,
                    principal,
                    request,
                } => {
                    let (now, mut done) = (host_now().wall_ms, FilesPass::default());
                    let reads = matches!(request, FileRequest::Get { .. });
                    let full = reads && self.r9.backlog(&attachment) > R9_FRAME_BACKLOG;
                    let asked = Asked { attachment, re };
                    if full {
                        // More pieces than the device's channel takes would
                        // close it.
                        done.answers.push((asked, Err(FULL)));
                    } else {
                        self.files
                            .handle(&session_id, &principal, request, asked, now, &mut done);
                    }
                    self.files_done(done, cx);
                }
                Effect::FilesNamed {
                    session_id,
                    file_ids,
                } => self.files.named(&session_id, &file_ids, host_now().wall_ms),
                Effect::Waiting {
                    session_id,
                    request_id,
                } => self.message_waits(&session_id, &request_id, cx),
                Effect::WaitingGone {
                    session_id,
                    request_id,
                    outcome,
                } => self.message_gone(&session_id, &request_id, outcome, cx),
                Effect::Dispatch {
                    request_id,
                    target,
                    kind,
                    payload,
                } => {
                    let sid = &target.session_id;
                    let report = self.dispatch(&request_id, sid, kind, &payload, cx);
                    if let Some(report) = report {
                        let effects = self.host.dispatch_report(&request_id, report);
                        self.exec(effects, cx);
                    }
                    // Its keys may be in the way of the next message.
                    self.sync_wait_reason(sid, cx);
                }
                // R9.14 items 5, 6: host-work's prompt, with the turn it
                // started, is decided from the adopted worker's chat.
                Effect::Reconcile {
                    request_id,
                    target,
                    kind: ReceiptKind::Prompt,
                    turn: Some(turn),
                } => {
                    let reconciling = Reconciling {
                        sid: target.session_id,
                        process_gen: target.process_gen,
                        turn,
                        since: self.clock.now(),
                    };
                    self.reconciling.insert(request_id, reconciling);
                    self.reconcile_host_work(cx);
                }
                Effect::Reconcile { request_id, .. } => {
                    // A broker restart can't tell what an executing request
                    // did (a host-work prompt without its turn too: fail
                    // closed).
                    let effects = self
                        .host
                        .dispatch_report(&request_id, DispatchReport::Unknown);
                    self.exec(effects, cx);
                }
                Effect::Approval {
                    request_id,
                    session_id,
                    answer,
                } => self.hand_off(&request_id, &session_id, answer, cx),
                Effect::ApprovalReleased {
                    session_id,
                    approval_id,
                } => {
                    if let Some(open) = self.approvals.remove(&approval_id)
                        && let Some(session) = session_of(cx, &session_id)
                    {
                        let _ = session.release_approval(&open.worker_id);
                    }
                }
                // R9.14 item 5: as local input, under the worker's epoch
                // raised first (another controller's queued bytes are
                // dropped) and with no lease deadline.
                Effect::HostInterrupt {
                    session_id,
                    request_id,
                } => {
                    self.sync_epoch(&session_id, cx);
                    let written = session_of(cx, &session_id).map(|s| s.interrupt(None));
                    match written {
                        Some(Ok(seq)) => {
                            #[cfg(debug_assertions)]
                            {
                                self.host_interrupt_writes += 1;
                            }
                            self.pending
                                .insert((session_id, seq), Pending::HostInterrupt(request_id));
                        }
                        // Nothing reached the worker.
                        _ => self.interrupt_reported(request_id, InterruptReport::NoEffect),
                    }
                }
                Effect::PushApproval { request } => self.approval_opened(request, cx),
                Effect::PushResolved {
                    approval_id,
                    reason,
                } => self.approval_resolved(&approval_id, reason, cx),
                Effect::Chat {
                    attachment,
                    conversation_id,
                    session_id,
                    reply,
                } => self.chat_reply(&attachment, &conversation_id, &session_id, reply, cx),
            }
        }
    }

    // ── Interrupt with host authority (session-v1 R9.14 item 5) ──
    // Host-work's interrupt intents carry their decisions out through these
    // (`delegated/interrupts.rs`; design I.5.7), as the drive hook does.

    /// Interrupts the turn of host-work's attempt `request_id` on `sid`
    /// with the host's own authority (`SessionHost::host_interrupt`, given
    /// the chat's half of the turn check, `running_request`), in one step:
    /// the turn check, the input epoch and the revocation of another
    /// controller's lease (`revoked`), and the interrupt key, written as
    /// local input is (under the worker's new epoch, no lease deadline).
    /// Everything is performed here. Receipt-less: the attempt's prompt
    /// receipt completes `interrupted` with its turn. The write's outcome
    /// comes once in `host_interrupt_reports`; while it is outstanding,
    /// this runs only the revoke-only step (`Revoked`), so one attempt never
    /// has two writes in flight. Run it after the pass's `advance`.
    fn host_interrupt(&mut self, sid: &str, request_id: &str, cx: &mut Cx) -> Interrupted {
        if self.host_interrupt_outstanding(sid, request_id) {
            return self.host_interrupt_revoke_lease(sid, request_id, cx);
        }
        let running = running_request(cx, sid);
        match self
            .host
            .host_interrupt(sid, request_id, running.as_deref())
        {
            HostInterrupt::Written(effects) => {
                self.exec(effects, cx);
                Interrupted::Written
            }
            refused => Interrupted::Refused(refused),
        }
    }

    /// A host interrupt write for `request_id` on `sid` waits for the
    /// worker's answer (its report hasn't come).
    pub fn host_interrupt_outstanding(&self, sid: &str, request_id: &str) -> bool {
        self.pending.iter().any(|((s, _), p)| {
            s == sid && matches!(p, Pending::HostInterrupt(r) if r == request_id)
        })
    }

    /// Item 5's later passes once the interrupt was delivered: the same
    /// turn check, then only another controller's lease revoked (the
    /// worker's epoch raised, so its queued bytes are dropped); nothing
    /// written. Performed here, as `host_interrupt`.
    fn host_interrupt_revoke_lease(
        &mut self,
        sid: &str,
        request_id: &str,
        cx: &mut Cx,
    ) -> Interrupted {
        let running = running_request(cx, sid);
        match self
            .host
            .host_interrupt_revoke_lease(sid, request_id, running.as_deref())
        {
            HostInterrupt::Revoked(effects) => {
                self.exec(effects, cx);
                self.sync_epoch(sid, cx);
                Interrupted::Revoked
            }
            refused => Interrupted::Refused(refused),
        }
    }

    /// Whether the worker still owes the answer to the write of the prompt
    /// `request_id`: until then it may have written nothing.
    pub(super) fn prompt_unanswered(&self, request_id: &str) -> bool {
        self.pending
            .values()
            .any(|p| matches!(p, Pending::Prompt(id) if id == request_id))
    }

    /// Host-work's prompt `request_id`, `executing` at the start, still
    /// waits for its adopted worker's chat to be reconciled (R9.14 items 5,
    /// 6; `SessionHost::recover` has the order at a start). Until then its
    /// turn check refuses (`NotCurrentTurn`: no turn state yet), which says
    /// nothing of the turn, so an interrupt intent of it stays pending
    /// (`intents::AttemptNow::Reconciling`, design I.5.7).
    pub fn host_work_reconciling(&self, request_id: &str) -> bool {
        self.reconciling.contains_key(request_id)
    }

    /// Host-work's prompts `executing` at the start (R9.14 items 5, 6; the
    /// session host's `Reconcile` with their turn), each decided by the
    /// session host's one table (`reconcile_turn`, which the fixtures' fake
    /// runtime reads too) from its adopted worker's chat, once that arrived
    /// (`BrokerSession::chat_synced`), at this pass or a later one, and
    /// `RECONCILE_MS` after the recovery at the latest: a turn still
    /// running stays `executing`, the restored chat's current turn rebound
    /// to it (`ChatSession::rebind_turn`), so the turn check
    /// (`running_request`) and the turn's end (`chat_outs`) find it again;
    /// a turn that ended completes with its outcome when known, else
    /// `outcome_unknown`; a process that is gone is `outcome_unknown`
    /// (`agent exited`), and so is a chat without turn state, one showing
    /// another turn, or one that never arrived (fail closed).
    fn reconcile_host_work(&mut self, cx: &mut Cx) {
        let now = self.clock.now();
        let ids: Vec<String> = self.reconciling.keys().cloned().collect();
        for request_id in ids {
            let executing = self
                .host
                .receipt(&request_id)
                .is_some_and(|r| r.state == ReceiptState::Executing);
            if !executing {
                // Settled meanwhile (its process ended, its session went).
                self.reconciling.remove(&request_id);
                continue;
            }
            let r = &self.reconciling[&request_id];
            let expired = now >= r.since.saturating_add(RECONCILE_MS);
            match reconciled(session_of(cx, &r.sid).map(|s| &*s), r, expired) {
                Reconciled::Wait => {}
                Reconciled::Running => {
                    let r = self.reconciling.remove(&request_id).unwrap();
                    let rebound = session_of(cx, &r.sid).is_some_and(|s| {
                        s.chat
                            .rebind_turn(&r.turn.turn_id, &request_id, &r.turn.user_message_id)
                    });
                    debug_assert!(rebound, "decided from the same chat");
                    self.prompts.insert(request_id, r.sid);
                }
                Reconciled::Report(report) => {
                    self.reconciling.remove(&request_id);
                    let effects = self.host.dispatch_report(&request_id, report);
                    self.exec(effects, cx);
                }
            }
        }
    }

    // ── The chat-paste hook (debug builds, `ATEM_TEST_CHAT_PASTE`) ──

    /// Pastes each text the hook asks for into its session as a chat
    /// prompt is pasted (`BrokerSession::paste`), after the prompt's text
    /// rules but without the chat's other checks (`ChatSession::submit`:
    /// the agent may be busy, nothing is recorded): what a prompt written
    /// during a turn does (`tests/mid_turn_capture.rs`). The write's
    /// answer is reported by `write_result`.
    #[cfg(debug_assertions)]
    fn chat_paste_pass(&mut self, cx: &mut Cx) {
        use super::test_hooks;
        for paste in test_hooks::chat_pastes() {
            let mut line = json!({"file": paste.file});
            let pasted = paste.what.and_then(|(sid, text)| {
                crate::chat::session::clean_prompt(&text, false).map_err(str::to_string)?;
                let session = session_of(cx, &sid)
                    .filter(|s| s.is_live())
                    .ok_or_else(|| "no such live session".to_string())?;
                let seq = session.paste(&text, None).map_err(|e| e.to_string())?;
                Ok((sid, seq, crate::pty_session::paste_bytes(&text)))
            });
            match pasted {
                Ok((sid, seq, bytes)) => {
                    line["session_id"] = sid.clone().into();
                    line["seq"] = seq.into();
                    line["bytes"] = String::from_utf8_lossy(&bytes).into();
                    self.test_pastes.insert((sid, seq), paste.file);
                }
                Err(error) => line["error"] = error.into(),
            }
            line["at_ms"] = wall_ms().into();
            test_hooks::chat_pasted(&line);
        }
    }

    // ── The drive hook (debug builds, `ATEM_TEST_HOST_WORK_DRIVE`) ──
    // The delegated fixtures play host-work's side (session-v1 R9.14)
    // through these, as its dispatcher and its interrupt intents do.

    /// Host-work's start check answers what the drive hook last said
    /// (`verdict.json`; `go` at each runtime start).
    #[cfg(debug_assertions)]
    fn install_drive_check(&mut self) {
        self.host
            .set_start_check(Box::new(DriveCheck(self.drive_go.clone())));
    }

    /// The drive hook's pass: each write's outcome since the last pass,
    /// then its commands, once host-work's attachment exists (until then
    /// they wait in their directory).
    #[cfg(debug_assertions)]
    fn drive_pass(&mut self, cx: &mut Cx) {
        use super::test_hooks;
        if !test_hooks::host_work_drive_on() {
            // Nobody reads the copy: kept bounded.
            self.drive_interrupt_reports.clear();
            return;
        }
        for line in self.drive_reports() {
            test_hooks::host_work_driven(&line);
        }
        if self.host_work_attachment().is_none() {
            return;
        }
        for command in test_hooks::host_work_drive() {
            let line = self.drive(command, cx);
            test_hooks::host_work_driven(&line);
        }
    }

    /// Performs one drive command; its result line.
    #[cfg(debug_assertions)]
    fn drive(&mut self, command: super::test_hooks::DriveCommand, cx: &mut Cx) -> Value {
        use super::test_hooks::DriveAction;
        let mut line = json!({"file": command.file});
        let result = match command.action {
            DriveAction::Verdict(go) => {
                self.drive_go.store(go, Ordering::SeqCst);
                json!({"verdict": if go { "go" } else { "withdraw" }})
            }
            DriveAction::Submit(a) => self.drive_submit(&a, cx),
            DriveAction::Withdraw(a) => match self.drive_immutable(&a) {
                Some((rid, immutable)) => {
                    let withdrawal = self.host.withdraw(&rid, &immutable);
                    let effects = self.host.take_effects();
                    self.exec(effects, cx);
                    json!({"withdrawal": withdrawal.as_str()})
                }
                None => json!({"error": "unknown session"}),
            },
            DriveAction::Interrupt {
                session_id,
                request_id,
                revoke_only,
            } => {
                // After the session host's `advance`, as `host_interrupt`
                // asks (PR 5 review M5).
                let effects = self.host.advance(self.clock.now());
                self.exec(effects, cx);
                let outcome = if revoke_only {
                    self.host_interrupt_revoke_lease(&session_id, &request_id, cx)
                } else {
                    self.host_interrupt(&session_id, &request_id, cx)
                };
                let word = match &outcome {
                    Interrupted::Written => "written",
                    Interrupted::Revoked => "revoked",
                    Interrupted::Refused(refused) => refused.as_str(),
                };
                json!({"interrupt": word})
            }
            DriveAction::Unreadable(why) => json!({"error": why}),
        };
        line.as_object_mut()
            .unwrap()
            .extend(result.as_object().unwrap().clone());
        line
    }

    /// The attempt's request id and its immutable values (§6): the
    /// session's current target, the digest of its prompt, its provenance.
    #[cfg(debug_assertions)]
    fn drive_immutable(
        &self,
        a: &super::test_hooks::DriveAttempt,
    ) -> Option<(String, crate::session_protocol::host::Immutable)> {
        let ctx = self.host.context();
        let target = wire::Target {
            account_id: ctx.account_id.clone(),
            atem_device_id: ctx.atem_device_id.clone(),
            host_trust_gen: ctx.host_trust_gen,
            session_id: a.session_id.clone(),
            process_gen: self.host.descriptor_of(&a.session_id)?.process_gen,
        };
        let payload_digest =
            crate::session_protocol::canonical::payload_digest(&json!({"text": a.text})).ok()?;
        let provenance = crate::session_protocol::host::Provenance {
            task_id: a.task_id.clone(),
            sender: a.sender.clone(),
        };
        Some((
            a.request_id.clone(),
            crate::session_protocol::host::Immutable {
                target,
                payload_digest,
                provenance,
            },
        ))
    }

    /// Host-work submits the attempt's prompt on its internal attachment,
    /// acquiring the lease, and the effects are performed (its dispatch
    /// pastes the prompt, so the chat's acceptance journals its turn): the
    /// refusal host-work heard, else its receipt after the step.
    #[cfg(debug_assertions)]
    fn drive_submit(&mut self, a: &super::test_hooks::DriveAttempt, cx: &mut Cx) -> Value {
        let Some(att) = self.host_work_attachment().map(str::to_string) else {
            return json!({"error": "no host-work attachment"});
        };
        let Some((rid, immutable)) = self.drive_immutable(a) else {
            return json!({"error": "unknown session"});
        };
        let effects = self.host.advance(self.clock.now());
        self.exec(effects, cx);
        let id = uuid::Uuid::new_v4().to_string();
        let data = json!({"v": 1, "op": "submit", "id": id,
            "binding": {"target": immutable.target, "attachment_gen": att},
            "request_id": rid, "kind": "prompt", "payload": {"text": a.text},
            "acquire": true});
        let effects = self.host.submit_host_work(&att, data, immutable.provenance);
        let refused = effects.iter().find_map(|e| match e {
            Effect::Send {
                attachment,
                message: Envelope::Session(m),
            } if *attachment == att && m.re.as_deref() == Some(id.as_str()) => match &m.op {
                wire::Op::Error { code, detail, .. } => {
                    let mut r = json!({"code": code});
                    if let Some(d) = detail {
                        r["detail"] = json!(d);
                    }
                    Some(r)
                }
                _ => None,
            },
            _ => None,
        });
        self.exec(effects, cx);
        if let Some(refused) = refused {
            return refused;
        }
        // The receipt after the step (a listed request's too, in the run).
        match self.host.receipt(&rid) {
            Some(r) => {
                let mut out = json!({"state": r.state});
                if let Some(d) = r.detail {
                    out["detail"] = json!(d);
                }
                out
            }
            None => json!({"error": "no receipt"}),
        }
    }

    /// The outcomes of host interrupt writes since the last call, as the
    /// drive hook reports them: from its own copy, never the stream host-
    /// work's intents read (Task 16b review m7).
    #[cfg(debug_assertions)]
    fn drive_reports(&mut self) -> Vec<Value> {
        std::mem::take(&mut self.drive_interrupt_reports)
            .into_iter()
            .map(|(request_id, report)| {
                let outcome = match report {
                    InterruptReport::Ok => "ok",
                    InterruptReport::Consumed => "consumed",
                    InterruptReport::Dropped => "dropped",
                    InterruptReport::NoEffect => "no_effect",
                    InterruptReport::ErrorAfterQueue => "error_after_queue",
                };
                json!({"report": request_id, "outcome": outcome})
            })
            .collect()
    }

    /// What became of the interrupts written with host authority since the
    /// last call: (attempt's request id, report), each write's once. Host-
    /// work's intents take them every scheduling pass.
    pub fn host_interrupt_reports(&mut self) -> Vec<(String, InterruptReport)> {
        std::mem::take(&mut self.interrupt_reports)
    }

    /// A host interrupt write's outcome, for host-work (and, in debug
    /// builds, the drive hook's own copy).
    fn interrupt_reported(&mut self, request_id: String, report: InterruptReport) {
        #[cfg(debug_assertions)]
        self.drive_interrupt_reports
            .push((request_id.clone(), report));
        self.interrupt_reports.push((request_id, report));
    }

    /// `sid`'s process ended or the session went: its host interrupt
    /// writes get no answer, and there is nothing left to interrupt
    /// (`NoEffect`).
    fn host_interrupts_unanswered(&mut self, sid: &str) {
        let keys: Vec<(String, u64)> = self
            .pending
            .iter()
            .filter(|((s, _), p)| s == sid && matches!(p, Pending::HostInterrupt(_)))
            .map(|(key, _)| key.clone())
            .collect();
        for key in keys {
            if let Some(Pending::HostInterrupt(request_id)) = self.pending.remove(&key) {
                self.interrupt_reported(request_id, InterruptReport::NoEffect);
            }
        }
    }

    /// What the file store did, told to the session host and to those who
    /// asked.
    fn files_done(&mut self, done: FilesPass, cx: &mut Cx) {
        for ((sid, file_id), principal) in done.ready {
            self.host.file_ready(&sid, &file_id, &principal);
        }
        for (sid, file_id) in done.gone {
            self.host.file_gone(&sid, &file_id);
        }
        for (Asked { attachment, re }, answer) in done.answers {
            let effects = self.host.file_answer(&attachment, re, answer);
            self.exec(effects, cx);
        }
    }

    /// Performs a request; `Some` when its outcome is known at once.
    fn dispatch(
        &mut self,
        request_id: &str,
        sid: &str,
        kind: ReceiptKind,
        payload: &Value,
        cx: &mut Cx,
    ) -> Option<DispatchReport> {
        // The worker's input epoch first, as before every other write
        // (`drain_remote`, a local write, a host interrupt). A request
        // dispatched in the pass that moved the host's epoch (a lease
        // released, then taken by the next queued task) would else go out
        // under the old epoch, which the next pass raises: a paste the
        // worker hadn't written by then was dropped as stale.
        self.sync_epoch(sid, cx);
        let not_after = self.not_after(sid);
        let Some(session) = session_of(cx, sid).filter(|s| s.is_live()) else {
            return Some(DispatchReport::FailedNoEffect);
        };
        match kind {
            ReceiptKind::Prompt => {
                let text = payload.get("text").and_then(Value::as_str).unwrap_or("");
                // Its files' lines after the sender's text.
                let mut gone = FilesPass::default();
                let files = self.files.refs(sid, &named_files(payload), &mut gone);
                for (sid, file_id) in gone.gone {
                    self.host.file_gone(&sid, &file_id);
                }
                let Some(files) = files else {
                    return Some(DispatchReport::Refused {
                        detail: FILE_GONE.into(),
                    });
                };
                let text = &crate::chat::files::prompt(text, &files);
                if !session.chat_v1 {
                    // No chat to observe the turn's end: nothing is typed.
                    let detail = match &session.chat_reason {
                        Some(reason) => format!("{NOT_AVAILABLE}: {reason}"),
                        None => format!("{NOT_AVAILABLE}; use the terminal"),
                    };
                    return Some(DispatchReport::Refused { detail });
                }
                // Host work never gets here with either (`SessionHost::submit`).
                if is_chat_command(text) {
                    return self.dispatch_shell(request_id, sid, text, not_after, cx);
                }
                if crate::chat::session::is_command(text) {
                    return self.dispatch_command(request_id, sid, text, not_after, cx);
                }
                let generation = session.chat.generation().to_string();
                // A `model` switch's keys still going count as typed.
                let input_count = session.draft_count();
                if self.host.is_message(request_id) {
                    // Kept from when it is given for as long as a prompt's.
                    (self.files).named(sid, &named_files(payload), host_now().wall_ms);
                    return self.give_message(request_id, sid, text, cx);
                }
                let text =
                    match session
                        .chat
                        .submit(request_id, &generation, text, input_count, false)
                    {
                        Ok(text) => text,
                        // Why (the agent is busy, Codex before its first
                        // prompt, ...) goes to the submitter.
                        Err(outs) => return Some(not_sent(&outs)),
                    };
                let sent_ms = wall_ms() as i64;
                match session.paste(&text, not_after) {
                    Ok(seq) => {
                        session
                            .chat
                            .mark_pasted(request_id, Instant::now(), sent_ms);
                        self.pending
                            .insert((sid.to_string(), seq), Pending::Prompt(request_id.into()));
                        self.prompts.insert(request_id.into(), sid.to_string());
                        None
                    }
                    Err(error) => {
                        session.chat.paste_failed(request_id, &error.to_string());
                        Some(DispatchReport::FailedNoEffect)
                    }
                }
            }
            ReceiptKind::Interrupt => {
                // Esc only while a turn is known to run: without chat
                // there is no turn state, and in `ready` or `unknown` (Codex
                // before its first prompt: Esc on its startup trust dialog
                // quits it) nothing is written.
                if !session.chat_v1 {
                    return Some(DispatchReport::Refused {
                        detail: NO_TURN_STATE.into(),
                    });
                }
                // An open menu is closed, and the turn goes on; so it does
                // when the menu closed just before.
                if session.menu() {
                    return match session.close_menu() {
                        Ok(seq) => {
                            self.pending.insert(
                                (sid.to_string(), seq),
                                Pending::CloseMenu(request_id.into()),
                            );
                            None
                        }
                        Err(_) => Some(DispatchReport::FailedNoEffect),
                    };
                }
                let nothing_to_stop = match session.menu_just_closed() {
                    true => Some(DETAIL_MENU_CLOSED),
                    false => (!turn_known_to_run(session)).then_some(NO_TURN),
                };
                if let Some(detail) = nothing_to_stop {
                    return Some(DispatchReport::Completed {
                        detail: Some(detail.into()),
                        turn_id: None,
                        user_message_id: None,
                    });
                }
                match session.interrupt(not_after) {
                    Ok(seq) => {
                        self.pending.insert(
                            (sid.to_string(), seq),
                            Pending::Interrupt(request_id.into()),
                        );
                        self.interrupts
                            .entry(sid.to_string())
                            .or_default()
                            .push(request_id.into());
                        None
                    }
                    Err(_) => Some(DispatchReport::FailedNoEffect),
                }
            }
            // The exit completes it (`process_exited`).
            ReceiptKind::Stop => match session.stop() {
                Ok(()) => None,
                Err(_) => Some(DispatchReport::FailedNoEffect),
            },
            // Approval answers are handed over with `Effect::Approval`.
            ReceiptKind::Approval => Some(DispatchReport::FailedNoEffect),
            ReceiptKind::Model => {
                let model = payload.get("model").and_then(Value::as_str).unwrap_or("");
                self.dispatch_model(request_id, sid, model, session, not_after, false)
            }
            // The worker owns the rules; its answer completes it.
            ReceiptKind::ApprovalRuleRevoke => {
                let rule_id = payload.get("rule_id").and_then(Value::as_str).unwrap_or("");
                match session.revoke_approval_rule(rule_id) {
                    Ok(()) => {
                        self.revokes
                            .insert(request_id.into(), (sid.into(), rule_id.into()));
                        None
                    }
                    Err(_) => Some(DispatchReport::FailedNoEffect),
                }
            }
        }
    }

    /// Gives the agent a chat message (`deliver: "queue"`, §J). The agent
    /// ready, it is a prompt (its receipt follows the turn); working (or a
    /// prompt pending), its text is written into the agent's input now, its
    /// receipt completed once the worker reports the write (`write_result`).
    /// It may be given long after its sender's lease, so no lease's deadline
    /// and no change of control ends it. Refused with the chat's text when it can't go (Codex before its
    /// first prompt).
    fn give_message(
        &mut self,
        request_id: &str,
        sid: &str,
        text: &str,
        cx: &mut Cx,
    ) -> Option<DispatchReport> {
        let session = session_of(cx, sid)?;
        let generation = session.chat.generation().to_string();
        let input_count = session.draft_count();
        let submitted =
            match session
                .chat
                .submit_message(request_id, &generation, text, input_count, false)
            {
                Ok(submitted) => submitted,
                Err(outs) => return Some(not_sent(&outs)),
            };
        let sent_ms = wall_ms() as i64;
        match submitted {
            ChatSubmitted::Turn(text) => match session.paste_message(&text) {
                Ok(seq) => {
                    session
                        .chat
                        .mark_pasted(request_id, Instant::now(), sent_ms);
                    self.pending
                        .insert((sid.to_string(), seq), Pending::Prompt(request_id.into()));
                    self.prompts.insert(request_id.into(), sid.to_string());
                    None
                }
                Err(error) => {
                    session.chat.paste_failed(request_id, &error.to_string());
                    Some(DispatchReport::FailedNoEffect)
                }
            },
            ChatSubmitted::Busy(text) => match session.paste_mid_turn(&text, request_id) {
                Ok(seq) => {
                    session
                        .chat
                        .mark_delivered(request_id, Instant::now(), sent_ms);
                    self.pending.insert(
                        (sid.to_string(), seq),
                        Pending::Delivered(request_id.into(), DETAIL_DELIVERED_WHILE_BUSY),
                    );
                    None
                }
                Err(error) => {
                    session.chat.delivery_failed(request_id, &error.to_string());
                    Some(DispatchReport::FailedNoEffect)
                }
            },
        }
    }

    /// A command of the agent's own (designs/agent-chat-api.md §3.7): typed at
    /// once, its receipt completed once the worker says what became of it.
    /// `/model NAME` is the `model` submission of that name.
    fn dispatch_command(
        &mut self,
        request_id: &str,
        sid: &str,
        text: &str,
        not_after: Option<u64>,
        cx: &mut Cx,
    ) -> Option<DispatchReport> {
        let session = session_of(cx, sid)?;
        let refused = |detail: &str| {
            Some(DispatchReport::Refused {
                detail: detail.into(),
            })
        };
        if !session.commands {
            return refused(REOPEN_FOR_COMMANDS);
        }
        if runs_shell(session) {
            return refused(DETAIL_AGENT_BUSY);
        }
        let text = match crate::chat::session::clean_command(text) {
            Ok(text) => text,
            Err(why) => return refused(why),
        };
        let (name, rest) = text.split_once(char::is_whitespace).unwrap_or((text, ""));
        // An Enter on `/` alone would take the first command the agent lists.
        if name == "/" {
            return refused(DETAIL_UNKNOWN_COMMAND);
        }
        if name == "/model" && !rest.trim().is_empty() {
            let model = rest.trim();
            return self.dispatch_model(request_id, sid, model, session, not_after, true);
        }
        let generation = session.chat.generation().to_string();
        let input_count = session.draft_count();
        let chat = &mut session.chat;
        if let Err(outs) = chat.submit_command(request_id, &generation, text, input_count, false) {
            return Some(not_sent(&outs));
        }
        self.type_command(request_id, sid, text, not_after, cx)
    }

    /// A `!` command of the chat, which only `SessionHost::receive_command`
    /// lets in: typed as it was signed, byte for byte.
    fn dispatch_shell(
        &mut self,
        request_id: &str,
        sid: &str,
        text: &str,
        not_after: Option<u64>,
        cx: &mut Cx,
    ) -> Option<DispatchReport> {
        let session = session_of(cx, sid)?;
        if !self.host.is_shell(request_id) {
            return Some(DispatchReport::FailedNoEffect);
        }
        let generation = session.chat.generation().to_string();
        let input_count = session.draft_count();
        let chat = &mut session.chat;
        if let Err(outs) = chat.submit_shell(request_id, &generation, text, input_count) {
            return Some(not_sent(&outs));
        }
        self.type_command(request_id, sid, text, not_after, cx)
    }

    /// Gives an admitted command to the worker, which says what became of it.
    fn type_command(
        &mut self,
        request_id: &str,
        sid: &str,
        text: &str,
        not_after: Option<u64>,
        cx: &mut Cx,
    ) -> Option<DispatchReport> {
        let session = session_of(cx, sid)?;
        match session.command(text, not_after, request_id) {
            Ok(seq) => {
                self.pending.insert(
                    (sid.to_string(), seq),
                    Pending::Delivered(request_id.into(), DETAIL_SENT_AS_COMMAND),
                );
                None
            }
            Err(error) => {
                session.chat.delivery_failed(request_id, &error.to_string());
                Some(DispatchReport::FailedNoEffect)
            }
        }
    }

    // ── Sessions ──

    fn sync_sessions(&mut self, cx: &mut Cx) {
        let gone: Vec<String> = self
            .per
            .keys()
            .filter(|sid| SessionId::parse(sid).is_none_or(|id| !cx.sessions.contains_key(&id)))
            .cloned()
            .collect();
        for sid in gone {
            self.group_unread.remove(&sid);
            self.approvals.retain(|_, a| a.sid != sid);
            let registered = self.per.remove(&sid).is_some_and(|p| p.registered);
            if registered {
                let effects = self.host.remove_session(&sid);
                self.exec(effects, cx);
            }
            self.end_conversations(&sid, CloseReason::Restarted, cx);
            self.streams.retain(|(_, s), _| s != &sid);
            self.interrupts.remove(&sid);
            self.host_interrupts_unanswered(&sid);
            self.revokes.retain(|_, (s, _)| s != &sid);
            // Only now, after every effect of the removal (its descriptor,
            // filtered by the session host's copy of its group, and its
            // chat closes, by the runtime's): whoever saw it got them, and
            // what each attachment was sent of it (filled in as the removal
            // went out) goes with it.
            self.last_messages.forget_session(&sid);
            self.repos.forget(&sid);
            self.host.forget_group(&sid);
        }
        let ids: Vec<SessionId> = cx.sessions.keys().cloned().collect();
        for id in ids {
            let sid = id.to_string();
            if !self.per.contains_key(&sid) {
                self.register(&id, cx);
            }
            self.sync_state(&id, cx);
            self.sync_model(&sid, cx);
        }
    }

    fn register(&mut self, id: &SessionId, cx: &mut Cx) {
        let sid = id.to_string();
        // Its repo key, as recorded at launch: the worker keeps it in its
        // record (read when the session was added, and at the next passes
        // until it is there).
        self.group_unread.insert(sid.clone(), Instant::now());
        let session = &cx.sessions[id];
        let (rows, cols) = session.size();
        let spec = SessionSpec {
            session_id: sid.clone(),
            process_gen: session.process_gen.clone(),
            provider: session.provider.clone(),
            cwd_label: session
                .cwd
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            // Claude (its chat adapter, or why it is off, says the rest);
            // Codex only with a chat adapter (Atem's Codex hooks on).
            chat: session.provider == Provider::Claude.as_str() || session.chat_offered,
            rows,
            cols,
            model: session.model.clone(),
            models: session_model::switchable(&session.provider, &session.models),
            sign_in: session.sign_in,
        };
        // Its group, if already known, before its first descriptor goes
        // out; the next `group_pass` knows more.
        self.host.group_untold(&sid, true);
        if let Some(group) = self.group_of(&sid) {
            self.host.registry_rescope(&sid, Some(group));
        }
        let result = if self.restore.remove(&sid) {
            self.host.restore_session(spec)
        } else {
            self.host
                .add_session(spec.clone())
                .or_else(|_| self.host.restore_session(spec))
        };
        let registered = match result {
            Ok(effects) => {
                self.exec(effects, cx);
                // Its session rules (an adopted worker's are unconfirmed
                // until `rules_reported` accepts them), which it may have
                // sent before this.
                if let Some(session) = cx.sessions.get(id) {
                    let _ = session.request_approval_rules();
                }
                true
            }
            Err(error) => {
                eprintln!("atem runtime: {sid} is not served to Astation: {error}");
                self.host.forget_group(&sid);
                false
            }
        };
        self.per.insert(
            sid.clone(),
            PerSession {
                registered,
                host_epoch: self.host.input_epoch(&sid).unwrap_or(0),
                dirty: false,
                held: false,
                state: BrokerState::Running,
                activity: None,
                remote: VecDeque::new(),
                menu: false,
            },
        );
    }

    /// The session's lifecycle and activity, as the host's registry shows it.
    fn sync_state(&mut self, id: &SessionId, cx: &mut Cx) {
        let sid = id.as_str();
        // An open menu is told before anything is refused for it, below or in
        // this pass.
        let menu = cx.sessions[id].menu();
        if let Some(per) = self.per.get_mut(sid).filter(|p| p.registered)
            && std::mem::replace(&mut per.menu, menu) != menu
        {
            let outs = cx.sessions.get_mut(id).expect("listed").take_chat();
            self.chat_outs(sid, outs, cx);
        }
        let session = &cx.sessions[id];
        let (state, status, activity) =
            (session.state, session.exit_status.clone(), session.activity);
        let Some(per) = self.per.get_mut(sid).filter(|p| p.registered) else {
            return;
        };
        if per.state != state {
            per.state = state;
            per.remote.clear();
            // A command that ended the agent (`/exit`) has its answer.
            let commands: Vec<u64> = (self.pending.iter())
                .filter(|((s, _), p)| {
                    s == sid && matches!(p, Pending::Delivered(_, DETAIL_SENT_AS_COMMAND))
                })
                .map(|((_, seq), _)| *seq)
                .collect();
            for seq in commands {
                let session = cx.sessions.get_mut(id).expect("listed");
                if let Some(result) = session.take_result(seq) {
                    self.write_result(sid, result, cx);
                }
            }
            let effects = match state {
                BrokerState::Running => Vec::new(),
                BrokerState::Exited => self.host.process_exited(sid, status),
                BrokerState::Interrupted => {
                    self.host
                        .process_lost(sid, SessionState::Interrupted, status)
                }
                BrokerState::RecoveryRequired => {
                    self.host
                        .process_lost(sid, SessionState::RecoveryRequired, status)
                }
            };
            self.interrupts.remove(sid);
            // Nothing more is answered for this process's writes.
            self.host_interrupts_unanswered(sid);
            self.pending.retain(|(s, _), _| s != sid);
            self.prompts.retain(|_, s| s != sid);
            self.revokes.retain(|_, (s, _)| s != sid);
            self.exec(effects, cx);
            return;
        }
        if state == BrokerState::Running && per.activity != Some(activity) {
            per.activity = Some(activity);
            if let Ok(effects) =
                self.host
                    .set_activity(sid, host_activity(activity), host_now().wall_ms)
            {
                self.exec(effects, cx);
            }
        }
        self.sync_wait_reason(sid, cx);
    }

    // ── Input epochs and remote writes ──

    /// Where a remote write for `sid` stops being valid at the worker's PTY
    /// write boundary: its lease's deadline, as `pty_session::monotonic_ns`
    /// (the base every process shares). `None` without a lease.
    fn not_after(&self, sid: &str) -> Option<u64> {
        let left_ms = self
            .host
            .lease_deadline(sid)?
            .saturating_sub(self.clock.now());
        Some(crate::pty_session::monotonic_ns().saturating_add(left_ms.saturating_mul(1_000_000)))
    }

    fn sync_all(&mut self, cx: &mut Cx) {
        let sids: Vec<String> = self.per.keys().cloned().collect();
        for sid in sids {
            self.sync_epoch(&sid, cx);
        }
    }

    /// The host's input epoch for `sid` moved: if remote bytes may be queued
    /// at the worker (sent under its current epoch, or a lease was held),
    /// the worker's epoch is raised before anything else is written.
    fn sync_epoch(&mut self, sid: &str, cx: &mut Cx) {
        let Some(host_epoch) = self.host.input_epoch(sid) else {
            return;
        };
        let lease_epoch = self.host.lease_epoch(sid).unwrap_or(0);
        let holder = self.host.lease_holder(sid).is_some();
        let Some(per) = self.per.get_mut(sid) else {
            return;
        };
        if per.host_epoch != host_epoch {
            per.host_epoch = host_epoch;
            if per.dirty || per.held {
                per.dirty = false;
                if let Some(session) = session_of(cx, sid) {
                    let _ = session.raise_input_epoch_to(lease_epoch);
                }
            }
        }
        per.held = holder;
    }

    fn drain_remote(&mut self, cx: &mut Cx) {
        let now = self.clock.now();
        let sids: Vec<String> = self
            .per
            .iter()
            .filter(|(_, p)| !p.remote.is_empty())
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in sids {
            loop {
                let Some(session) = session_of(cx, &sid) else {
                    break;
                };
                if !session.can_write() {
                    break;
                }
                let process_gen = session.process_gen.clone();
                let Some(write) = self.per.get_mut(&sid).and_then(|p| p.remote.pop_front()) else {
                    break;
                };
                // The PTY write boundary: the lease that admitted it still holds.
                let error = if self.host.admit_write(&sid, write.host_epoch, now) {
                    self.sync_epoch(&sid, cx);
                    let not_after = self.not_after(&sid);
                    let session = session_of(cx, &sid).expect("checked above");
                    match session.write_tagged(&write.bytes, WriteTag::Host, not_after) {
                        Ok(seq) => {
                            if let Some(per) = self.per.get_mut(&sid) {
                                per.dirty = true;
                            }
                            self.pending.insert(
                                (sid.clone(), seq),
                                Pending::Input {
                                    attachment: write.attachment,
                                    stream_id: write.stream_id,
                                    sequence: write.sequence,
                                    process_gen,
                                },
                            );
                            continue;
                        }
                        Err(error) => error.to_string(),
                    }
                } else {
                    "control changed; not written".to_string()
                };
                self.written(
                    &write.attachment,
                    &sid,
                    &process_gen,
                    &write.stream_id,
                    write.sequence,
                    Some(error),
                );
            }
        }
    }

    /// A terminal-v1 `written` ack of a remote input, into its r9 channel.
    fn written(
        &mut self,
        attachment: &str,
        sid: &str,
        generation: &str,
        stream_id: &str,
        sequence: u64,
        error: Option<String>,
    ) {
        if !self.r9.owns(attachment) {
            return;
        }
        let message = TerminalMessage::Written {
            terminal_id: sid.into(),
            generation: generation.into(),
            stream_id: stream_id.into(),
            sequence,
            error,
        };
        let text = serde_json::to_string(&AstationMessage::Terminal(message.into()))
            .expect("terminal messages serialize");
        let host_id = self.host.context().atem_device_id.clone();
        self.r9.deliver_family(
            attachment,
            sid,
            &text,
            &r9host::HostGroups(&self.host),
            &host_id,
            host_now().mono_ms,
        );
    }

    /// What the workers answered and the chat sessions produced.
    fn worker_reports(&mut self, cx: &mut Cx) {
        let ids: Vec<SessionId> = cx.sessions.keys().cloned().collect();
        for id in ids {
            let sid = id.to_string();
            let session = cx.sessions.get_mut(&id).expect("listed");
            let results = session.take_results();
            let outs = session.take_chat();
            let reset = session.take_chat_reset();
            let approvals = session.take_approvals();
            let aside = session.take_aside();
            for result in results {
                self.write_result(&sid, result, cx);
            }
            self.aside_steps(&sid, aside, cx);
            self.worker_approvals(&sid, approvals, cx);
            self.chat_outs(&sid, outs, cx);
            if let Some(reason) = reset {
                self.end_conversations(&sid, reason, cx);
            }
        }
    }

    fn write_result(&mut self, sid: &str, result: WriteOutcome, cx: &mut Cx) {
        #[cfg(debug_assertions)]
        if let Some(file) = self.test_pastes.remove(&(sid.to_string(), result.seq)) {
            super::test_hooks::chat_pasted(&json!({"file": file, "seq": result.seq,
                "ok": result.ok, "dropped": result.dropped, "no_effect": result.no_effect,
                "consumed": result.consumed, "error": result.error, "at_ms": wall_ms()}));
            return;
        }
        let Some(pending) = self.pending.remove(&(sid.to_string(), result.seq)) else {
            return;
        };
        let failure = classify(&result);
        match pending {
            Pending::Input {
                attachment,
                stream_id,
                sequence,
                process_gen,
            } => {
                let error = if result.dropped {
                    Some("control changed; not written".to_string())
                } else if !result.ok {
                    Some(result.error.unwrap_or_else(|| "the write failed".into()))
                } else {
                    None
                };
                self.written(&attachment, sid, &process_gen, &stream_id, sequence, error);
            }
            Pending::Prompt(request_id) => {
                // It only handed a waiting Codex approval to Codex's dialog,
                // or Codex's dialog was open (the worker says which).
                let failure = if result.consumed {
                    Some(DispatchReport::Refused {
                        detail: result
                            .error
                            .clone()
                            .unwrap_or_else(|| super::worker_protocol::APPROVAL_HANDED.into()),
                    })
                } else {
                    failure
                };
                if failure.is_none() && self.host.is_message(&request_id) {
                    let effects = self.host.written(&request_id);
                    self.exec(effects, cx);
                }
                if let Some(report) = failure {
                    self.prompts.remove(&request_id);
                    if let Some(session) = session_of(cx, sid) {
                        let reason = result.error.unwrap_or_else(|| "not written".into());
                        session.chat.paste_failed(&request_id, &reason);
                    }
                    let effects = self.host.dispatch_report(&request_id, report);
                    self.exec(effects, cx);
                }
            }
            Pending::Delivered(request_id, detail) => {
                let report = if result.consumed {
                    // Held at the write boundary: an approval or a question
                    // took the screen meanwhile (the worker says which).
                    DispatchReport::Refused {
                        detail: result
                            .error
                            .clone()
                            .unwrap_or_else(|| super::worker_protocol::APPROVAL_IN_DIALOG.into()),
                    }
                } else {
                    failure.unwrap_or(DispatchReport::Completed {
                        detail: Some(detail.into()),
                        turn_id: None,
                        user_message_id: None,
                    })
                };
                if !matches!(report, DispatchReport::Completed { .. })
                    && let Some(session) = session_of(cx, sid)
                {
                    let reason = result.error.unwrap_or_else(|| "not written".into());
                    session.chat.delivery_failed(&request_id, &reason);
                }
                let effects = self.host.dispatch_report(&request_id, report);
                self.exec(effects, cx);
            }
            Pending::HostInterrupt(request_id) => {
                self.interrupt_reported(request_id, interrupt_report(&result));
            }
            Pending::Model(request_id, detail) => {
                self.model_written(sid, &request_id, detail, result, cx)
            }
            Pending::CloseMenu(request_id) => {
                let report = if result.ok {
                    DispatchReport::Completed {
                        detail: Some(DETAIL_MENU_CLOSED.into()),
                        turn_id: None,
                        user_message_id: None,
                    }
                } else {
                    if let Some(session) = session_of(cx, sid) {
                        session.menu_not_closed();
                    }
                    DispatchReport::Refused {
                        detail: DETAIL_MENU_NOT_CLOSED.into(),
                    }
                };
                let effects = self.host.dispatch_report(&request_id, report);
                self.exec(effects, cx);
            }
            Pending::Interrupt(request_id) => {
                let failure = if result.consumed {
                    Some(DispatchReport::Refused {
                        detail: INTERRUPT_HANDED.into(),
                    })
                } else {
                    failure
                };
                if let Some(report) = failure {
                    if let Some(waiting) = self.interrupts.get_mut(sid) {
                        waiting.retain(|r| r != &request_id);
                    }
                    let effects = self.host.dispatch_report(&request_id, report);
                    self.exec(effects, cx);
                }
            }
        }
    }

    // ── Approvals (§6a) ──

    /// What a worker reported about its waiting hooks.
    fn worker_approvals(&mut self, sid: &str, events: Vec<ApprovalEvent>, cx: &mut Cx) {
        for event in events {
            match event {
                ApprovalEvent::Request {
                    request_id,
                    waited_ms,
                    info,
                } => self.open_approval(sid, request_id, waited_ms, info, cx),
                ApprovalEvent::Closed { request_id, reason } => {
                    let Some(id) = self.approval_of(sid, &request_id) else {
                        continue;
                    };
                    let handed_off = self.approvals.get(&id).is_some_and(|o| o.receipt.is_some());
                    if handed_off {
                        // The answers crossed, or the agent ended first.
                        self.card_state(&id, ApprovalCardState::Closed, cx);
                    }
                    // A pending one's card follows the host's close.
                    let effects = self.host.close_approval(&id, reason);
                    self.exec(effects, cx);
                    self.approvals.remove(&id);
                }
                ApprovalEvent::Applied {
                    request_id,
                    outcome,
                } => {
                    let Some(id) = self.approval_of(sid, &request_id) else {
                        continue;
                    };
                    let effects = match outcome {
                        ApplyOutcome::Ok => self.host.approval_applied(&id, true),
                        ApplyOutcome::Unknown => {
                            self.card_state(&id, ApprovalCardState::Closed, cx);
                            self.host.approval_applied(&id, false)
                        }
                        // Nothing reached the agent: the hand-off failed with
                        // no effect (and its prompt is released).
                        ApplyOutcome::NotDelivered => {
                            self.card_state(&id, ApprovalCardState::Closed, cx);
                            match self.approvals.get(&id).and_then(|a| a.receipt.clone()) {
                                Some(rid) => self
                                    .host
                                    .dispatch_report(&rid, DispatchReport::FailedNoEffect),
                                None => Vec::new(),
                            }
                        }
                        // Not typed, or not to its end: its new card follows.
                        ApplyOutcome::Busy(why) => {
                            self.card_state(&id, ApprovalCardState::Closed, cx);
                            let receipt = self.approvals.get(&id).and_then(|a| a.receipt.clone());
                            let refused = DispatchReport::Refused {
                                detail: why.detail().into(),
                            };
                            receipt
                                .map(|rid| self.host.dispatch_report(&rid, refused))
                                .unwrap_or_default()
                        }
                    };
                    self.exec(effects, cx);
                    self.approvals.remove(&id);
                }
                ApprovalEvent::Busy { request_id, busy } => {
                    if let Some(id) = self.approval_of(sid, &request_id) {
                        (self.host).approval_busy(&id, busy.map(InTheWay::detail));
                    }
                }
                ApprovalEvent::Answers {
                    request_id,
                    answers,
                } => {
                    let id = self.approval_of(sid, &request_id);
                    let open = id.and_then(|id| self.approvals.get_mut(&id));
                    if let Some(card) = open.and_then(|open| open.card.as_mut()) {
                        card.answers = Some(answers);
                    }
                }
                // The broker's chat knows of it.
                ApprovalEvent::Typed { .. } => {}
                ApprovalEvent::RuleNotKept { request_id } => {
                    let Some(id) = self.approval_of(sid, &request_id) else {
                        continue;
                    };
                    eprintln!(
                        "atem runtime: {sid}: a session rule was not kept (the session holds 32)"
                    );
                    if let Some(card) = self.approvals.get_mut(&id).and_then(|a| a.card.as_mut()) {
                        card.note = Some(RULE_NOT_KEPT.into());
                    }
                    self.card_state(&id, ApprovalCardState::Allowed, cx);
                }
                ApprovalEvent::AutoAllowed {
                    request_id: _,
                    rule_id,
                    tool,
                    summary,
                } => self.auto_allowed(sid, rule_id, tool, summary, cx),
                ApprovalEvent::Rules(rules) => self.rules_reported(sid, rules, cx),
                ApprovalEvent::RuleRevoked { rule_id, ok } => {
                    let rid = self
                        .revokes
                        .iter()
                        .find(|(_, (s, r))| s == sid && *r == rule_id)
                        .map(|(rid, _)| rid.clone());
                    let Some(rid) = rid else {
                        continue;
                    };
                    self.revokes.remove(&rid);
                    eprintln!("{}", rule_revoked_line(sid, &rule_id, ok));
                    let report = if ok {
                        DispatchReport::Completed {
                            detail: None,
                            turn_id: None,
                            user_message_id: None,
                        }
                    } else {
                        DispatchReport::Refused {
                            detail: RULE_GONE.into(),
                        }
                    };
                    let effects = self.host.dispatch_report(&rid, report);
                    self.exec(effects, cx);
                }
            }
        }
    }

    /// A request the worker allowed by a session rule: one runtime.log line
    /// (the rule and the tool, never the command) and an `auto_allowed`
    /// card in the session's conversations. No approval, push or lease.
    fn auto_allowed(
        &mut self,
        sid: &str,
        rule_id: String,
        tool: String,
        summary: String,
        cx: &mut Cx,
    ) {
        eprintln!("{}", auto_allowed_line(sid, &tool, &rule_id));
        let chat = self
            .host
            .descriptor_of(sid)
            .is_some_and(|d| d.capabilities.iter().any(|c| c == "chat-v1"));
        if !chat {
            return;
        }
        let card = ApprovalCard {
            id: "approval".into(),
            approval_id: uuid::Uuid::new_v4().to_string(),
            tool,
            summary,
            always_rules: Vec::new(),
            state: ApprovalCardState::AutoAllowed,
            rule_id: Some(rule_id),
            note: None,
            reason: None,
            questions: None,
            plan: None,
            answers: None,
        };
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        let out = session.approval_card(card, wall_ms() as i64);
        self.broadcast_to(sid, &out, None, true, cx);
    }

    /// A worker's session rules. Unconfirmed ones (an adopted worker's)
    /// are accepted only when granted under the host's current account,
    /// device and trust generation: the worker confirms those and drops the
    /// others, then reports again. Confirmed rules under the current
    /// identity go to the host (session-v1 `approval_rules`) and to the
    /// session's conversations with `control` (chat-v1 `rules`) when they
    /// changed.
    fn rules_reported(&mut self, sid: &str, held: Vec<HeldRule>, cx: &mut Cx) {
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        let process_gen = session.process_gen.clone();
        // Rules a worker reports before its session is registered with the
        // host (e.g. right after adoption) are dropped here: `register`
        // asks the worker for them again once it is.
        if !self.per.get(sid).is_some_and(|p| p.registered) {
            return;
        }
        let grant = self.rule_grant();
        if held.iter().any(|r| !r.confirmed) {
            let accepted = held
                .iter()
                .filter(|r| !r.confirmed && r.granted_under == grant)
                .map(|r| r.rule.rule_id.clone())
                .collect();
            if let Err(error) = session.confirm_approval_rules(accepted) {
                eprintln!("atem runtime: {sid}: session rules not confirmed: {error}");
            }
            // Its next report lists what it kept.
            return;
        }
        // A confirmed rule under another identity is being dropped by a
        // `revoke_all_approval_rules` already on its way.
        let rules: Vec<wire::AlwaysRule> = held
            .into_iter()
            .filter(|r| r.granted_under == grant)
            .map(|r| r.rule)
            .collect();
        if self.host.approval_rules(sid) == rules {
            return;
        }
        match self.host.set_approval_rules(sid, &process_gen, rules) {
            Ok(effects) => self.exec(effects, cx),
            Err(error) => {
                eprintln!("atem runtime: {sid}: session rules not shown: {error}");
                return;
            }
        }
        let rules = self.host.approval_rules(sid);
        let ids: Vec<(String, String)> = self
            .chats
            .get(sid)
            .map(|c| {
                c.map
                    .iter()
                    .filter(|(_, c)| self.reachable(&c.attachment))
                    .filter(|(_, c)| self.shows_cards(&c.attachment))
                    .map(|(id, c)| (id.clone(), c.attachment.clone()))
                    .collect()
            })
            .unwrap_or_default();
        for (id, att) in ids {
            if let Some((generation, sequence)) = self.next_head(sid, &id, cx) {
                self.send_chat(
                    &att,
                    chat_wire::rules(&id, sid, &generation, sequence, &rules),
                    cx,
                );
            }
        }
    }

    /// Handed-off answers the host finished without the worker's report
    /// (the 630 s deadline: `outcome_unknown`): the card closes and the
    /// approval is forgotten.
    fn finished_hand_offs(&mut self, cx: &mut Cx) {
        use crate::session_protocol::wire::ReceiptState;
        let finished: Vec<(String, ReceiptState)> = self
            .approvals
            .iter()
            .filter_map(|(id, a)| {
                let state = self.host.receipt(a.receipt.as_ref()?)?.state;
                matches!(
                    state,
                    ReceiptState::Completed | ReceiptState::Rejected | ReceiptState::OutcomeUnknown
                )
                .then(|| (id.clone(), state))
            })
            .collect();
        for (id, state) in finished {
            if state != ReceiptState::Completed {
                self.card_state(&id, ApprovalCardState::Closed, cx);
            }
            self.approvals.remove(&id);
        }
    }

    /// The host approval id of `sid`'s worker request `worker_id`.
    fn approval_of(&self, sid: &str, worker_id: &str) -> Option<String> {
        self.approvals
            .iter()
            .find(|(_, a)| a.sid == sid && a.worker_id == worker_id)
            .map(|(id, _)| id.clone())
    }

    /// A worker's waiting hook: opened in the host, or "no decision" at once
    /// (an unregistered or ended session, a refusal). The agent asked
    /// `waited_ms` ago: the same approval for a worker's hook that waited
    /// through a restart of the runtime.
    fn open_approval(
        &mut self,
        sid: &str,
        worker_id: String,
        waited_ms: u64,
        info: crate::session_protocol::host::ApprovalInfo,
        cx: &mut Cx,
    ) {
        let process_gen = session_of(cx, sid).map(|s| s.process_gen.clone());
        let registered = self.per.get(sid).is_some_and(|p| p.registered);
        let opened = match process_gen.filter(|_| registered) {
            Some(process_gen) => {
                let now = self.clock.now();
                // §R9.9: created_at (the card's and the hints') on the host
                // clock, which moves while the machine sleeps.
                let wall = host_now().wall_ms.saturating_sub(waited_ms);
                let (opened, effects) =
                    self.host
                        .open_approval_at(sid, &process_gen, info, now, wall);
                if let Ok(id) = &opened {
                    self.approvals.insert(
                        id.clone(),
                        OpenApproval {
                            sid: sid.to_string(),
                            worker_id: worker_id.clone(),
                            receipt: None,
                            card: None,
                        },
                    );
                }
                self.exec(effects, cx);
                opened
            }
            None => Err("not a host session".into()),
        };
        if let Err(error) = opened {
            eprintln!("atem runtime: {sid}: approval not offered remotely: {error}");
            if let Some(session) = session_of(cx, sid) {
                let _ = session.release_approval(&worker_id);
            }
        }
    }

    /// The host handed an answer over: to the worker's waiting hook.
    fn hand_off(&mut self, request_id: &str, sid: &str, answer: ApprovalAnswer, cx: &mut Cx) {
        let approval_id = &answer.approval_id.clone();
        let decision = answer.decision;
        // The approval closed `answered_remote` in the host's same step.
        self.card_reason(approval_id, ApprovalCloseReason::AnsweredRemote);
        let shown = answer.answers.as_deref().map(shown_answers);
        let worker_id = self.approvals.get(approval_id).map(|a| a.worker_id.clone());
        let sent = match (worker_id, session_of(cx, sid)) {
            (Some(worker_id), Some(session)) => session
                .approval_decision(&worker_id, answer, self.rule_grant())
                .is_ok(),
            _ => false,
        };
        if !sent {
            self.card_state(approval_id, ApprovalCardState::Closed, cx);
            let effects = self
                .host
                .dispatch_report(request_id, DispatchReport::FailedNoEffect);
            self.exec(effects, cx);
            self.approvals.remove(approval_id);
            return;
        }
        if let Some(open) = self.approvals.get_mut(approval_id) {
            open.receipt = Some(request_id.to_string());
            if let Some(card) = open.card.as_mut() {
                card.answers = shown;
            }
        }
        let state = match decision {
            ApprovalDecision::AllowOnce => ApprovalCardState::Allowed,
            ApprovalDecision::AllowAlways => ApprovalCardState::AlwaysAllowed,
            ApprovalDecision::Deny => ApprovalCardState::Denied,
            ApprovalDecision::Answer => ApprovalCardState::Answered,
        };
        self.card_state(approval_id, state, cx);
    }

    /// A new pending approval: its card in the session's conversations, and
    /// on an r9 host its sealed push hints (§R9.9).
    fn approval_opened(&mut self, request: ApprovalRequest, cx: &mut Cx) {
        let sid = request.session_id.clone();
        let codex = session_of(cx, &sid).is_some_and(|s| s.provider == Provider::Codex.as_str());
        // Codex's questions wait on, as Claude's do.
        let asks = request.questions.is_some() || request.plan.is_some();
        let timeout = if codex && !asks {
            crate::chat::approvals::CODEX_TIMEOUT
        } else {
            crate::chat::approvals::CLAUDE_TIMEOUT
        };
        let chat = self
            .host
            .descriptor_of(&sid)
            .is_some_and(|d| d.capabilities.iter().any(|c| c == "chat-v1"));
        if chat {
            let card = ApprovalCard {
                id: "approval".into(),
                approval_id: request.approval_id.clone(),
                tool: request.tool.clone(),
                summary: request.summary.clone(),
                always_rules: request.always_rules.clone(),
                state: ApprovalCardState::Pending,
                rule_id: None,
                note: None,
                reason: None,
                questions: request.questions.clone(),
                plan: request.plan.clone(),
                answers: None,
            };
            self.card(
                &request.approval_id,
                Some(card),
                ApprovalCardState::Pending,
                cx,
            );
        }
        if self.list_pinned() {
            // r9 (§R9.9): never the tool or summary in clear to the relay,
            // only hints sealed per control device, signed with the host
            // channel key (`r9::push`). A hint ends before the card of an
            // agent that waits longer than a hint may last.
            let wait_ms = (timeout * 1000).min(atem_client::push::MAX_HINT_LIFETIME_MS);
            self.r9_call(|r9, parts| r9.approval_opened(&request, wait_ms, parts));
        }
    }

    /// No longer pending: the card says how it ended (a remote answer: its
    /// decision, set at the hand-off) and, on an r9 host, its hint is resolved.
    fn approval_resolved(&mut self, approval_id: &str, reason: ApprovalCloseReason, cx: &mut Cx) {
        self.card_reason(approval_id, reason);
        let state = match reason {
            ApprovalCloseReason::AnsweredRemote => None,
            ApprovalCloseReason::AnsweredTerminal => Some(ApprovalCardState::AnsweredTerminal),
            ApprovalCloseReason::TimedOut => Some(ApprovalCardState::Expired),
            _ => Some(ApprovalCardState::Closed),
        };
        if let Some(state) = state {
            self.card_state(approval_id, state, cx);
        }
        // No clear push on any host: an r9 host's resolved hint (§R9.9).
        if self.list_pinned() {
            self.r9_call(|r9, parts| r9.approval_resolved(approval_id, reason, parts));
        }
    }

    /// r8 `approval.card_reason`: the card's final states carry why its
    /// approval closed (the first close; a later card state keeps it).
    fn card_reason(&mut self, approval_id: &str, reason: ApprovalCloseReason) {
        if let Some(card) = self
            .approvals
            .get_mut(approval_id)
            .and_then(|a| a.card.as_mut())
        {
            card.reason.get_or_insert(reason);
        }
    }

    /// The card of `approval_id` in a new state.
    fn card_state(&mut self, approval_id: &str, state: ApprovalCardState, cx: &mut Cx) {
        let card = self.approvals.get(approval_id).and_then(|a| a.card.clone());
        self.card(approval_id, card, state, cx);
    }

    /// Shows `card` (in `state`) in the session's conversations and history.
    fn card(
        &mut self,
        approval_id: &str,
        card: Option<ApprovalCard>,
        state: ApprovalCardState,
        cx: &mut Cx,
    ) {
        let Some(mut card) = card else {
            return;
        };
        if card.state == state && state != ApprovalCardState::Pending {
            return;
        }
        card.state = state;
        if !matches!(
            state,
            ApprovalCardState::Answered | ApprovalCardState::AnsweredTerminal
        ) {
            card.answers = None;
        }
        let Some(sid) = self.approvals.get(approval_id).map(|a| a.sid.clone()) else {
            return;
        };
        if let Some(open) = self.approvals.get_mut(approval_id) {
            open.card = Some(card.clone());
        }
        let Some(session) = session_of(cx, &sid) else {
            return;
        };
        let out = session.approval_card(card, wall_ms() as i64);
        self.broadcast_to(&sid, &out, None, true, cx);
    }

    // ── Frames ──

    /// Reads the prompt tags and terminal pauses of every session the broker
    /// has (`prompt_tags`), once each: a restarted broker learns those of
    /// adopted sessions before it serves their chat or frames.
    /// Sessions that are gone are forgotten (their tags are dead: their
    /// turns ended; a pause file left to rewrite goes with its worker's
    /// files), so what is kept follows the broker's sessions.
    fn load_prompt_tags(&mut self, cx: &Cx) {
        let Some(state) = self.dir.parent().map(Path::to_path_buf) else {
            return;
        };
        let known =
            |sid: &str| SessionId::parse(sid).is_some_and(|id| cx.sessions.contains_key(&id));
        self.prompt_tags.retain(known);
        self.pauses_loaded.retain(|sid| known(sid));
        self.pauses_dirty.retain(|sid| known(sid));
        for sid in cx.sessions.keys() {
            self.prompt_tags.load(&state, sid.as_str());
            self.load_pauses(&state, sid.as_str());
        }
    }

    /// Session `sid`'s pause file, once (a pause written before a restart
    /// goes on holding the frames).
    pub(super) fn load_pauses(&mut self, state: &Path, sid: &str) {
        if self.pauses_loaded.insert(sid.to_string()) {
            let pauses = super::prompt_tags::load_pauses(state, sid, &host_now());
            if !pauses.is_empty() {
                self.view_pauses
                    .entry(sid.to_string())
                    .or_default()
                    .extend(pauses);
            }
        }
    }

    /// Holds terminal frames from attachments without `control` while a
    /// framed prompt's turn runs on the session, until `Pause::holds` says
    /// it ended: the session no longer live, the receipt completed or
    /// rejected, or (its outcome unknown: a restart, a prompt the agent
    /// didn't take in time) the chat showing the agent took the prompt and
    /// its turn ended; at the latest the host's bound (a day on the wall
    /// and monotonic clocks; never the task's deadline). Each change is
    /// written to the session's pause file.
    fn view_pause_pass(&mut self, cx: &Cx) {
        use super::prompt_tags::{ChatSigns, TurnSigns};
        self.rewrite_pauses();
        if self.view_pauses.is_empty() {
            return;
        }
        let now = host_now();
        let sessions: Vec<String> = self.view_pauses.keys().cloned().collect();
        for sid in sessions {
            let session = SessionId::parse(&sid).and_then(|id| cx.sessions.get(&id));
            let live = session.is_some_and(|s| s.is_live());
            let pauses = self.view_pauses.remove(&sid).unwrap_or_default();
            let before = pauses.len();
            let holding: Vec<_> = pauses
                .into_iter()
                .filter(|p| {
                    let chat = session.map_or(ChatSigns::Unknown, |s| chat_signs(s, &p.tag));
                    p.holds(
                        TurnSigns {
                            receipt: self.host.receipt(&p.receipt_id).map(|r| r.state),
                            live,
                            chat,
                        },
                        &now,
                    )
                })
                .collect();
            if holding.len() != before {
                self.write_pauses(&sid, &holding);
            }
            if !holding.is_empty() {
                self.view_pauses.insert(sid, holding);
            }
        }
    }

    /// Writes session `sid`'s pauses (none: removes the file). One that
    /// fails leaves the file behind what is held here (an attempt's pause
    /// that was never pasted, a pause that ended): the session is rewritten
    /// from memory at the next pass that can (`rewrite_pauses`).
    pub(super) fn write_pauses(&mut self, sid: &str, pauses: &[super::prompt_tags::Pause]) -> bool {
        let written = self
            .dir
            .parent()
            .ok_or_else(|| std::io::Error::other("no state directory"))
            .and_then(|state| super::prompt_tags::write_pauses(state, sid, pauses));
        match written {
            Ok(()) => {
                self.pauses_dirty.remove(sid);
                true
            }
            Err(error) => {
                if self.pauses_dirty.insert(sid.to_string()) {
                    eprintln!("atem runtime: {sid}: terminal pause not written: {error}");
                }
                false
            }
        }
    }

    /// Rewrites the pause files a write left behind, from memory, at most
    /// once a second.
    fn rewrite_pauses(&mut self) {
        if self.pauses_dirty.is_empty()
            || self
                .pauses_retry_at
                .is_some_and(|at| at > std::time::Instant::now())
        {
            return;
        }
        self.pauses_retry_at = Some(std::time::Instant::now() + std::time::Duration::from_secs(1));
        let dirty: Vec<String> = self.pauses_dirty.iter().cloned().collect();
        for sid in dirty {
            let pauses = self.view_pauses.get(&sid).cloned().unwrap_or_default();
            self.write_pauses(&sid, &pauses);
        }
    }

    /// Whether the stream `key` gets no frames now: its session's framed
    /// prompt is in its turn and the attachment has no `control`. A held
    /// stream drops what it had pending and resumes with a full frame.
    fn frames_held(&mut self, key: &(String, String)) -> bool {
        if !self.view_pauses.contains_key(&key.1)
            || self.host.attachment_can(&key.0, Permission::Control)
        {
            return false;
        }
        if let Some(stream) = self.streams.get_mut(key) {
            stream.hold();
        }
        true
    }

    /// Terminal frames for the streams: each r9 channel's into it
    /// (`r9_frames`); no other attachment streams.
    fn frames(&mut self, cx: &mut Cx) {
        let keys: Vec<(String, String)> = self.streams.keys().cloned().collect();
        for key in keys {
            if self.r9.owns(&key.0) {
                self.r9_frames(&key, cx);
            }
        }
    }

    /// An r9 channel's stream: frames go into its channel (sealed, bounded
    /// by the channel's queue), held back while the channel has a backlog.
    fn r9_frames(&mut self, key: &(String, String), cx: &mut Cx) {
        if self.r9.backlog(&key.0) > R9_FRAME_BACKLOG || self.frames_held(key) {
            return;
        }
        let Some(session) = session_of(cx, &key.1) else {
            return;
        };
        if !session.synced() {
            return;
        }
        let exit = (session.state != BrokerState::Running).then(|| {
            session
                .exit_status
                .clone()
                .unwrap_or_else(|| "exited".into())
        });
        let Some(stream) = self.streams.get_mut(key) else {
            return;
        };
        match stream.frames(session.screen(), exit.as_deref()) {
            Ok(messages) => {
                let host_id = self.host.context().atem_device_id.clone();
                for message in messages {
                    let text = serde_json::to_string(&AstationMessage::Terminal(message.into()))
                        .expect("terminal messages serialize");
                    self.r9.deliver_family(
                        &key.0,
                        &key.1,
                        &text,
                        &r9host::HostGroups(&self.host),
                        &host_id,
                        host_now().mono_ms,
                    );
                }
            }
            Err(error) => {
                if let Some(stream) = self.streams.remove(key) {
                    self.terminal_error(&key.0, &key.1, Some(&stream.stream_id), "busy", &error);
                }
            }
        }
    }

    /// A terminal-v1 `error` on the terminal stream, into the attachment's
    /// r9 channel (after what is queued there).
    fn terminal_error(
        &mut self,
        attachment: &str,
        sid: &str,
        stream_id: Option<&str>,
        code: &str,
        message: &str,
    ) {
        if !self.r9.owns(attachment) {
            return;
        }
        let mut data = json!({
            "v": 1, "op": "error", "terminal_id": sid, "code": code, "message": message,
        });
        if let Some(stream_id) = stream_id {
            data["stream_id"] = Value::String(stream_id.into());
        }
        let text = json!({"type": "terminal", "data": data}).to_string();
        let host_id = self.host.context().atem_device_id.clone();
        self.r9.deliver_family(
            attachment,
            sid,
            &text,
            &r9host::HostGroups(&self.host),
            &host_id,
            host_now().mono_ms,
        );
    }

    // ── chat-v1 ──

    /// An authorized terminal-v1 `ack` or chat-v1 `open`/`close`.
    fn forward(&mut self, attachment: &str, sid: &str, message: &FamilyMessage, cx: &mut Cx) {
        let data = message.data.clone().unwrap_or(Value::Null);
        match message.family.as_str() {
            "terminal" => {
                let offset = data.get("offset").and_then(Value::as_u64).unwrap_or(0);
                let key = (attachment.to_string(), sid.to_string());
                let Some(stream) = self.streams.get_mut(&key) else {
                    return;
                };
                if stream.ack(offset).is_err() {
                    let stream_id = stream.stream_id.clone();
                    self.streams.remove(&key);
                    self.terminal_error(
                        attachment,
                        sid,
                        Some(&stream_id),
                        "stale_target",
                        "Invalid terminal acknowledgement; subscribe again",
                    );
                }
            }
            "agentChat" => {
                let Ok(env) = serde_json::from_value::<ChatEnvelope>(data) else {
                    return;
                };
                let conversation = env.conversation_id.clone();
                match env.op.as_str() {
                    "history" => return self.history(attachment, sid, &env, cx),
                    "cancel" => return self.cancel(attachment, &env, cx),
                    "send_anyway" => return self.send_anyway(attachment, &env, cx),
                    _ => {}
                }
                match chat_wire::parse_inbound(&env) {
                    Ok(Inbound::Open) => self.open_conversation(attachment, sid, &conversation, cx),
                    Ok(Inbound::Close) => {
                        if let Some(chats) = self.chats.get_mut(sid) {
                            chats.close(&conversation, attachment);
                        }
                    }
                    Ok(
                        Inbound::Submit { .. }
                        | Inbound::Answer { .. }
                        | Inbound::RevokeRule { .. },
                    ) => {}
                    Err(text) => {
                        let env = chat_error(
                            &conversation,
                            sid,
                            None,
                            None,
                            "unsupported_version",
                            &text,
                        );
                        self.send_chat(attachment, env, cx);
                    }
                }
            }
            _ => {}
        }
    }

    fn open_conversation(&mut self, attachment: &str, sid: &str, conversation: &str, cx: &mut Cx) {
        // Approval cards and session rules only for an attachment that may
        // answer them.
        let control = self.shows_cards(attachment);
        let rules = if control {
            self.host.approval_rules(sid)
        } else {
            Vec::new()
        };
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        // An exited agent's history and status stay readable.
        if !session.chat_v1 && session.state == BrokerState::Running {
            let text = match &session.chat_reason {
                Some(reason) => format!("{NOT_AVAILABLE}: {reason}"),
                None => NOT_AVAILABLE.to_string(),
            };
            let env = chat_error(conversation, sid, None, None, "busy", &text);
            self.send_chat(attachment, env, cx);
            return;
        }
        let opening = Opening {
            conversation,
            agent: sid,
            attachment,
            control,
            status: session.chat.status(),
            unavailable: &session.chat_unavailable,
            rules: &rules,
        };
        let envelopes = self.chats.entry(sid.to_string()).or_default().open(
            &session.chat,
            &self.history_key,
            &opening,
        );
        for env in envelopes {
            self.send_chat(attachment, env, cx);
        }
        self.waiting_opened(sid, conversation, cx);
    }

    /// A chat-v1 `history` (r8 §B): a page of the retained history in the
    /// conversation's stream, or an error there.
    fn history(&mut self, attachment: &str, sid: &str, env: &ChatEnvelope, cx: &mut Cx) {
        let control = self.shows_cards(attachment);
        let now_ms = self.clock.now();
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        let data = serde_json::to_value(env).unwrap_or(Value::Null);
        let call = HistoryCall {
            data: &data,
            conversation: &env.conversation_id,
            agent: sid,
            attachment,
            control,
            now_ms,
        };
        let envelopes = self.chats.entry(sid.to_string()).or_default().history(
            &session.chat,
            &self.history_key,
            &call,
        );
        for env in envelopes {
            self.send_chat(attachment, env, cx);
        }
    }

    /// The head of the next event in a conversation (`None` when it isn't open).
    fn next_head(&mut self, sid: &str, conversation: &str, cx: &mut Cx) -> Option<(String, u64)> {
        let generation = session_of(cx, sid)?.chat.generation().to_string();
        let sequence = self.chats.get_mut(sid)?.next_head(conversation)?;
        Some((generation, sequence))
    }

    /// A receipt's state for a chat submit, in chat-v1 terms (§7).
    fn chat_reply(
        &mut self,
        attachment: &str,
        conversation: &str,
        sid: &str,
        reply: ChatReply,
        cx: &mut Cx,
    ) {
        if !self.reachable(attachment) {
            return;
        }
        // A refused removed form (r8 §A) takes no sequence.
        let head = match &reply {
            ChatReply::Error {
                sequenced: false, ..
            } => None,
            _ => self.next_head(sid, conversation, cx),
        };
        let env = match reply {
            ChatReply::Accepted { request_id, lease } => {
                self.submitters
                    .insert(request_id.clone(), (sid.into(), conversation.into()));
                let mut body = Map::new();
                body.insert("requestId".into(), Value::String(request_id));
                if let Some(l) = lease {
                    // r8 §F: the admitting reply of an acquiring Send.
                    body.insert(
                        "lease".into(),
                        json!({"lease_epoch": l.lease_epoch, "ms_left": l.ms_left}),
                    );
                }
                chat_envelope(conversation, sid, "accepted", head, body)
            }
            ChatReply::Complete {
                request_id,
                turn_id,
                interrupted,
            } => {
                self.submitters.remove(&request_id);
                // The receipt's detail keeps the outcome (also after a restart).
                let outcome = if interrupted {
                    crate::chat::adapter::Outcome::Interrupted
                } else {
                    crate::chat::adapter::Outcome::Done
                };
                complete_envelope(conversation, sid, head, request_id, turn_id, outcome)
            }
            ChatReply::Error {
                request_id,
                code,
                text,
                controller,
                page_id,
                file_ids,
                ..
            } => {
                if let Some(r) = &request_id {
                    self.submitters.remove(r);
                }
                let mut env =
                    chat_error(conversation, sid, head, request_id.as_deref(), &code, &text);
                if let Some(p) = page_id {
                    env.body.insert("page_id".into(), Value::String(p));
                }
                if let Some(c) = controller {
                    // r8 §F: `lease_held` names the holder.
                    env.body.insert("controller".into(), json!(c));
                }
                if !file_ids.is_empty() {
                    env.body.insert("file_ids".into(), json!(file_ids));
                }
                env
            }
        };
        self.send_chat(attachment, env, cx);
    }

    /// The chat session's output: to every open conversation, except what
    /// belongs to a request (its submitter hears about it through its
    /// receipt); a turn's end completes the prompt and any interrupt. A
    /// task prompt's user message carries its task's mark (`mark_out`).
    fn chat_outs(&mut self, sid: &str, outs: Vec<Out>, cx: &mut Cx) {
        for mut out in outs {
            self.mark_out(sid, &mut out, cx);
            let mut except = None;
            match &out {
                Out::Accepted { request_id } => {
                    // R9.14 items 5, 6: a host-work prompt journals the turn
                    // it started.
                    if self.prompts.contains_key(request_id) {
                        self.turn_started(sid, request_id, cx);
                    }
                    continue;
                }
                Out::Error {
                    request_id: Some(request_id),
                    ..
                } => {
                    self.task_turns.errored(sid, request_id);
                    if self.prompts.remove(request_id).is_some() {
                        let effects = self
                            .host
                            .dispatch_report(request_id, DispatchReport::Unknown);
                        self.exec(effects, cx);
                    }
                    continue;
                }
                Out::Complete {
                    turn_id,
                    request_id,
                    outcome,
                } => {
                    if let Some(request_id) = request_id {
                        self.task_turns.ended(request_id);
                        // Its receipt says no more than that a `!` command
                        // was typed.
                        except = match self.host.is_shell(request_id) {
                            true => self.submitters.remove(request_id).and(None),
                            false => self.submitters.get(request_id).map(|(_, c)| c.clone()),
                        };
                        if self.prompts.remove(request_id).is_some() {
                            let detail = match outcome {
                                crate::chat::adapter::Outcome::Done => DETAIL_TURN_DONE,
                                crate::chat::adapter::Outcome::Interrupted => {
                                    DETAIL_TURN_INTERRUPTED
                                }
                            };
                            // r8 §D: the prompt's user message, journaled
                            // with the turn (ids only).
                            let user_message_id = session_of(cx, sid).and_then(|s| {
                                s.chat.user_message_of(request_id).map(str::to_string)
                            });
                            let report = DispatchReport::Completed {
                                detail: Some(detail.to_string()),
                                turn_id: Some(turn_id.clone()),
                                user_message_id,
                            };
                            let effects = self.host.dispatch_report(request_id, report);
                            self.exec(effects, cx);
                        }
                    }
                    self.interrupts_done(sid, cx);
                }
                Out::Status(status) if status.state == ChatState::Ready => {
                    self.interrupts_done(sid, cx);
                }
                // A recovered approval card: only where cards are shown.
                Out::Recovered { message, .. } if is_card(message) => {
                    self.broadcast_to(sid, &out, None, true, cx);
                    continue;
                }
                _ => {}
            }
            self.broadcast(sid, &out, except.as_deref(), cx);
        }
    }

    /// The chat accepted the prompt `request_id` this runtime pasted: for
    /// host-work's (R9.14 items 5, 6), the turn it started and its user
    /// message, as the retained history shows them, are journaled
    /// (`SessionHost::turn_started`; for any other prompt nothing is
    /// written). When the history doesn't show them, nothing is, and a
    /// restart fails the receipt closed.
    fn turn_started(&mut self, sid: &str, request_id: &str, cx: &mut Cx) {
        let turn = session_of(cx, sid)
            .and_then(|s| s.chat.prompt_turn(request_id))
            .map(|(turn_id, user_message_id)| TurnIds {
                turn_id: turn_id.to_string(),
                user_message_id: user_message_id.to_string(),
            });
        if let Some(turn) = turn {
            let _ = self.host.turn_started(request_id, turn);
        }
    }

    fn interrupts_done(&mut self, sid: &str, cx: &mut Cx) {
        for request_id in self.interrupts.remove(sid).unwrap_or_default() {
            let report = DispatchReport::Completed {
                detail: None,
                turn_id: None,
                user_message_id: None,
            };
            let effects = self.host.dispatch_report(&request_id, report);
            self.exec(effects, cx);
        }
    }

    fn broadcast(&mut self, sid: &str, out: &Out, except: Option<&str>, cx: &mut Cx) {
        self.broadcast_to(sid, out, except, false, cx);
    }

    /// `broadcast`; with `control`, only to conversations of attachments
    /// with `control` (approval cards, §6a).
    fn broadcast_to(
        &mut self,
        sid: &str,
        out: &Out,
        except: Option<&str>,
        control: bool,
        cx: &mut Cx,
    ) {
        let ids: Vec<(String, bool, String)> = self
            .chats
            .get(sid)
            .map(|c| {
                c.map
                    .iter()
                    .filter(|(id, c)| Some(id.as_str()) != except && self.reachable(&c.attachment))
                    .map(|(id, c)| {
                        let can = self.shows_cards(&c.attachment);
                        (id.clone(), can, c.attachment.clone())
                    })
                    .filter(|(_, can, _)| !control || *can)
                    .collect()
            })
            .unwrap_or_default();
        for (id, can, att) in ids {
            // A view-only conversation's coverage names no card (r8 §C).
            let own = match out {
                Out::Coverage(_) => {
                    session_of(cx, sid).map(|s| Out::Coverage(history::coverage_for(&s.chat, can)))
                }
                _ => None,
            };
            if let Some((generation, sequence)) = self.next_head(sid, &id, cx) {
                let env =
                    chat_wire::event(&id, sid, &generation, sequence, own.as_ref().unwrap_or(out));
                self.send_chat(&att, env, cx);
            }
        }
    }

    /// Tells every open conversation of `sid` why it ends (`error`, then
    /// `close` with its reason, r8 §C).
    fn end_conversations(&mut self, sid: &str, reason: CloseReason, cx: &mut Cx) {
        let text = close_text(reason);
        let ids: Vec<String> = self
            .chats
            .get(sid)
            .map(|c| c.map.keys().cloned().collect())
            .unwrap_or_default();
        let error = Out::Error {
            text: text.to_string(),
            request_id: None,
        };
        for id in ids {
            let att = self
                .chats
                .get(sid)
                .and_then(|c| c.map.get(&id))
                .map(|c| c.attachment.clone())
                .filter(|a| self.reachable(a));
            if let Some(att) = att {
                if let Some((generation, sequence)) = self.next_head(sid, &id, cx) {
                    self.send_chat(
                        &att,
                        chat_wire::event(&id, sid, &generation, sequence, &error),
                        cx,
                    );
                }
                self.send_chat(&att, chat_wire::close(&id, sid, reason), cx);
            }
        }
        self.chats.remove(sid);
    }

    /// Re-sends the status to each conversation that has not had it for 15 s.
    fn heartbeats(&mut self, cx: &mut Cx) {
        let due: Vec<(String, String, String)> = self
            .chats
            .iter()
            .flat_map(|(sid, chats)| {
                chats
                    .map
                    .iter()
                    .filter(|(_, c)| c.last_heartbeat.elapsed() >= HEARTBEAT)
                    .map(|(id, c)| (sid.clone(), id.clone(), c.attachment.clone()))
                    .collect::<Vec<_>>()
            })
            .collect();
        for (sid, id, att) in due {
            let Some(status) = session_of(cx, &sid).map(|s| s.chat.heartbeat()) else {
                continue;
            };
            if let Some(c) = self.chats.get_mut(&sid).and_then(|c| c.map.get_mut(&id)) {
                c.last_heartbeat = Instant::now();
            }
            if let Some((generation, sequence)) = self.next_head(&sid, &id, cx) {
                self.send_chat(
                    &att,
                    chat_wire::event(&id, &sid, &generation, sequence, &status),
                    cx,
                );
            }
        }
    }

    /// Test access to the host.
    #[cfg(test)]
    pub fn host(&self) -> &SessionHost<FileJournal> {
        &self.host
    }
}

/// Whether `src` is paired: a pairing with its current binding, which
/// `atem pair` verifies (`NO_LIST_LINE` is written only then).
fn paired(src: &crate::profile::Sources) -> bool {
    crate::pairing::load(src).is_ok_and(|state| state.binding.is_some())
}

/// runtime.log: this host has no device list, so it serves no remote
/// session (`NO_LIST_LINE`).
fn say_no_list() {
    eprintln!("{NO_LIST_LINE}");
    #[cfg(test)]
    NO_LIST_SAID.with(|said| said.set(said.get() + 1));
}

#[cfg(test)]
thread_local! {
    /// Tests: how often this thread's runtime said it has no device list.
    pub(super) static NO_LIST_SAID: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    /// Tests: the lines this thread's runtime wrote as its Station link was
    /// withheld for the pin, or no longer.
    pub(super) static PIN_WITHHELD_SAID: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// A runtime.log line: the Station link withheld while the host doesn't run
/// under its list's pin, or no longer (`sync_station_link`).
fn say_pin_withheld(line: String) {
    eprintln!("{line}");
    #[cfg(test)]
    PIN_WITHHELD_SAID.with(|said| said.borrow_mut().push(line));
}

/// The text of the `error` before a `close` with `reason`.
fn close_text(reason: CloseReason) -> &'static str {
    match reason {
        CloseReason::Withdrawn => super::broker::CHAT_WITHDRAWN,
        CloseReason::Switched => super::broker::CHAT_SWITCHED,
        CloseReason::Restarted => RESTARTED,
        CloseReason::Evicted => "a newer conversation replaced this one",
    }
}

/// Tests only: something to run at a point of a device-list reopen, each
/// keyed by the pairing directory, so parallel tests never fire each
/// other's.
#[cfg(test)]
#[allow(clippy::type_complexity)]
pub(super) type ReopenHooks = std::sync::Mutex<Vec<(std::path::PathBuf, Box<dyn FnOnce() + Send>)>>;

/// Tests only: right after a device-list reopen read the files, e.g. a
/// pin's last file landing in that window.
#[cfg(test)]
pub(super) static AFTER_REOPEN: ReopenHooks = std::sync::Mutex::new(Vec::new());

/// Tests only: after the reopen read the pin, before it opens the list
/// (where debug builds' `reopen_hold` waits), e.g. a pin's list landing
/// between the two: the list opened before the host took the pin's
/// identity, which the next pass's reopen takes.
#[cfg(test)]
pub(super) static BEFORE_OPEN: ReopenHooks = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn run_reopen_hook(hooks: &ReopenHooks, pairing: &crate::paths::PairingPaths) {
    let dir = pairing.dir().to_path_buf();
    let hook = {
        let mut hooks = hooks.lock().unwrap();
        hooks
            .iter()
            .position(|(d, _)| *d == dir)
            .map(|i| hooks.remove(i).1)
    };
    if let Some(hook) = hook {
        hook();
    }
}

/// The device list for `atem status`, `atem agent list` and the status
/// row (see [`HostBridge::device_list_status`]): `m` open, or `error` why
/// it failed; `clients` the r9 attachments.
pub(crate) fn device_list_status_of(
    m: Option<&MembershipHost>,
    error: Option<&str>,
    clients: usize,
    now: &atem_client::membership::HostNow,
) -> Option<crate::runtime::protocol::DeviceListStatus> {
    use crate::runtime::protocol::{DeviceListStatus, PendingRecoveryStatus};
    const REPAIR: &str = "re-pair this host from a device you trust: atem unpair, then atem pair";
    // Paired during the account's recovery (#234 item 2): its own
    // `add_host` held behind it (or never applying), said where "removed"
    // would be.
    let wait = m.and_then(|m| m.recovery_wait(now));
    // Removed from its own list (a `remove_host` of it committed): said so
    // whatever followed from it (its key no longer the list's after a
    // restart: the key's error), once the list's own state (frozen, paused,
    // held) is said first.
    let removed = m.and_then(|m| m.removed(now));
    if let Some(error) = error.filter(|_| removed.is_none() && wait.is_none()) {
        return Some(DeviceListStatus {
            state: "failed".into(),
            text: format!("failed ({error}); remote access is off"),
            label: Some("Remote off".into()),
            head_seq: None,
            pending_recovery: Vec::new(),
            clients,
            verifier_version: Some(atem_client::membership::VERIFIER_VERSION),
            ..Default::default()
        });
    }
    let m = m?;
    let head_seq = Some(m.head().seq);
    let pending: Vec<PendingRecoveryStatus> = m
        .membership()
        .pending_recovery(now)
        .iter()
        .map(|p| {
            let p = atem_client::session::r9::PendingRecovery::of(p);
            PendingRecoveryStatus {
                subject: p.subject,
                action: p.action,
                effective_at: p.effective_at,
            }
        })
        .collect();
    let (state, text, label) = if m.is_frozen() {
        (
            "frozen",
            format!("frozen (conflicting signed history); remote access is paused; {REPAIR}"),
            Some("Remote frozen"),
        )
    } else if let Some(why) = m.faulted() {
        (
            "paused",
            format!(
                "paused (a device-list write failed: {why}); remote access stops until atem runtime restart"
            ),
            Some("Remote paused"),
        )
    } else if let Some(held) = m.held() {
        let text = match held {
            Held::IntentMismatch(_) => format!(
                "held (the recorded device-list write doesn't match the list); remote access is off; {REPAIR}"
            ),
            _ => "held (a device-list write fault was recorded); remote access waits until a managing device (Astation on your Mac or phone) connects to reconcile".to_string(),
        };
        ("held", text, Some("Remote held"))
    } else if let Some(at) = m.needs_update() {
        // Held at an action this build doesn't know (designs/groups.md
        // §8).
        (
            "update",
            crate::session_protocol::membership::needs_update_list_text(at),
            Some("Update Atem"),
        )
    } else if let Some(wait) = wait {
        let label = match wait.state() {
            "waiting" => "Remote waiting",
            _ => "Remote off",
        };
        (wait.state(), wait.list_text(now.wall_ms), Some(label))
    } else if let Some(removed) = removed {
        (
            "removed",
            crate::session_protocol::membership::host_removed_text(removed),
            Some("Remote removed"),
        )
    } else {
        let n = match clients {
            1 => "1 remote client".to_string(),
            n => format!("{n} remote clients"),
        };
        (
            "open",
            format!("pinned at seq {} ({n})", m.head().seq),
            (!pending.is_empty()).then_some("Recovery pending"),
        )
    };
    // How full the list is (D23), whatever its state.
    let text = format!(
        "{text}; {}",
        crate::session_protocol::membership::capacity_text(&m.membership().capacity())
    );
    Some(DeviceListStatus {
        state: state.into(),
        text,
        label: label.map(str::to_string),
        head_seq,
        pending_recovery: pending,
        clients,
        verifier_version: Some(atem_client::membership::VERIFIER_VERSION),
        authorization: match m.needs_update() {
            Some(at) if state == "update" => {
                Some(crate::session_protocol::membership::needs_update_authorization_text(at))
            }
            _ => wait
                .filter(|wait| state == wait.state())
                .map(|wait| wait.authorization_text(now.wall_ms)),
        },
        ..Default::default()
    })
}

/// The link generation r9's relay traffic runs on (the Station link, the
/// relay's messages, the push hints' flush): authenticated by Astation, or
/// routed for r9 only on a host route proof (§R9.7b). Never while Astation
/// is authenticating an authenticated link again (a routed one keeps it).
fn r9_app_link(app: &App) -> Option<u64> {
    // A routed link keeps its r9 carrier while Astation authenticates it.
    (app.r9_link_up() && (app.astation_reauth.is_none() || app.astation_routed))
        .then_some(app.astation_link_gen)
}

/// The channel layer's generation r9's channels run on (§R9.7a, "Scope of
/// a handle"; `App::r9_channel_gen`): while the link carries channels
/// (`App::r9_channels_up`), Astation authenticating it again included, so
/// an unchanged re-authentication keeps them and serves them throughout
/// (Atem's amendment of R9.7a item 6 at Astation's request, #120
/// 7669966860).
fn r9_channel_link(app: &App) -> Option<u64> {
    app.r9_channels_up().then_some(app.r9_channel_gen)
}

/// How the App's relay link reaches the Station: routed on the host's
/// route proof with no Astation (§R9.7b), else authenticated by Astation.
fn station_link_kind(app: &App) -> LinkKind {
    if app.astation_routed && !app.astation_connected {
        LinkKind::Routed
    } else {
        LinkKind::Relay
    }
}

/// The link the App holds now: its generation while authenticated.
fn app_link(app: &App) -> Option<u64> {
    (app.astation_connected && app.astation_reauth.is_none() && !app.astation_client.is_ws_closed())
        .then_some(app.astation_link_gen)
}

/// The worker's answer to a host interrupt's write, for host-work (the
/// worker's `consumed` answer also says `no_effect`).
fn interrupt_report(result: &WriteOutcome) -> InterruptReport {
    if result.consumed {
        InterruptReport::Consumed
    } else if result.dropped {
        InterruptReport::Dropped
    } else if result.no_effect {
        InterruptReport::NoEffect
    } else if !result.ok {
        InterruptReport::ErrorAfterQueue
    } else {
        InterruptReport::Ok
    }
}

/// Today's Esc rule: a turn is known to run only with chat, `working` or
/// `waiting` (in `ready` or `unknown` nothing is written: Esc on Codex's
/// startup trust dialog quits it).
fn turn_known_to_run(s: &BrokerSession) -> bool {
    s.chat_v1
        && matches!(
            s.chat.status().state,
            ChatState::Working | ChatState::Waiting
        )
}

/// The chat's half of R9.14 item 5's turn check, for the session host: the
/// request whose turn `sid`'s chat shows running under today's Esc rule
/// (`turn_known_to_run`). None for a session that isn't live, has no turn
/// state (no chat: no blind Esc), shows no turn running (its prompt not
/// taken yet, the turn ended, Codex before its first prompt) or one typed
/// at the terminal.
fn running_request(cx: &mut Cx, sid: &str) -> Option<String> {
    let s = session_of(cx, sid).filter(|s| s.is_live())?;
    turn_known_to_run(s)
        .then(|| s.chat.current_request_id())
        .flatten()
        .map(str::to_string)
}

/// Each session's chat as the reconciliation of host-work's prompts reads
/// it (R9.14 items 5, 6), for the state dump (debug builds).
#[cfg(debug_assertions)]
fn chat_dump(cx: &Cx) -> Value {
    let chats: Map<String, Value> = cx
        .sessions
        .iter()
        .map(|(id, s)| {
            let outcome = s.chat.last_outcome().map(|o| match o {
                crate::chat::adapter::Outcome::Done => "done",
                crate::chat::adapter::Outcome::Interrupted => "interrupted",
            });
            let chat = json!({"synced": s.chat_synced, "chat": s.chat_v1,
                "current_turn": s.chat.current_turn_id(),
                "last_completed": s.chat.last_completed_turn(), "outcome": outcome,
                "request_id": s.chat.current_request_id()});
            (id.to_string(), chat)
        })
        .collect();
    Value::Object(chats)
}

/// What `s`, the session of host-work's prompt `r` as the broker has it,
/// shows of the turn the prompt started, at a start (R9.14 items 5, 6),
/// read with the session host's table (`reconcile_turn`). A worker with
/// no chat adapter sends no chat: none is waited for.
fn reconciled(s: Option<&BrokerSession>, r: &Reconciling, expired: bool) -> Reconciled {
    let s = s.filter(|s| s.is_live() && s.process_gen == r.process_gen);
    let chat = match s {
        // No worker of that process was adopted, or its agent exited.
        None => AdoptedChat {
            live: false,
            arrived: false,
            chat: false,
            current_turn: None,
            last_completed: None,
            last_outcome: None,
        },
        Some(s) => AdoptedChat {
            live: true,
            arrived: s.chat_synced || !s.chat_offered,
            chat: s.chat_v1,
            current_turn: s.chat.current_turn_id(),
            last_completed: s.chat.last_completed_turn(),
            last_outcome: s.chat.last_outcome(),
        },
    };
    reconcile_turn(&r.turn, &chat, expired)
}

/// What the chat session refused, as its submitter hears it: why (the agent
/// is busy, Codex before its first prompt, ...).
fn not_sent(outs: &[Out]) -> DispatchReport {
    let detail = outs.iter().find_map(|o| match o {
        Out::Error { text, .. } => Some(text.clone()),
        _ => None,
    });
    match detail {
        Some(detail) => DispatchReport::Refused { detail },
        None => DispatchReport::FailedNoEffect,
    }
}

/// §6: what a failed host write proves (`None`: it was written).
pub(super) fn classify(result: &WriteOutcome) -> Option<DispatchReport> {
    if result.dropped || result.no_effect {
        Some(DispatchReport::FailedNoEffect)
    } else if !result.ok {
        Some(DispatchReport::FailedAfterPossibleEffect)
    } else {
        None
    }
}

pub(super) fn complete_envelope(
    conversation: &str,
    sid: &str,
    head: Option<(String, u64)>,
    request_id: String,
    turn_id: Option<String>,
    outcome: crate::chat::adapter::Outcome,
) -> ChatEnvelope {
    let mut body = Map::new();
    body.insert("requestId".into(), Value::String(request_id));
    if let Some(turn_id) = turn_id {
        body.insert("turnId".into(), Value::String(turn_id));
    }
    let outcome = match outcome {
        crate::chat::adapter::Outcome::Done => "done",
        crate::chat::adapter::Outcome::Interrupted => "interrupted",
    };
    body.insert("outcome".into(), Value::String(outcome.into()));
    chat_envelope(conversation, sid, "complete", head, body)
}

/// What session `s`'s chat shows of the turn of the prompt that carries
/// `tag`: no turn state; the prompt not taken (no user message carries the
/// tag); its turn running; or ended (the chat `ready`, and that turn the
/// last one completed, or no longer the current one).
fn chat_signs(s: &BrokerSession, tag: &str) -> super::prompt_tags::ChatSigns {
    use super::prompt_tags::ChatSigns;
    use crate::chat::adapter::Part;
    use crate::chat::session::Role;
    if tag.is_empty() || !s.chat_v1 {
        return ChatSigns::Unknown;
    }
    let taken = s
        .chat
        .retained()
        .filter(|m| m.role == Role::User)
        .filter(|m| {
            m.parts
                .iter()
                .any(|p| matches!(p, Part::Text { markdown, .. } if markdown.contains(tag)))
        })
        .last()
        .map(|m| m.turn_id.clone());
    match taken {
        None => ChatSigns::NotTaken,
        Some(turn)
            if s.chat.status().state == ChatState::Ready
                && (s.chat.last_completed_turn() == Some(turn.as_str())
                    || s.chat.current_turn_id() != Some(turn.as_str())) =>
        {
            ChatSigns::Ended
        }
        Some(_) => ChatSigns::Running,
    }
}

fn session_of<'a>(cx: &'a mut Cx, sid: &str) -> Option<&'a mut BrokerSession> {
    let id = SessionId::parse(sid)?;
    cx.sessions.get_mut(&id)
}

fn chat_envelope(
    conversation: &str,
    sid: &str,
    op: &str,
    head: Option<(String, u64)>,
    mut body: Map<String, Value>,
) -> ChatEnvelope {
    if let Some((generation, sequence)) = head {
        body.insert("generation".into(), Value::String(generation));
        body.insert("sequence".into(), Value::from(sequence));
    }
    ChatEnvelope {
        v: 1,
        op: op.into(),
        conversation_id: conversation.into(),
        agent_id: sid.into(),
        body,
    }
}

/// chat-v1 `error{requestId?, code, text}`.
fn chat_error(
    conversation: &str,
    sid: &str,
    head: Option<(String, u64)>,
    request_id: Option<&str>,
    code: &str,
    text: &str,
) -> ChatEnvelope {
    let mut body = Map::new();
    if let Some(request_id) = request_id {
        body.insert("requestId".into(), Value::String(request_id.into()));
    }
    body.insert("code".into(), Value::String(code.into()));
    body.insert("text".into(), Value::String(text.into()));
    chat_envelope(conversation, sid, "error", head, body)
}

/// runtime.log's line for a request allowed by a session rule: the session,
/// the tool and the rule, never the command or its summary.
pub(super) fn auto_allowed_line(sid: &str, tool: &str, rule_id: &str) -> String {
    format!("atem runtime: {sid}: {tool} allowed by session rule {rule_id}")
}

/// The runtime.log line for a remote rule revocation: the rule and the
/// session only, never the command.
pub(super) fn rule_revoked_line(sid: &str, rule_id: &str, ok: bool) -> String {
    if ok {
        format!("atem runtime: {sid}: session rule {rule_id} revoked")
    } else {
        format!("atem runtime: {sid}: session rule {rule_id} not revoked (no longer active)")
    }
}

#[cfg(test)]
#[path = "host_bridge_tests.rs"]
pub(in crate::runtime) mod tests;

#[cfg(test)]
#[path = "session_model_bridge_tests.rs"]
mod session_model_tests;

#[cfg(test)]
#[path = "last_message_bridge_tests.rs"]
mod last_message_tests;
