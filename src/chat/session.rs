//! Agent-neutral chat session: status, message history, prompt acceptance and the
//! checks a prompt must pass before it is pasted. It never reads the clock and never
//! touches the PTY; the App feeds it events and the current input count.
//!
//! Event ordering: the App feeds a tick's log items before that tick's hook
//! `TurnEnded`, so the normal case is log-then-hook and "the log's outcome wins"
//! (the log is in hand first). A hook `TurnEnded` that arrives alone is still
//! authoritative: it emits `Complete { Done }` and marks the turn completed; a later
//! log `TurnEnded` for that turn is ignored, so a turn never completes twice. A
//! hook `TurnEnded` recorded surely before either the prompt hook the current
//! turn's entry answered or that entry is an earlier turn's, read late (its log
//! end made the session ready and the next prompt went in): it ends nothing
//! (`ends_an_earlier_turn`). The
//! agent runs a prompt hook just before it writes the prompt's entry, so a pass
//! can read the hook and not yet the entry: no turn end recorded before that
//! hook (a hook's or the log's) makes the session ready, and a hook `TurnEnded`
//! that finds no open turn to end ends nothing (`prompted_since`).
use crate::chat::adapter::{AgentEvent, ApprovalCard, LogItem, Outcome, Part};
use crate::chat::claude::transcript::without_tag_escape;
use crate::chat::files::{self, FileRef};
use atem_client::commands::{check_chat_text, is_chat_command};
use atem_client::identity::is_blank_like;
use atem_client::session::framing::is_format;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

/// History kept per session (oldest evicted first; the newest always stays).
pub const MAX_HISTORY_MESSAGES: usize = 500;
pub const MAX_HISTORY_BYTES: usize = 8 * 1024 * 1024;
const MAX_REQUESTS: usize = 1000;
const MAX_MESSAGE_BYTES: usize = 131_072;
/// What every part costs besides its strings (`ChatMessage::bytes`): at
/// least its JSON skeleton (`{"id":"","kind":"tool","name":"","summary":""}`
/// is 47 bytes). It bounds a message's part count: at most
/// `MAX_PARTS` = 131 072 / 64 = 2048 parts fit `MAX_MESSAGE_BYTES`.
const PART_OVERHEAD: usize = 64;
/// An approval card part's skeleton (its fields and up to 8 rules' keys).
const CARD_OVERHEAD: usize = 1024;
/// Parts per message (see `PART_OVERHEAD`); the last one is the marker.
pub const MAX_PARTS: usize = MAX_MESSAGE_BYTES / PART_OVERHEAD;
const MAX_PROMPT_BYTES: usize = 32_768;
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
const TRUNCATED: &str = "… (truncated)";
/// Why nothing can be sent before the agent said anything.
pub const NOT_READY: &str = "chat is not ready yet";
/// The detail of a permission wait.
const WAITING_DETAIL: &str = "approve in the terminal";
/// Starts the id of the message of a command from the chat, which also stands
/// for its turn: a `/` command has none, and a `!` command's gets the agent's
/// name once that is known.
pub(crate) const COMMAND_ID: &str = "command-";
/// Reserved part id; adapters never produce ids with this prefix.
pub(crate) const TRUNCATED_ID: &str = "atem:truncated";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ready,
    Working,
    Waiting,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub state: State,
    pub since_ms: i64,
    pub detail: Option<String>,
    /// A menu that a command from the chat opened takes the agent's keys
    /// (`runtime::worker_command`), whatever the state.
    pub menu: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Assistant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Local,
    Remote,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub message_id: String,
    pub role: Role,
    pub origin: Option<Origin>,
    pub turn_id: String,
    pub request_id: Option<String>,
    pub created_at_ms: i64,
    pub parts: Vec<Part>,
    /// The agent's word for an error that ended its turn (Claude Code's
    /// `isApiErrorMessage`), not its answer (`history::turn_answer`). Host
    /// only: chat-v1 doesn't carry it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub error: bool,
    /// The user message of a task's prompt: its task (`chat.task_turns`,
    /// designs/task-results.md §3.1). Set by the session host only (the
    /// worker's own history never carries it), so the worker protocol
    /// is unchanged: absent when none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<TaskMark>,
    /// The files a user message named, taken off its text (`chat::files`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<FileRef>,
    /// A command of the agent's own sent from the chat (`LogItem::Command`),
    /// no turn's message: its `turn_id` names none. Or a `!` command, from the
    /// chat too or read (`LogItem::Shell`), which begins a turn.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub command: bool,
}

/// What marks a task turn's user message (designs/task-results.md §3.1):
/// the task's id and the sender's own text, without Atem's framing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskMark {
    pub task_id: String,
    /// The task's prompt as stored, redacted as chat-v1 redacts; none when
    /// it is blank or no longer kept (its payloads dropped).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
}

impl TaskMark {
    /// The mark of the task `task_id` whose stored prompt is `prompt`:
    /// redacted, none when blank, cut to 32 KiB at a character boundary (a
    /// task's prompt is within it; the cut bounds what redaction adds).
    pub fn of(task_id: &str, prompt: &str) -> Self {
        let prompt = (!prompt.trim().is_empty()).then(|| {
            let mut text = redact(prompt);
            let cut = truncate_at(&text, MAX_PROMPT_BYTES).len();
            text.truncate(cut);
            text
        });
        Self {
            task_id: task_id.to_string(),
            prompt,
        }
    }

    /// What the mark adds to its message's size: its strings and one
    /// part's overhead (designs/task-results.md §3.5).
    fn bytes(&self) -> usize {
        PART_OVERHEAD + self.task_id.len() + self.prompt.as_ref().map_or(0, String::len)
    }
}

impl ChatMessage {
    /// A message's size as history counts it (retention, and r8 §B's
    /// `content_bytes`): every string it carries (its ids, each part's id
    /// and text, a task mark's id and prompt, its files' names) plus a fixed
    /// overhead per part, per file and for a task mark. Messages stay within `MAX_MESSAGE_BYTES`
    /// (plus the final marker part and a task mark's at most 32 KiB): JSON
    /// escapes a byte to at most 6, so with ids under 1 KiB a message
    /// serializes to under 6 × 164 KiB + its envelope, below 1 MiB however
    /// escaped.
    pub fn bytes(&self) -> usize {
        id_bytes(&self.message_id, &self.turn_id, self.request_id.as_deref())
            + self.parts.iter().map(part_bytes).sum::<usize>()
            + self.task.as_ref().map_or(0, TaskMark::bytes)
            + files_bytes(&self.files)
    }
}

fn id_bytes(message_id: &str, turn_id: &str, request_id: Option<&str>) -> usize {
    message_id.len() + turn_id.len() + request_id.map_or(0, str::len)
}

fn files_bytes(files: &[FileRef]) -> usize {
    files.iter().map(|f| PART_OVERHEAD + f.bytes()).sum()
}

fn part_bytes(part: &Part) -> usize {
    part.id().len()
        + match part {
            Part::Text { markdown, .. } => PART_OVERHEAD + markdown.len(),
            Part::Tool { name, summary, .. } => PART_OVERHEAD + name.len() + summary.len(),
            Part::Output { text, .. } => PART_OVERHEAD + text.len(),
            Part::Approval(card) => CARD_OVERHEAD + card.bytes(),
        }
}

/// A gap inside the retained timeline (r8 §C): items the worker's backlog
/// dropped that a reload of its history could not restore. Named by its
/// retained neighbours: `before` is `None` at the live edge until the next
/// message; `count` when known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hole {
    pub after: String,
    pub before: Option<String>,
    pub count: Option<u64>,
}

/// The history's coverage as a `coverage` event reports it (r8 §C).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageState {
    pub oldest_retained: Option<String>,
    pub truncated: bool,
    pub holes: Vec<Hole>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    Message(ChatMessage),
    /// A message a history reload recovered (r8 §C), sent as
    /// `message{history: true, after_message_id}`: `after` is the retained
    /// message it follows (`None`: it is the oldest).
    Recovered {
        message: ChatMessage,
        after: Option<String>,
    },
    /// What stayed missing after a reload (r8 §C `coverage` event).
    Coverage(CoverageState),
    Status(Status),
    Accepted {
        request_id: String,
    },
    Complete {
        turn_id: String,
        request_id: Option<String>,
        outcome: Outcome,
    },
    Error {
        text: String,
        request_id: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RequestState {
    Pending,
    Accepted,
    Completed { turn_id: String, outcome: Outcome },
    Failed(String),
}

#[derive(Debug)]
struct Pending {
    request_id: String,
    text: String,
    pasted_at: Option<Instant>,
    hook_seen: bool,
    log_seen: bool,
    /// The turn the agent named for the prompt (hook) and the turn of its
    /// log entry: both halves must agree when both are known.
    hook_turn: Option<String>,
    log_turn: Option<String>,
    /// When the paste was sent (unix ms). Only a hook and a log entry from
    /// after it can be this prompt's (a local prompt with the same text
    /// typed just before is not), and only the first of each: once one
    /// from after the paste was another prompt, nothing later pairs.
    pasted_ms: Option<i64>,
    hook_closed: bool,
    log_closed: bool,
}

impl Pending {
    /// A record made at `at_ms` (unix ms) can be this prompt's: not before
    /// the paste. A whole second (a filesystem or a log keeping seconds
    /// only) counts up to its end.
    fn after_paste(&self, at_ms: i64) -> bool {
        let at = if at_ms % 1000 == 0 {
            at_ms + 999
        } else {
            at_ms
        };
        self.pasted_ms.is_none_or(|pasted| at >= pasted)
    }
}

/// A chat session's state, for a broker that connects to a running agent's
/// worker (the worker's session is the authoritative one): status, the
/// input mark, the current and last completed turn, a turn end whose hook is
/// owed, the prompts waiting to be paired (hooks and an entry, by digest),
/// and the newest history. Prompt acceptance in flight is not carried (it
/// belongs to the broker that submitted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatSnapshot {
    pub started: bool,
    pub exited: bool,
    pub state: State,
    pub since_ms: i64,
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub menu: bool,
    pub input_mark: u64,
    pub current_turn: Option<String>,
    pub last_completed: Option<String>,
    /// How `last_completed` ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<Outcome>,
    pub history: Vec<ChatMessage>,
    /// Something of this process's history was evicted (r8 §C).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// The turn of the newest evicted message (its retained rest is
    /// partial).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_evicted_turn: Option<String>,
    /// A permission wait that outlasts the turn's end holds (Codex).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub wait_held: bool,
    /// The turn ended while it held.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held_past_turn: bool,
    /// A turn the log ended whose turn-end hook isn't read yet (Claude's
    /// `Stop`): a hook turn end in the same second as the current turn's
    /// start (a filesystem keeping whole seconds) is that earlier turn's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_end_owed: Option<String>,
    /// Prompt hooks whose transcript entries aren't read yet, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting_prompts: Vec<PromptMark>,
    /// A transcript entry no waiting hook paired with: its hook may be read
    /// a pass after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_ahead: Option<PromptMark>,
    /// Waiting hooks the bound dropped whose entries may still come.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub prompts_dropped: usize,
    /// When the hook of the current turn's prompt was recorded (unix ms),
    /// when its entry paired with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_hook_at: Option<i64>,
    /// Messages written while the agent worked whose records aren't read yet (`DeliveredMark`), oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered: Vec<DeliveredMark>,
    /// A turn ended while a mid-turn message the agent took (its hook read) had
    /// no record yet: the session stays working for its turn.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub delivery_hold: bool,
    /// Commands from the chat whose turn, if they start one, isn't read yet.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub commands: Vec<DeliveredMark>,
    /// Text came back into the agent's input (`ChatSession::put_back`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub put_back: bool,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// A history version no session of this process has had.
fn next_version() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

pub struct ChatSession {
    generation: String,
    status: Status,
    started: bool,
    exited: bool,
    history: VecDeque<ChatMessage>,
    /// Sum of `ChatMessage::bytes` over `history`.
    history_bytes: usize,
    /// Changes with every change of `history` (`history_version`).
    version: u64,
    /// The position of `history[0]`: positions grow by one per message and
    /// stay with it until it is evicted (a reload numbers them anew).
    first_pos: u64,
    /// History reloads so far: a `next` token names the snapshot it
    /// continues (r8 §B).
    reloads: u64,
    /// Something was evicted (retention or an adoption cut, r8 §C).
    truncated: bool,
    last_evicted_turn: Option<String>,
    holes: Vec<Hole>,
    requests: HashMap<String, RequestState>,
    request_order: VecDeque<String>,
    /// The user message of each recorded request (r8 §D: a completed
    /// prompt's `result` names it even after retention evicted it).
    user_messages: HashMap<String, String>,
    pending: Option<Pending>,
    /// Last request whose delivery timed out: a later matching transcript entry
    /// proves it was delivered, so its turn may still complete with its requestId.
    expired: Option<(String, String)>,
    input_mark: u64,
    /// The running turn was stopped before its answer (`on_key`), and whether
    /// its prompt may still be back in the agent's input. Or a `!` command's
    /// text is (`LogItem::LeftInInput`).
    put_back: Option<bool>,
    /// What was typed is set aside (Send Anyway): the input is empty.
    aside: bool,
    /// Text was typed before the session started (`on_input`).
    typed_early: bool,
    current_turn: Option<(String, Option<String>)>,
    /// Remote prompts this runtime pasted that the agent took into the
    /// current turn after its own prompt (Claude takes queued input at a
    /// tool boundary, Codex steers it): they complete with that turn.
    riders: Vec<String>,
    last_completed: Option<String>,
    last_outcome: Option<Outcome>,
    /// A permission wait that outlasts the turn's end holds
    /// (`WaitingForPermission::outlasts_turn`, Codex): a turn end leaves
    /// the status waiting, and its `ToolFinished` makes it ready
    /// (`held_past_turn`) or working.
    wait_held: bool,
    /// The turn ended while `wait_held`.
    held_past_turn: bool,
    /// A turn the log ended (done) whose turn-end hook isn't read yet: a
    /// hook turn end from the same second as the current turn's start (a
    /// filesystem keeping whole seconds) is that turn's.
    hook_end_owed: Option<String>,
    /// Prompt hooks whose transcript entries aren't read yet, oldest
    /// first (at most `MAX_WAITING_PROMPTS`). The agent runs a prompt's
    /// hook just before it writes its entry, so a pass can read the hook
    /// and not yet the entry: no turn start is known, but the prompt went
    /// in. A turn end not surely after the newest makes nothing ready.
    waiting: VecDeque<PromptMark>,
    /// The newest transcript entry no waiting hook paired with: its hook
    /// may be read a pass after it (before its turn ends), and then waits
    /// for nothing.
    entry_ahead: Option<PromptMark>,
    /// Waiting hooks the bound dropped whose entries may still come (at
    /// most `MAX_WAITING_PROMPTS`): while any may, an entry never ends the
    /// newest hook's wait (it may be a dropped hook's).
    prompts_dropped: usize,
    /// When the hook of the current turn's prompt was recorded (its event
    /// file's time), when its entry paired with one: a turn ends after its
    /// prompt's hook, whatever time its entry carries.
    turn_hook_at: Option<i64>,
    /// Messages written while the agent worked (`submit_message`'s busy path, a worker's `delivered_write`) whose records aren't read yet,
    /// oldest first (at most `MAX_DELIVERED`).
    delivered: VecDeque<DeliveredMark>,
    /// A turn ended while a mid-turn message the agent took (its hook read) had
    /// no record yet (Claude: input queued during its text becomes the next
    /// turn's prompt at once): the session stays working, at most
    /// `DELIVERY_HOLD` (`tick`).
    delivery_hold: bool,
    /// When `tick` first saw `delivery_hold`.
    hold_seen: Option<Instant>,
    /// Commands from the chat (`LogItem::Command`), oldest first (at most
    /// `MAX_DELIVERED`): the turn one starts gets no second user message, nor
    /// does the record of a `!` command (`shell_mark`) until its turn ended.
    commands: VecDeque<DeliveredMark>,
}

/// Mid-turn messages kept for their records; the oldest go first. More than
/// the host lets wait: they may all go into one turn.
const MAX_DELIVERED: usize = 32;
/// How long a turn end may wait for a taken mid-turn message's record before
/// the session is ready anyway; and how long one whose hook never came is kept.
const DELIVERY_HOLD: Duration = Duration::from_secs(10);

/// A mid-turn message, a chat message written while the agent worked, until the agent records it: its hook (the agent took it) and its entry
/// (in the running turn, or a turn of its own) pair with it by text and
/// time, never by order, so its message shows as the user's (`remote`,
/// with the request) wherever the agent put it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveredMark {
    /// The mid-turn message's request (the broker's; a worker knows none).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
    /// SHA-256 (hex) of the text, normalized as `same_prompt` compares.
    pub prompt: String,
    /// When it was written (unix ms; 0 until known): no record from before
    /// is its.
    pub at_ms: i64,
    /// When its prompt hook was recorded: the agent took it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hook_ms: Option<i64>,
    /// When it was written (this process's clock), for `DELIVERY_HOLD`.
    #[serde(skip)]
    pub written: Option<Instant>,
    /// Its text, for an entry that folds several (kept in this process
    /// only: a snapshot carries the digest).
    #[serde(skip)]
    pub text: String,
}

impl DeliveredMark {
    fn new(request_id: Option<String>, text: &str) -> Self {
        Self {
            request_id,
            prompt: PromptMark::new(text, 0, None).prompt,
            at_ms: 0,
            hook_ms: None,
            written: None,
            text: text.to_string(),
        }
    }

    /// A record of `text` made at `at_ms` (unix ms) can be this one's: the
    /// same prompt, not before the write (a whole second counts to its
    /// end).
    fn pairs(&self, text: &str, at_ms: Option<i64>) -> bool {
        self.prompt == PromptMark::new(text, 0, None).prompt
            && at_ms.is_none_or(|t| self.after_write(t))
    }

    /// A record made at `at_ms` isn't from before the write (a whole second
    /// counts to its end).
    fn after_write(&self, at_ms: i64) -> bool {
        let at = if at_ms % 1000 == 0 {
            at_ms + 999
        } else {
            at_ms
        };
        self.at_ms == 0 || at >= self.at_ms
    }

    /// A transcript entry of `text` made at `at_ms` is this one's: as
    /// `pairs`, and never by its text alone (an entry whose time is unknown,
    /// 0, may be anything typed before the write).
    fn pairs_entry(&self, text: &str, at_ms: i64) -> bool {
        at_ms > 0 && self.pairs(text, Some(at_ms))
    }
}

/// What `submit_message` decided for a chat message: the text to paste as a
/// prompt (`Turn`: the agent was ready, and it is accepted when the
/// agent records it), or to write into the busy agent's input (`Busy`: its
/// receipt completes once written).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Submitted {
    Turn(String),
    Busy(String),
}

/// What `ChatSession::admit` checks a text as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sent {
    Prompt,
    Message,
    Command,
    /// A `!` command.
    Shell,
}

/// Prompt hooks kept waiting for their entries; the oldest go first. In
/// practice one or two wait at a time (prompts queued in the terminal).
const MAX_WAITING_PROMPTS: usize = 8;

/// A prompt as the agent recorded it: by its hook, or by its transcript
/// entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PromptMark {
    /// When it was recorded (unix ms): a hook's event file time, an
    /// entry's log time (0 when unknown).
    pub at_ms: i64,
    /// Its turn: an entry's, or the one a hook names (Codex's do).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_id: Option<String>,
    /// SHA-256 (hex) of the prompt, normalized as `same_prompt` compares.
    pub prompt: String,
}

impl PromptMark {
    fn new(text: &str, at_ms: i64, turn_id: Option<String>) -> Self {
        use sha2::{Digest, Sha256};
        Self {
            at_ms,
            turn_id,
            prompt: format!("{:x}", Sha256::digest(squash(text).as_bytes())),
        }
    }

    /// The hook `self` and the transcript `entry` are one prompt's: of the
    /// turn the hook names (Codex), else (Claude's hooks name none) the
    /// same prompt. Never the times: an agent may stamp an entry when its
    /// prompt was submitted, before its hook ran.
    fn pairs(&self, entry: &PromptMark) -> bool {
        match (&self.turn_id, &entry.turn_id) {
            (Some(hook), Some(turn)) => hook == turn,
            _ => self.prompt == entry.prompt,
        }
    }
}

/// A recorded time (unix ms) as the span it may stand for: one with no
/// sub-second part (a filesystem or a log keeping whole seconds) is
/// anywhere in its second. The event reader counts an event file's whole
/// second to its end (`…999`); a log's whole second reads `…000`.
#[derive(Debug, Clone, Copy)]
enum Recorded {
    Event(i64),
    Log(i64),
}

impl Recorded {
    fn earliest(self) -> i64 {
        match self {
            Recorded::Event(t) if t % 1000 == 999 => t - 999,
            Recorded::Event(t) | Recorded::Log(t) => t,
        }
    }

    fn latest(self) -> i64 {
        match self {
            Recorded::Log(t) if t % 1000 == 0 => t + 999,
            Recorded::Event(t) | Recorded::Log(t) => t,
        }
    }

    /// Surely before `other`.
    fn before(self, other: Recorded) -> bool {
        self.latest() < other.earliest()
    }

    /// Surely after `other`.
    fn after(self, other: Recorded) -> bool {
        self.earliest() > other.latest()
    }
}

/// Redact credential values (names are kept). See `memory::secrets::redact_secrets`.
pub fn redact(text: &str) -> String {
    crate::memory::secrets::redact_secrets(text)
}

/// The refusal of a command of the agent's in another agent's message, a
/// task or host work.
const NO_COMMANDS: &str = "commands and shell mode are not available from chat";

/// Size and character rules for a prompt's own text, which may be blank
/// beside files; the error text is shown to the user.
pub fn clean_prompt(text: &str, beside_files: bool) -> Result<&str, &'static str> {
    if is_command(text) {
        return Err(NO_COMMANDS);
    }
    clean_text(text, beside_files)
}

/// A prompt whose first character that isn't blank is `/`: a command of the
/// agent's own, which only a device may send (designs/agent-chat-api.md §3.7).
pub fn is_command(text: &str) -> bool {
    text.trim_start_matches(is_blank_like).starts_with('/')
}

/// `clean_prompt`'s rules for a command, which is one line: as it is typed.
pub fn clean_command(text: &str) -> Result<&str, &'static str> {
    let text = clean_text(text, false)?.trim_start_matches(is_blank_like);
    // At the end a variation selector belongs to the character before it.
    let text = text.trim_end_matches(|c: char| c.is_whitespace() || is_format(c));
    if text.contains('\n') {
        return Err("a command is one line");
    }
    Ok(text)
}

fn clean_text(text: &str, beside_files: bool) -> Result<&str, &'static str> {
    if text.len() > MAX_PROMPT_BYTES {
        return Err("prompt too long (max 32768 bytes)");
    }
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err("prompt contains control characters");
    }
    if text.trim().is_empty() && !beside_files {
        return Err("prompt is empty");
    }
    // Shell mode runs the command without a permission prompt.
    if is_chat_command(text) {
        return Err("shell commands (!) are not available from the chat");
    }
    Ok(text)
}

/// Whether `bytes`, one terminal input, type text: not arrows and other keys
/// sent as an escape sequence, a control key, a digit or a space.
pub fn types_text(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"\x1b") {
        return bytes.starts_with(b"\x1b[200~");
    }
    bytes
        .iter()
        .any(|b| !b.is_ascii_control() && !b.is_ascii_digit() && *b != b' ')
}

/// The prompt as sent and as the agent recorded it: equal once trimmed,
/// or equal but for the length and kind of whitespace runs (an agent may
/// store a pasted prompt as several text blocks, which the adapter joins
/// with newlines).
fn same_prompt(a: &str, b: &str) -> bool {
    a.trim() == b.trim() || squash(a) == squash(b)
}

/// Waiting prompt hooks as carried (a snapshot), with the count of those
/// dropped, bound as when they wait live: the newest
/// `MAX_WAITING_PROMPTS`, the oldest dropped first (and counted).
fn bounded(prompts: Vec<PromptMark>, dropped: usize) -> (VecDeque<PromptMark>, usize) {
    let mut waiting = VecDeque::from(prompts);
    let mut dropped = dropped;
    while waiting.len() > MAX_WAITING_PROMPTS {
        waiting.pop_front();
        dropped += 1;
    }
    (waiting, dropped.min(MAX_WAITING_PROMPTS))
}

/// `text`'s words, one space between them, without the backslash Claude puts
/// in a paste tag: what `same_prompt` compares (trimmed equality implies it).
fn squash(text: &str) -> String {
    let text = without_tag_escape(text);
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn truncate_at(text: &str, max: usize) -> &str {
    if text.len() <= max {
        return text;
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn redact_part(part: Part) -> Part {
    match part {
        Part::Text { id, markdown } => Part::Text {
            id,
            markdown: redact(&markdown),
        },
        // Redacted when it was read, field by field.
        Part::Tool { ref name, .. } if crate::chat::approvals::is_mcp(name) => part,
        Part::Tool { id, name, summary } => Part::Tool {
            id,
            name: redact(&name),
            summary: redact(&summary),
        },
        // Redacted when it was read, and before the approval opened.
        Part::Output { .. } | Part::Approval(_) => part,
    }
}

/// A user message: its files taken off its text, redacted, capped at
/// 131 072 bytes (then a marker part). One of files alone has no parts.
fn user_message(
    id: String,
    turn_id: String,
    text: &str,
    request_id: Option<String>,
    created_at_ms: i64,
) -> ChatMessage {
    let (own, files) = files::split(text);
    let mut text = redact(&own);
    // The worker's blank after a `\` at the end.
    if text.ends_with("\\ ") {
        text.pop();
    }
    // The text's room: the bound less the ids, the files and the part's own
    // cost.
    let room = MAX_MESSAGE_BYTES.saturating_sub(
        id_bytes(&id, &turn_id, request_id.as_deref())
            + files_bytes(&files)
            + "text".len()
            + PART_OVERHEAD,
    );
    let cut = truncate_at(&text, room).len();
    let was_cut = cut < text.len();
    text.truncate(cut);
    let mut parts = Vec::new();
    if !text.is_empty() || files.is_empty() {
        parts.push(Part::Text {
            id: "text".into(),
            markdown: text,
        });
    }
    if was_cut {
        parts.push(truncated_marker());
    }
    ChatMessage {
        message_id: id,
        role: Role::User,
        origin: Some(if request_id.is_some() {
            Origin::Remote
        } else {
            Origin::Local
        }),
        turn_id,
        request_id,
        created_at_ms,
        parts,
        task: None,
        files,
        error: false,
        command: false,
    }
}

/// The message of the `!` command `text`.
fn shell_message(id: String, turn_id: String, text: &str, created_at_ms: i64) -> ChatMessage {
    ChatMessage {
        command: true,
        ..user_message(id, turn_id, text, None, created_at_ms)
    }
}

/// What a `!` command and its record share: an agent may leave out the blanks
/// after the `!`.
fn shell_mark(text: &str) -> String {
    format!("! {}", text.strip_prefix('!').unwrap_or(text))
}

/// The text a part's size counts beyond its fixed cost.
fn text_len(part: &Part) -> usize {
    match part {
        Part::Text { markdown, .. } => markdown.len(),
        _ => 0,
    }
}

fn truncated_marker() -> Part {
    Part::Text {
        id: TRUNCATED_ID.into(),
        markdown: TRUNCATED.into(),
    }
}

impl ChatSession {
    pub fn new(generation: String, now_ms: i64) -> Self {
        Self {
            generation,
            status: Status {
                state: State::Unknown,
                since_ms: now_ms,
                detail: None,
                menu: false,
            },
            started: false,
            exited: false,
            history: VecDeque::new(),
            history_bytes: 0,
            version: next_version(),
            first_pos: 0,
            reloads: 0,
            truncated: false,
            last_evicted_turn: None,
            holes: Vec::new(),
            requests: HashMap::new(),
            request_order: VecDeque::new(),
            user_messages: HashMap::new(),
            pending: None,
            expired: None,
            input_mark: 0,
            put_back: None,
            aside: false,
            typed_early: false,
            current_turn: None,
            riders: Vec::new(),
            last_completed: None,
            last_outcome: None,
            wait_held: false,
            held_past_turn: false,
            hook_end_owed: None,
            waiting: VecDeque::new(),
            entry_ahead: None,
            prompts_dropped: 0,
            turn_hook_at: None,
            delivered: VecDeque::new(),
            delivery_hold: false,
            hold_seen: None,
            commands: VecDeque::new(),
        }
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    /// The retained history's version: a value it never had before (in
    /// this process, any session's) whenever a message is added, grows,
    /// changes (an approval card's state), goes or is replaced, so a reader
    /// knows its own copy of something drawn from it is current.
    pub fn history_version(&self) -> u64 {
        self.version
    }

    /// The provider turn the session is in, if any.
    pub fn current_turn_id(&self) -> Option<&str> {
        self.current_turn.as_ref().map(|(id, _)| id.as_str())
    }

    /// The turn that ended last (done or interrupted).
    pub fn last_completed_turn(&self) -> Option<&str> {
        self.last_completed.as_deref()
    }

    /// How `last_completed_turn` ended, when known.
    pub fn last_outcome(&self) -> Option<Outcome> {
        self.last_outcome
    }

    /// The turn the remote prompt `request_id` began and its user message
    /// (ids), as the retained history shows them.
    pub fn prompt_turn(&self, request_id: &str) -> Option<(&str, &str)> {
        self.history
            .iter()
            .rev()
            .find(|m| m.role == Role::User && m.request_id.as_deref() == Some(request_id))
            .map(|m| (m.turn_id.as_str(), m.message_id.as_str()))
    }

    /// After a broker restart: the current turn `turn_id`, still running,
    /// is the one the remote prompt `request_id` began, with the user
    /// message `user_message_id` (host-work's attempt, its turn journaled
    /// at the acceptance, session-v1 R9.14 items 5, 6). A worker's chat
    /// never names the requests a broker submitted, so the restored session
    /// doesn't know it: from now on `current_request_id` names it, and the
    /// turn's end completes it with that user message. False, nothing
    /// changed, unless `turn_id` is the current turn and hasn't ended.
    pub fn rebind_turn(&mut self, turn_id: &str, request_id: &str, user_message_id: &str) -> bool {
        let ended = self.last_completed.as_deref() == Some(turn_id);
        match &mut self.current_turn {
            Some((turn, request)) if turn == turn_id && !ended => {
                *request = Some(request_id.to_string());
            }
            _ => return false,
        }
        self.record(request_id, RequestState::Accepted);
        self.user_messages
            .insert(request_id.to_string(), user_message_id.to_string());
        true
    }

    /// The request id of the remote prompt that began the current turn
    /// (none for one typed in the terminal).
    pub fn current_request_id(&self) -> Option<&str> {
        self.current_turn
            .as_ref()
            .and_then(|(_, request)| request.as_deref())
    }

    /// This session's state with at most `max_messages` / `max_bytes` of
    /// its newest history.
    pub fn snapshot(&self, max_messages: usize, max_bytes: usize) -> ChatSnapshot {
        ChatSnapshot {
            started: self.started,
            exited: self.exited,
            state: self.status.state,
            since_ms: self.status.since_ms,
            detail: self.status.detail.clone(),
            menu: self.status.menu,
            input_mark: self.input_mark,
            current_turn: self.current_turn.as_ref().map(|(t, _)| t.clone()),
            last_completed: self.last_completed.clone(),
            last_outcome: self.last_outcome,
            history: self.history(None, max_messages, max_bytes),
            truncated: self.truncated,
            last_evicted_turn: self.last_evicted_turn.clone(),
            wait_held: self.wait_held,
            held_past_turn: self.held_past_turn,
            hook_end_owed: self.hook_end_owed.clone(),
            waiting_prompts: self.waiting.iter().cloned().collect(),
            entry_ahead: self.entry_ahead.clone(),
            prompts_dropped: self.prompts_dropped,
            turn_hook_at: self.turn_hook_at,
            delivered: self.delivered.iter().cloned().collect(),
            delivery_hold: self.delivery_hold,
            commands: self.commands.iter().cloned().collect(),
            put_back: self.put_back == Some(true),
        }
    }

    /// A session continuing from `snapshot` under `generation`.
    pub fn restore(generation: String, snapshot: ChatSnapshot) -> Self {
        let mut session = Self::new(generation, snapshot.since_ms);
        session.started = snapshot.started;
        session.exited = snapshot.exited;
        session.status = Status {
            state: snapshot.state,
            since_ms: snapshot.since_ms,
            detail: snapshot.detail,
            menu: snapshot.menu,
        };
        session.input_mark = snapshot.input_mark;
        session.current_turn = snapshot.current_turn.map(|t| (t, None));
        session.last_completed = snapshot.last_completed;
        session.last_outcome = snapshot.last_outcome;
        session.wait_held = snapshot.wait_held;
        session.held_past_turn = snapshot.held_past_turn;
        session.hook_end_owed = snapshot.hook_end_owed;
        (session.waiting, session.prompts_dropped) =
            bounded(snapshot.waiting_prompts, snapshot.prompts_dropped);
        session.entry_ahead = snapshot.entry_ahead;
        session.turn_hook_at = snapshot.turn_hook_at;
        session.delivered = snapshot.delivered.into_iter().collect();
        session.delivery_hold = snapshot.delivery_hold;
        session.commands = snapshot.commands.into();
        session.put_back = snapshot.put_back.then_some(true);
        for message in snapshot.history {
            session.push_message(message);
        }
        // The request of a `!` command that runs, which the worker knows.
        session.name_shell_request();
        session.truncated |= snapshot.truncated;
        if snapshot.last_evicted_turn.is_some() {
            session.last_evicted_turn = snapshot.last_evicted_turn;
        }
        session
    }

    /// History older than what is retained was cut (the worker evicted
    /// it): shown as truncation (r8 §C). `last_evicted_turn` is the turn of
    /// the newest message cut, when known: what is retained of it is
    /// partial.
    pub fn mark_truncated(&mut self, last_evicted_turn: Option<&str>) {
        self.truncated = true;
        if let Some(turn) = last_evicted_turn {
            self.last_evicted_turn = Some(turn.to_string());
        }
    }

    /// The position of the oldest retained message (see `first_pos`).
    pub fn first_pos(&self) -> u64 {
        self.first_pos
    }

    /// How often the history was reloaded (the snapshot a `next` names).
    pub fn reloads(&self) -> u64 {
        self.reloads
    }

    /// Anything of this process's history was evicted.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// The turn of the newest evicted message.
    pub fn last_evicted_turn(&self) -> Option<&str> {
        self.last_evicted_turn.as_deref()
    }

    /// The holes inside the retained timeline, oldest first.
    pub fn holes(&self) -> &[Hole] {
        &self.holes
    }

    pub fn newest_retained(&self) -> Option<&str> {
        self.history.back().map(|m| m.message_id.as_str())
    }

    pub fn oldest_retained(&self) -> Option<&str> {
        self.history.front().map(|m| m.message_id.as_str())
    }

    /// Truncation and holes as a `coverage` event reports them.
    pub fn coverage(&self) -> CoverageState {
        CoverageState {
            oldest_retained: self.oldest_retained().map(str::to_string),
            truncated: self.truncated,
            holes: self.holes.clone(),
        }
    }

    /// Records a hole (r8 §C) after the retained message `after`; one older
    /// than the retained history is truncation. Returns whether a hole was
    /// recorded.
    pub fn add_hole(
        &mut self,
        after: Option<&str>,
        before: Option<&str>,
        count: Option<u64>,
    ) -> bool {
        match after {
            Some(a) if self.history.iter().any(|m| m.message_id == a) => {
                self.holes.push(Hole {
                    after: a.to_string(),
                    before: before.map(str::to_string),
                    count,
                });
                true
            }
            _ => {
                self.truncated = true;
                false
            }
        }
    }

    /// Evicts the `n` oldest messages (retention; the newest stays).
    #[cfg(test)]
    pub fn evict(&mut self, n: usize) {
        for _ in 0..n {
            if self.history.len() <= 1 {
                break;
            }
            self.evict_oldest();
        }
    }

    fn evict_oldest(&mut self) {
        let Some(old) = self.history.pop_front() else {
            return;
        };
        self.history_bytes -= old.bytes();
        self.version = next_version();
        self.first_pos += 1;
        self.truncated = true;
        // A hole after an evicted message is older than what is retained:
        // truncation now.
        self.holes.retain(|h| h.after != old.message_id);
        if !old.turn_id.starts_with(COMMAND_ID) {
            self.last_evicted_turn = Some(old.turn_id);
        }
    }

    /// A message produced as it is (new, or a whole replacement of the
    /// retained one with its id), as the fixtures' runtime feeds it.
    #[cfg(test)]
    pub fn put_message(&mut self, message: ChatMessage) {
        if let Some(m) = self
            .history
            .iter_mut()
            .find(|m| m.message_id == message.message_id)
        {
            let old = m.bytes();
            *m = message;
            let new = m.bytes();
            self.history_bytes = self.history_bytes - old + new;
            self.version = next_version();
            return;
        }
        self.push_message(message);
    }

    /// The worker's whole history replaces this one after its backlog
    /// dropped items (r8 §C). This history's approval cards win over the
    /// worker's copies of them (an update may have crossed the request),
    /// and its task marks stay on the messages it retains.
    /// Returns what the reload recovered, in timeline order: each message
    /// that is new or changed here, with the retained message it follows.
    /// Positions are numbered anew, so every `next` token goes stale.
    pub fn reload(&mut self, history: Vec<ChatMessage>) -> Vec<(ChatMessage, Option<String>)> {
        let old: HashMap<String, ChatMessage> = self
            .history
            .iter()
            .map(|m| (m.message_id.clone(), m.clone()))
            .collect();
        let cards: Vec<ChatMessage> = old
            .values()
            .filter(|m| m.message_id.starts_with("approval-"))
            .cloned()
            .collect();
        self.replace_history(history);
        for card in cards {
            if self.retains(&card.message_id) {
                self.put_card(card);
            }
        }
        // So do its task marks, which the worker's history never carries
        // (designs/task-results.md §3.2).
        for m in old.values() {
            if let Some(mark) = &m.task
                && self.task_mark(&m.message_id).is_none()
            {
                self.mark_task(&m.message_id, mark.clone());
            }
        }
        let mut recovered = Vec::new();
        let mut prev: Option<String> = None;
        for m in &self.history {
            if m.role == Role::User
                && let Some(r) = &m.request_id
                && self.requests.contains_key(r)
            {
                self.user_messages.insert(r.clone(), m.message_id.clone());
            }
            if old.get(&m.message_id) != Some(m) {
                recovered.push((m.clone(), prev.clone()));
            }
            prev = Some(m.message_id.clone());
        }
        recovered
    }

    pub fn status(&self) -> &Status {
        &self.status
    }

    /// The retained history, oldest first.
    pub fn retained(&self) -> impl Iterator<Item = &ChatMessage> {
        self.history.iter()
    }

    /// The user message that carried `request_id` (a remote prompt's): the
    /// retained one, newest first, else the one recorded when it arrived
    /// (it may have been evicted since).
    pub fn user_message_of(&self, request_id: &str) -> Option<&str> {
        self.history
            .iter()
            .rev()
            .find(|m| m.role == Role::User && m.request_id.as_deref() == Some(request_id))
            .map(|m| m.message_id.as_str())
            .or_else(|| self.user_messages.get(request_id).map(String::as_str))
    }

    /// `message_id` is still in the retained history.
    pub fn retains(&self, message_id: &str) -> bool {
        self.history.iter().any(|m| m.message_id == message_id)
    }

    /// The retained user message `message_id` is a task's prompt: it
    /// carries `mark` from now on (designs/task-results.md §3.1, §3.2),
    /// counted in its size and in the history's (§3.5; retention trims the
    /// oldest messages if it grew past the bounds). True when it changed;
    /// false, nothing changed, for a message not retained, an assistant
    /// message, or one that carries `mark` already.
    pub fn mark_task(&mut self, message_id: &str, mark: TaskMark) -> bool {
        let Some(m) = self
            .history
            .iter_mut()
            .find(|m| m.role == Role::User && m.message_id == message_id)
        else {
            return false;
        };
        if m.task.as_ref() == Some(&mark) {
            return false;
        }
        let old = m.bytes();
        m.task = Some(mark);
        let new = m.bytes();
        self.history_bytes = self.history_bytes - old + new;
        self.version = next_version();
        self.trim_history();
        true
    }

    /// The task mark of the retained message `message_id`, if any.
    pub fn task_mark(&self, message_id: &str) -> Option<&TaskMark> {
        self.history
            .iter()
            .rev()
            .find(|m| m.message_id == message_id)
            .and_then(|m| m.task.as_ref())
    }

    /// Catches up with the worker's `snapshot` state (its history replaced
    /// this one's after items were dropped on the way): the turn the worker
    /// saw end completes here too (with its outcome), and status, the
    /// current turn, the input mark, the owed turn end and the prompts
    /// waiting to be paired follow the worker's (this session's own hooks
    /// may wait for entries dropped on the way).
    pub fn catch_up(&mut self, snapshot: &ChatSnapshot) -> Vec<Out> {
        let mut out = Vec::new();
        if self.exited {
            return out;
        }
        self.started |= snapshot.started;
        // The turn of a `!` command that runs may have got its name meanwhile.
        if let Some(open) = self.open_turn()
            && let Some(at) = self.shell_at(&open, &open)
            && let Some((turn, _)) = &mut self.current_turn
        {
            *turn = self.history[at].turn_id.clone();
        }
        let mut done = (snapshot.last_completed.clone())
            .filter(|done| self.last_completed.as_ref() != Some(done));
        let outcome = snapshot.last_outcome.unwrap_or(Outcome::Done);
        // This session's turn ended before the worker's current one began.
        if let Some(turn) = done.take_if(|done| self.current_turn_id() == Some(done)) {
            self.complete(turn, outcome, &mut out);
        }
        if let Some(turn) = &snapshot.current_turn
            && self.current_turn_id() != Some(turn)
        {
            self.begin_turn(turn.clone(), None, &mut out);
        }
        if let Some(turn) = done {
            self.complete(turn, outcome, &mut out);
        }
        self.input_mark = snapshot.input_mark;
        self.wait_held = snapshot.wait_held;
        self.held_past_turn = snapshot.held_past_turn;
        self.hook_end_owed = snapshot.hook_end_owed.clone();
        (self.waiting, self.prompts_dropped) =
            bounded(snapshot.waiting_prompts.clone(), snapshot.prompts_dropped);
        self.entry_ahead = snapshot.entry_ahead.clone();
        self.turn_hook_at = snapshot.turn_hook_at;
        self.commands = snapshot.commands.clone().into();
        self.put_back = snapshot.put_back.then_some(true);
        self.name_shell_request();
        out.extend(self.set_menu(snapshot.menu));
        self.set_status(
            snapshot.state,
            snapshot.detail.as_deref(),
            snapshot.since_ms,
            &mut out,
        );
        // The worker's own time for it, also when the state is the same.
        self.status.since_ms = snapshot.since_ms;
        out
    }

    /// The whole retained history replaced by `history` (the worker's, after
    /// its backlog dropped items); status, turns and requests stay.
    pub fn replace_history(&mut self, history: Vec<ChatMessage>) {
        self.history.clear();
        self.history_bytes = 0;
        self.version = next_version();
        self.first_pos = 0;
        self.reloads += 1;
        let holes = std::mem::take(&mut self.holes);
        for message in history {
            self.push_message(message);
        }
        let retained = |id: &str| self.history.iter().any(|m| m.message_id == id);
        self.holes = holes.into_iter().filter(|h| retained(&h.after)).collect();
    }

    /// An approval card message the broker made (`approval_card`), kept in
    /// this (the worker's) history so a later broker gets it with the
    /// snapshot: replaces the message with its id, or is appended. Anything
    /// but one assistant message with exactly one approval part is ignored.
    pub fn put_card(&mut self, message: ChatMessage) -> bool {
        let card = message.role == Role::Assistant
            && message.message_id.starts_with("approval-")
            && matches!(message.parts.as_slice(), [Part::Approval(_)]);
        if !card {
            return false;
        }
        if let Some(m) = self
            .history
            .iter_mut()
            .find(|m| m.message_id == message.message_id)
        {
            let old = m.bytes();
            *m = message;
            let new = m.bytes();
            self.history_bytes = self.history_bytes - old + new;
            self.version = next_version();
            return true;
        }
        self.push_message(message);
        true
    }

    /// Every card still `pending`, but those of the approvals `waiting`,
    /// becomes `closed` with `note` (it ended while no broker ran): the changed
    /// messages.
    pub fn close_pending_cards(&mut self, waiting: &[String], note: &str) -> Vec<ChatMessage> {
        let mut changed = Vec::new();
        for m in self.history.iter_mut() {
            let old = m.bytes();
            let mut touched = false;
            for part in m.parts.iter_mut() {
                if let Part::Approval(card) = part
                    && card.state == crate::chat::adapter::ApprovalCardState::Pending
                    && !waiting.contains(&card.approval_id)
                {
                    card.state = crate::chat::adapter::ApprovalCardState::Closed;
                    card.note = Some(note.to_string());
                    touched = true;
                }
            }
            if touched {
                let new = m.bytes();
                self.history_bytes = self.history_bytes - old + new;
                self.version = next_version();
                changed.push(m.clone());
            }
        }
        changed
    }

    pub fn heartbeat(&self) -> Out {
        Out::Status(self.status.clone())
    }

    fn set_status(&mut self, state: State, detail: Option<&str>, now_ms: i64, out: &mut Vec<Out>) {
        let detail = detail.map(str::to_string);
        if self.status.state == state && self.status.detail == detail {
            return;
        }
        self.status = Status {
            state,
            since_ms: now_ms,
            detail,
            menu: self.status.menu,
        };
        out.push(Out::Status(self.status.clone()));
    }

    /// Whether a menu is open (`Status::menu`), told at once when it changes.
    pub fn set_menu(&mut self, menu: bool) -> Option<Out> {
        if self.status.menu == menu {
            return None;
        }
        self.status.menu = menu;
        Some(self.heartbeat())
    }

    fn record(&mut self, request_id: &str, state: RequestState) {
        if self
            .requests
            .insert(request_id.to_string(), state)
            .is_none()
        {
            self.request_order.push_back(request_id.to_string());
            while self.request_order.len() > MAX_REQUESTS {
                if let Some(old) = self.request_order.pop_front() {
                    self.requests.remove(&old);
                    self.user_messages.remove(&old);
                }
            }
        }
    }

    fn live(&self) -> bool {
        self.started && !self.exited
    }

    pub fn on_event(&mut self, event: AgentEvent, now_ms: i64, input_count: u64) -> Vec<Out> {
        let mut out = Vec::new();
        if self.exited {
            return out;
        }
        match event {
            AgentEvent::SessionStarted {
                source, same_log, ..
            } => {
                // Compaction or a resume of the session being read (or another
                // start on that log mid-turn): the same conversation goes on, so
                // the turn, the pending prompt and the input mark stay. Startup,
                // /clear or another log start afresh.
                let in_turn = matches!(self.status.state, State::Working | State::Waiting)
                    || self.pending.is_some();
                let continues = match source.as_str() {
                    "startup" | "clear" => false,
                    "compact" | "resume" => true,
                    _ => in_turn,
                };
                if self.started && same_log && continues {
                    return out;
                }
                // The first startup hook can be observed after terminal
                // typing. It is no evidence that those bytes were submitted.
                if self.started {
                    self.took_input(input_count);
                }
                self.started = true;
                self.wait_held = false;
                self.held_past_turn = false;
                // Another conversation: nothing written before is its.
                self.delivered.clear();
                self.commands.clear();
                self.delivery_hold = false;
                self.hold_seen = None;
                // Nor does an end come for a turn left open.
                if let Some(turn) = self.open_turn() {
                    self.complete(turn, Outcome::Interrupted, &mut out);
                }
                self.set_status(State::Ready, None, now_ms, &mut out);
            }
            AgentEvent::PromptSubmitted {
                text,
                turn_id,
                at_ms,
            } => {
                // A new turn: a held wait goes on into it, and an Esc may put
                // its prompt back.
                self.held_past_turn = false;
                self.put_back.take_if(|there| !*there);
                let hook = at_ms.map(|at| PromptMark::new(&text, at, turn_id.clone()));
                // A mid-turn message's hook: the agent took the input written
                // while it worked (Claude fires it as it queues it, Codex as
                // it steers it into the turn). Its record may come much
                // later, or start the next turn: it waits as a delivered
                // mark, never as a prompt hook. Taken first unless it is the
                // pending prompt's text, so a mid-turn message's late hook never
                // closes that prompt's own pairing.
                let pending_text = self
                    .pending
                    .as_ref()
                    .is_some_and(|p| same_prompt(&p.text, &text));
                let mut delivered = !pending_text && self.delivered_hook(&text, at_ms, now_ms);
                let mut taken = delivered;
                // The first hook from after the paste whose turn isn't
                // known to be another decides.
                if !taken
                    && (pending_text || !self.commands.iter().any(|c| c.pairs(&text, at_ms)))
                    && let Some(p) = &mut self.pending
                    && !p.hook_seen
                    && !p.hook_closed
                    && at_ms.is_none_or(|at| p.after_paste(at))
                    && match (&p.log_turn, &turn_id) {
                        (Some(log), Some(hook)) => log == hook,
                        _ => true,
                    }
                {
                    p.hook_closed = true;
                    if same_prompt(&p.text, &text) {
                        p.hook_seen = true;
                        p.hook_turn = turn_id;
                        taken = true;
                    }
                }
                if !taken {
                    delivered = self.delivered_hook(&text, at_ms, now_ms);
                }
                if !taken && !delivered {
                    // A prompt sent at the terminal: the agent took all that
                    // was typed there.
                    self.took_input(input_count);
                }
                if !delivered && let Some(hook) = hook {
                    self.hook_read(hook);
                }
                if self.live() {
                    self.set_status(State::Working, None, now_ms, &mut out);
                }
                self.check_accepted(&mut out);
            }
            AgentEvent::ToolStarted => {
                if self.live() {
                    self.set_status(State::Working, None, now_ms, &mut out);
                }
            }
            // A finished tool ends a permission wait (the user approved); otherwise
            // hooks may arrive out of order and it says nothing about the turn.
            // A wait that outlasted its turn ends ready.
            AgentEvent::ToolFinished => {
                let past_turn = std::mem::take(&mut self.held_past_turn);
                self.wait_held = false;
                if self.live() && self.status.state == State::Waiting {
                    if past_turn {
                        self.took_input(input_count);
                        self.set_status(State::Ready, None, now_ms, &mut out);
                    } else {
                        self.set_status(State::Working, None, now_ms, &mut out);
                    }
                }
            }
            AgentEvent::NotReady { detail } => {
                if !self.started {
                    self.set_status(State::Unknown, Some(&detail), now_ms, &mut out);
                }
            }
            AgentEvent::WaitingForPermission { outlasts_turn, .. } => {
                if self.live() {
                    self.wait_held |= outlasts_turn;
                    // One that comes when the turn is over (Codex's plan).
                    self.held_past_turn |= outlasts_turn && self.status.state == State::Ready;
                    self.set_status(State::Waiting, Some(WAITING_DETAIL), now_ms, &mut out);
                }
            }
            AgentEvent::TurnEnded { .. } if !self.started => {}
            AgentEvent::TurnEnded { at_ms } => {
                let earlier = at_ms.is_some_and(|at| self.ends_an_earlier_turn(at));
                let prompted = at_ms.is_some_and(|at| self.prompted_since(Recorded::Event(at)));
                // Whichever turn it ended, its hook is read now.
                self.hook_end_owed = None;
                let open = self.open_turn();
                if earlier || (prompted && open.is_none()) {
                    // An earlier turn's end read only now (its log entry
                    // made the session ready, and the next prompt went in
                    // meanwhile, its entry read or not yet): it ends
                    // nothing of the current turn, nor the link a timed-out
                    // chat prompt's entry may still claim (`expired`), nor
                    // an entry ahead of its hook.
                    return out;
                }
                // A late prompt hook is read before its turn ends.
                self.entry_ahead = None;
                self.expired = None;
                if let Some(turn) = open {
                    self.complete(turn, Outcome::Done, &mut out);
                }
                self.took_input(input_count);
                // Unless the next prompt went in after it (its entry not
                // read yet): its turn runs.
                if !prompted {
                    self.turn_over(now_ms, &mut out);
                }
            }
        }
        out
    }

    /// The current turn, unless it ended.
    fn open_turn(&self) -> Option<String> {
        self.current_turn
            .as_ref()
            .map(|(t, _)| t)
            .filter(|t| self.last_completed.as_ref() != Some(*t))
            .cloned()
    }

    /// `turn` is the current turn from now on. One still open was
    /// interrupted: Esc before the answer's first word makes Claude drop the
    /// prompt (it is back in the input box) and record no end.
    fn begin_turn(&mut self, turn: String, request: Option<String>, out: &mut Vec<Out>) {
        if let Some(open) = self.open_turn() {
            self.complete(open, Outcome::Interrupted, out);
        }
        self.current_turn = Some((turn, request));
        self.riders.clear();
    }

    /// When the transcript entry that began `turn` was recorded (unix ms),
    /// while it is retained and has a time.
    fn turn_start(&self, turn: &str) -> Option<i64> {
        self.history
            .iter()
            .find(|m| m.role == Role::User && m.turn_id == turn)
            .map(|m| m.created_at_ms)
            .filter(|&t| t > 0)
    }

    /// A prompt hook read: it waits for its entry, unless that was read
    /// already (the hook read a pass after it, or naming a turn already
    /// begun). Past the bound the oldest waiting hook goes (counted); the
    /// newest, which decides what a turn end may do, always stays.
    fn hook_read(&mut self, hook: PromptMark) {
        // A Codex hook naming the current turn starts none (one read late
        // after its entry, or a prompt into the running turn).
        if hook.turn_id.is_some() && hook.turn_id.as_deref() == self.current_turn_id() {
            return;
        }
        if let Some(entry) = self.entry_ahead.take_if(|e| hook.pairs(e)) {
            if entry.turn_id.as_deref() == self.current_turn_id() {
                self.turn_hook_at = Some(hook.at_ms);
            }
            return;
        }
        while self.waiting.len() >= MAX_WAITING_PROMPTS {
            self.waiting.pop_front();
            self.prompts_dropped = (self.prompts_dropped + 1).min(MAX_WAITING_PROMPTS);
        }
        self.waiting.push_back(hook);
    }

    /// A transcript entry read; the time of the hook it answered, if one.
    /// It answers the oldest waiting hook it pairs with (prompt order: an
    /// older equal entry answers an older hook), and every older one goes
    /// too (their entries came or never will). While hooks the bound
    /// dropped may still get theirs, an entry pairing the newest may be a
    /// dropped hook's: the newest keeps its wait (fail toward working, for
    /// that turn). One that pairs with none ends every wait if recorded
    /// surely after the newest hook: its prompt was submitted after that
    /// hook ran, so every waiting hook's entry came or never will (an
    /// entry stamped early only keeps them waiting). Else its own hook may
    /// still be read.
    fn entry_read(&mut self, entry: PromptMark) -> Option<i64> {
        if let Some(i) = self.waiting.iter().position(|h| h.pairs(&entry)) {
            self.entry_ahead = None;
            if i + 1 == self.waiting.len() && self.prompts_dropped > 0 {
                self.prompts_dropped -= 1;
                self.waiting.drain(..i);
                return None;
            }
            let at = self.waiting[i].at_ms;
            self.waiting.drain(..=i);
            return Some(at);
        }
        if entry.at_ms > 0
            && self
                .waiting
                .back()
                .is_some_and(|h| Recorded::Log(entry.at_ms).after(Recorded::Event(h.at_ms)))
        {
            self.waiting.clear();
            self.prompts_dropped = 0;
            self.entry_ahead = None;
        } else {
            self.entry_ahead = Some(entry);
        }
        None
    }

    /// A prompt hook of `text` recorded at `at_ms` that a mid-turn message not yet
    /// taken pairs with: the agent took it (its hook marked). False when
    /// none does.
    fn delivered_hook(&mut self, text: &str, at_ms: Option<i64>, now_ms: i64) -> bool {
        match self
            .delivered
            .iter_mut()
            .find(|d| d.hook_ms.is_none() && d.pairs(text, at_ms))
        {
            Some(d) => {
                d.hook_ms = Some(at_ms.unwrap_or(now_ms));
                true
            }
            None => false,
        }
    }

    /// The mid-turn messages a transcript entry of `text` made at `at_ms` records,
    /// taken from the marks, each as (request, its own text): one whose text
    /// it is, else (Claude dequeues several queued inputs as one entry, their
    /// texts joined by newlines) consecutive ones whose joined texts it is.
    /// None when it is no mid-turn message's.
    fn delivered_entry(&mut self, text: &str, at_ms: i64) -> Vec<(Option<String>, String)> {
        if let Some(i) = self
            .delivered
            .iter()
            .position(|d| d.pairs_entry(text, at_ms))
        {
            let d = self.delivered.remove(i).expect("found");
            return vec![(d.request_id, text.to_string())];
        }
        if at_ms <= 0 {
            return Vec::new();
        }
        let want = squash(text);
        let n = self.delivered.len();
        for i in 0..n {
            let mut joined = String::new();
            for j in i..n {
                let d = &self.delivered[j];
                if d.text.is_empty() || !d.after_write(at_ms) {
                    break;
                }
                if j > i {
                    joined.push('\n');
                }
                joined.push_str(&d.text);
                if j > i && squash(&joined) == want {
                    return self
                        .delivered
                        .drain(i..=j)
                        .map(|d| (d.request_id, d.text))
                        .collect();
                }
            }
        }
        Vec::new()
    }

    /// A transcript entry the agent took into its running turn: the waiting
    /// hook it answers goes (Claude's hook for input it queued during a
    /// tool fires at once; the entry comes at the next tool boundary).
    /// Nothing else changes: the turn's prompt hook stays its own, and an
    /// entry no hook pairs with waits for none (Codex's hook for a steered
    /// prompt names the running turn and never waited).
    fn mid_turn_entry(&mut self, entry: &PromptMark) {
        if let Some(i) = self.waiting.iter().position(|h| h.pairs(entry)) {
            self.waiting.remove(i);
        }
    }

    /// A prompt went in after a turn end recorded at `end` (or, on a
    /// filesystem keeping whole seconds, within its second) and its
    /// transcript entry isn't read yet: that prompt's turn runs, so the end
    /// makes nothing ready. A prompt's entry follows its hook at once and
    /// the log is read after the hooks, so the end can't be that prompt's
    /// turn's; one whose entry never comes (a hook blocked it) holds no end
    /// recorded surely after it.
    fn prompted_since(&self, end: Recorded) -> bool {
        self.waiting
            .back()
            .is_some_and(|h| !end.after(Recorded::Event(h.at_ms)))
    }

    /// A hook turn end recorded at `at` (unix ms, its event file's time;
    /// the reader counts a time with no sub-second part to the end of its
    /// second) belongs to an earlier turn than the current, still open one:
    /// it was recorded surely before either the hook the turn's entry
    /// answered (one event file's time against another's) or the turn's
    /// entry. A turn's own Stop comes after its prompt's hook and after its
    /// prompt was submitted, so it is before neither, however early the
    /// agent stamps the entry. Either can be the later: an entry stamped at
    /// its prompt's submission reads before the hook, and the hook an entry
    /// answered may be an older equal prompt's whose own entry never came.
    /// Within the same second (a filesystem keeping whole seconds) it is an
    /// earlier turn's only while that turn's own hook is still unread (its
    /// log ended it); otherwise it is the current turn's, so a turn's own
    /// end is never dropped.
    fn ends_an_earlier_turn(&self, at: i64) -> bool {
        let Some(turn) = self.open_turn() else {
            return false;
        };
        let end = Recorded::Event(at);
        let owed = self.hook_end_owed.is_some();
        [
            self.turn_hook_at.map(Recorded::Event),
            self.turn_start(&turn).map(Recorded::Log),
        ]
        .into_iter()
        .flatten()
        .any(|start| end.before(start) || (end.earliest() < start.latest() && owed))
    }

    /// A turn ended and no prompt went in after it: ready (`after_turn`),
    /// unless a mid-turn message the agent took has no record yet. Claude queues
    /// input written during its text and makes it the next turn's prompt
    /// at once: the session stays working until that entry (or
    /// `DELIVERY_HOLD`, `delivery_tick`).
    fn turn_over(&mut self, now_ms: i64, out: &mut Vec<Out>) {
        if self.delivered.iter().any(|d| d.hook_ms.is_some()) {
            self.delivery_hold = true;
            return;
        }
        self.after_turn(now_ms, out);
    }

    /// The turn ended: ready, unless a permission wait that outlasts it
    /// holds (Codex: its dialog or a remote answer still pending), which
    /// stays waiting until its `ToolFinished`.
    fn after_turn(&mut self, now_ms: i64, out: &mut Vec<Out>) {
        if self.wait_held {
            self.held_past_turn = true;
            self.set_status(State::Waiting, Some(WAITING_DETAIL), now_ms, out);
        } else {
            self.set_status(State::Ready, None, now_ms, out);
        }
    }

    fn check_accepted(&mut self, out: &mut Vec<Out>) {
        let ready = self
            .pending
            .as_ref()
            .is_some_and(|p| p.hook_seen && p.log_seen);
        if ready {
            let p = self.pending.take().unwrap();
            self.record(&p.request_id, RequestState::Accepted);
            out.push(Out::Accepted {
                request_id: p.request_id,
            });
        }
    }

    /// A turn ended. One with neither a prompt nor a request (Codex's
    /// compaction) completes nothing a client asked for: no `Complete`, and
    /// the current turn that ended before it stays the last one completed.
    fn complete(&mut self, turn_id: String, outcome: Outcome, out: &mut Vec<Out>) {
        if self.current_turn.is_some()
            && self.open_turn().is_none()
            && self.current_turn_id() != Some(&turn_id)
        {
            return;
        }
        self.last_completed = Some(turn_id.clone());
        self.last_outcome = Some(outcome);
        let (prompted, request_id) = match &self.current_turn {
            Some((t, r)) if *t == turn_id => (true, r.clone()),
            _ => (false, None),
        };
        if !prompted {
            return;
        }
        if let Some(r) = &request_id {
            self.record(
                r,
                RequestState::Completed {
                    turn_id: turn_id.clone(),
                    outcome,
                },
            );
            if self.pending.as_ref().is_some_and(|p| p.request_id == *r) {
                self.pending = None;
            }
            // A `!` command that ended without a record gets none later: the
            // same text may run again, from the terminal.
            self.commands.retain(|c| c.request_id.as_ref() != Some(r));
        }
        out.push(Out::Complete {
            turn_id: turn_id.clone(),
            request_id,
            outcome,
        });
        // Prompts taken into the turn end with it, with its outcome.
        for r in std::mem::take(&mut self.riders) {
            self.record(
                &r,
                RequestState::Completed {
                    turn_id: turn_id.clone(),
                    outcome,
                },
            );
            if self.pending.as_ref().is_some_and(|p| p.request_id == r) {
                self.pending = None;
            }
            out.push(Out::Complete {
                turn_id: turn_id.clone(),
                request_id: Some(r),
                outcome,
            });
        }
    }

    pub fn on_log(&mut self, item: LogItem, now_ms: i64, input_count: u64) -> Vec<Out> {
        let mut out = Vec::new();
        if self.exited {
            return out;
        }
        match item {
            LogItem::UserMessage {
                id,
                turn_id,
                text,
                created_at_ms,
            } => {
                // A message the agent took into its running turn (Codex
                // steers input typed during a turn into it; Claude takes
                // input queued during a tool at the next tool boundary): it
                // neither starts nor ends a turn, and the turn's own prompt
                // stays the one its end completes. One naming the turn that
                // just ended is that turn's record read late (a log lagging
                // the hooks): it is placed there too.
                let mid_turn = self.open_turn().as_deref() == Some(turn_id.as_str());
                let late = !mid_turn && self.last_completed.as_deref() == Some(turn_id.as_str());
                // A mid-turn message's record, wherever the agent put it: in the
                // running turn (Codex's steer, Claude's tool boundary) or a
                // turn of its own (Claude, written during its text); first
                // unless it is the pending prompt's text.
                let pending_text = self
                    .pending
                    .as_ref()
                    .is_some_and(|p| same_prompt(&p.text, &text));
                let mut taken = if pending_text {
                    Vec::new()
                } else {
                    self.delivered_entry(&text, created_at_ms)
                };
                let mut request_id = None;
                let mut pasted = false;
                // The turn a command from the chat starts: its message is
                // there already.
                let command = (!pending_text && taken.is_empty())
                    .then(|| {
                        self.commands
                            .iter()
                            .position(|c| c.pairs_entry(&text, created_at_ms))
                    })
                    .flatten();
                if let Some(i) = command {
                    self.commands.remove(i);
                } else if taken.is_empty() {
                    // The first log entry from after the paste whose turn
                    // isn't known to be another decides.
                    if let Some(p) = &mut self.pending
                        && !p.log_seen
                        && !p.log_closed
                        && p.after_paste(created_at_ms)
                        && p.hook_turn.as_ref().is_none_or(|t| *t == turn_id)
                    {
                        p.log_closed = true;
                        if same_prompt(&p.text, &text) {
                            p.log_seen = true;
                            p.log_turn = Some(turn_id.clone());
                            request_id = Some(p.request_id.clone());
                            pasted = true;
                        }
                    }
                    // The timed-out link may only match the NEXT user entry.
                    let expired = self.expired.take();
                    if request_id.is_none()
                        && let Some((rid, t)) = expired
                        && same_prompt(&t, &text)
                    {
                        request_id = Some(rid);
                        pasted = true;
                    }
                    if request_id.is_none() {
                        taken = self.delivered_entry(&text, created_at_ms);
                    }
                }
                // One message, or one per mid-turn message an entry folds.
                let messages: Vec<(String, String, Option<String>)> = if command.is_some() {
                    Vec::new()
                } else if taken.is_empty() {
                    vec![(id, text.clone(), request_id.clone())]
                } else {
                    taken
                        .into_iter()
                        .enumerate()
                        .map(|(k, (request, t))| {
                            let mid = if k == 0 {
                                id.clone()
                            } else {
                                format!("{id}:{k}")
                            };
                            (mid, t, request)
                        })
                        .collect()
                };
                let first_request = messages.first().and_then(|(_, _, r)| r.clone());
                let started = !mid_turn && !late;
                let mut took = first_request.is_some() || command.is_some();
                let mark = PromptMark::new(&text, created_at_ms, Some(turn_id.clone()));
                if started {
                    self.turn_hook_at = self.entry_read(mark);
                    took |= self.turn_hook_at.is_some();
                    self.begin_turn(turn_id.clone(), first_request, &mut out);
                    // A turn of its own: what a turn end held waited for it.
                    self.delivery_hold = false;
                    self.hold_seen = None;
                } else {
                    self.mid_turn_entry(&mark);
                    // A prompt this runtime pasted, taken into the running
                    // turn: it completes with it (the turn's own when it has
                    // none, else beside it).
                    if mid_turn
                        && pasted
                        && let (Some(r), Some((_, own))) = (&request_id, &mut self.current_turn)
                    {
                        match own {
                            None => *own = Some(r.clone()),
                            Some(o) if o != r && !self.riders.contains(r) => {
                                self.riders.push(r.clone())
                            }
                            Some(_) => {}
                        }
                    }
                }
                for (mid, t, request) in messages {
                    let message =
                        user_message(mid, turn_id.clone(), &t, request.clone(), created_at_ms);
                    if let Some(r) = &request
                        && self.requests.contains_key(r)
                    {
                        self.user_messages
                            .insert(r.clone(), message.message_id.clone());
                    }
                    self.push_message(message.clone());
                    out.push(Out::Message(message));
                }
                // A turn started on a prompt the agent took (a waiting hook,
                // a pasted prompt, a mid-turn message): it works. Claude runs input
                // it queued during its text with no hook of its own; its hook
                // fired at the enqueue. An entry pairing none (a transcript
                // turn no hook announced) changes no status.
                if started && took && self.live() {
                    self.set_status(State::Working, None, now_ms, &mut out);
                }
                self.check_accepted(&mut out);
                if late {
                    // That turn ended: a prompt taken into it ends with it.
                    if pasted && let Some(r) = &request_id {
                        let outcome = self.last_outcome.unwrap_or(Outcome::Done);
                        self.record(
                            r,
                            RequestState::Completed {
                                turn_id: turn_id.clone(),
                                outcome,
                            },
                        );
                        if self.pending.as_ref().is_some_and(|p| p.request_id == *r) {
                            self.pending = None;
                        }
                        out.push(Out::Complete {
                            turn_id: turn_id.clone(),
                            request_id: Some(r.clone()),
                            outcome,
                        });
                    }
                    // A turn end held for this record: released.
                    if self.delivery_hold && !self.delivered.iter().any(|d| d.hook_ms.is_some()) {
                        self.delivery_hold = false;
                        self.hold_seen = None;
                        if self.live() && self.open_turn().is_none() {
                            self.after_turn(now_ms, &mut out);
                        }
                    }
                }
            }
            LogItem::Shell {
                id,
                turn_id,
                text,
                created_at_ms,
            } => {
                let mark = shell_mark(&text);
                let sent = |c: &DeliveredMark| c.pairs_entry(&mark, created_at_ms);
                if let Some(i) = self.commands.iter().position(sent) {
                    // One from the chat, whose message is there.
                    self.commands.remove(i);
                    self.name_shell_turn(&turn_id, &mut out);
                    return out;
                }
                // In a turn of its own, or in the running one (Codex).
                let known = [self.current_turn_id(), self.last_completed_turn()];
                if !known.contains(&Some(turn_id.as_str())) {
                    self.begin_turn(turn_id.clone(), None, &mut out);
                    self.turn_hook_at = None;
                }
                let message = shell_message(id, turn_id, &text, created_at_ms);
                self.push_message(message.clone());
                out.push(Out::Message(message));
            }
            LogItem::ShellOutput {
                id,
                turn_id,
                text,
                exit_code,
            } => {
                let output = Part::Output { text, exit_code };
                out.extend(self.shell_output(&id, &turn_id, output));
            }
            LogItem::AssistantPart {
                message_id,
                part,
                turn_id,
                created_at_ms,
                error,
            } => {
                let part = redact_part(part);
                self.assistant_part(message_id, part, turn_id, created_at_ms, error, &mut out);
            }
            LogItem::TurnStarted { turn_id, by_user } => {
                if !by_user {
                    self.name_shell_turn(&turn_id, &mut out);
                }
                self.held_past_turn = false;
                if self.live() {
                    self.set_status(State::Working, None, now_ms, &mut out);
                }
            }
            LogItem::TurnEnded { .. } if !self.started => {}
            LogItem::TurnEnded {
                turn_id,
                outcome,
                at_ms,
            } => {
                self.expired = None;
                // A late prompt hook is read before its turn ends.
                self.entry_ahead = None;
                // An earlier turn's end read late: a `!` command from the
                // chat runs, which no hook told.
                let shell = self.open_turn().filter(|t| t.starts_with(COMMAND_ID));
                if shell.is_some_and(|open| open != turn_id) {
                    return out;
                }
                // Interrupted: nothing of the turn waits on (its tool call
                // was cancelled, a dialog dismissed).
                if outcome == Outcome::Interrupted {
                    self.wait_held = false;
                }
                if self.last_completed.as_deref() != Some(turn_id.as_str()) {
                    // Its turn-end hook (a turn done, not interrupted) is
                    // still to be read.
                    self.hook_end_owed = (outcome == Outcome::Done).then(|| turn_id.clone());
                    self.complete(turn_id, outcome, &mut out);
                }
                self.took_input(input_count);
                // The next prompt went in after this end (its hook read
                // with it, its entry not yet): its turn runs.
                if at_ms > 0 && self.prompted_since(Recorded::Log(at_ms)) {
                    return out;
                }
                self.turn_over(now_ms, &mut out);
            }
            // Only what was typed since may be a draft.
            LogItem::CommandEnded => {
                if self.started {
                    self.took_input(input_count);
                }
            }
            LogItem::Command {
                request_id,
                text,
                at_ms,
            } => {
                let id = format!("{COMMAND_ID}{request_id}");
                let shell = is_chat_command(&text);
                if shell {
                    self.begin_turn(id.clone(), Some(request_id.clone()), &mut out);
                    self.turn_hook_at = None;
                    self.record(&request_id, RequestState::Accepted);
                    self.user_messages.insert(request_id.clone(), id.clone());
                }
                let message = ChatMessage {
                    command: true,
                    ..user_message(id.clone(), id, &text, Some(request_id.clone()), at_ms)
                };
                while self.commands.len() >= MAX_DELIVERED {
                    self.commands.pop_front();
                }
                let recorded = if shell { shell_mark(&text) } else { text };
                let mut mark = DeliveredMark::new(Some(request_id), &recorded);
                mark.at_ms = at_ms;
                self.commands.push_back(mark);
                self.push_message(message.clone());
                out.push(Out::Message(message));
                if shell && self.live() {
                    self.set_status(State::Working, None, now_ms, &mut out);
                }
            }
            LogItem::LeftInInput => self.put_back = Some(true),
            LogItem::Backfill(item) => self.on_backfill(*item),
            // The App handles problems (withdrawing chat when fatal); tool
            // results are the worker's (approvals), and so is an unknown
            // command.
            LogItem::Problem { .. }
            | LogItem::ToolResult { .. }
            | LogItem::UnknownCommand { .. }
            | LogItem::Queued { .. } => {}
        }
        out
    }

    fn push_message(&mut self, message: ChatMessage) {
        // A hole at the live edge is named by the next message.
        for hole in self.holes.iter_mut().filter(|h| h.before.is_none()) {
            hole.before = Some(message.message_id.clone());
        }
        self.history_bytes += message.bytes();
        self.version = next_version();
        self.history.push_back(message);
        self.trim_history();
    }

    /// Evict the oldest messages beyond 500 messages or 8 MiB (the newest stays).
    fn trim_history(&mut self) {
        while self.history.len() > 1
            && (self.history.len() > MAX_HISTORY_MESSAGES || self.history_bytes > MAX_HISTORY_BYTES)
        {
            self.evict_oldest();
        }
    }

    /// The turn of the `!` command from the chat that runs is the agent's
    /// `turn_id`: so its message says from now on.
    fn name_shell_turn(&mut self, turn_id: &str, out: &mut Vec<Out>) {
        let open = self.open_turn().filter(|t| t.starts_with(COMMAND_ID));
        let (Some(open), Some((turn, _))) = (open, &mut self.current_turn) else {
            return;
        };
        *turn = turn_id.to_string();
        let message = self.history.iter_mut().rev();
        if let Some(m) = message.into_iter().find(|m| m.message_id == open) {
            let old = m.bytes();
            m.turn_id = turn_id.to_string();
            self.history_bytes = self.history_bytes - old + m.bytes();
            self.version = next_version();
            out.push(Out::Message(m.clone()));
        }
    }

    /// The message of the `!` command that the agent recorded as `id`, in the
    /// turn `turn_id`: one from the chat has its own id.
    fn shell_at(&self, id: &str, turn_id: &str) -> Option<usize> {
        let of = |is: &dyn Fn(&ChatMessage) -> bool| {
            (self.history.iter()).rposition(|m| m.command && is(m))
        };
        of(&|m| m.message_id == id)
            .or_else(|| of(&|m| m.turn_id == turn_id && m.message_id.starts_with(COMMAND_ID)))
    }

    /// A session that got its current turn from a snapshot: the request of the
    /// `!` command from the chat whose turn that is.
    fn name_shell_request(&mut self) {
        let Some((turn, None)) = &self.current_turn else {
            return;
        };
        let request =
            (self.shell_at(turn, turn)).and_then(|at| self.history[at].request_id.clone());
        if let (Some(request), Some((_, own))) = (request, &mut self.current_turn) {
            *own = Some(request);
        }
    }

    /// The `!` command from the chat whose turn is the current one and hasn't
    /// ended: the turn, and whether the agent recorded it, which it does when
    /// it is over.
    pub fn open_shell(&self) -> Option<(String, bool)> {
        let turn = self.open_turn()?;
        let m = &self.history[self.shell_at(&turn, &turn)?];
        let recorded = |p: &Part| matches!(p, Part::Output { .. }) || p.id() == TRUNCATED_ID;
        let sent = m.message_id.starts_with(COMMAND_ID);
        sent.then(|| (turn, m.parts.iter().any(recorded)))
    }

    /// The output joins its `!` command's message, which goes out whole again.
    fn shell_output(&mut self, id: &str, turn_id: &str, mut output: Part) -> Option<Out> {
        let at = self.shell_at(id, turn_id)?;
        let m = &mut self.history[at];
        // The message has its output, or was cut.
        if (m.parts.iter()).any(|p| [output.id(), TRUNCATED_ID].contains(&p.id())) {
            return None;
        }
        if m.bytes() + part_bytes(&output) > MAX_MESSAGE_BYTES {
            output = truncated_marker();
        }
        self.history_bytes += part_bytes(&output);
        m.parts.push(output);
        let message = m.clone();
        self.version = next_version();
        self.trim_history();
        Some(Out::Message(message))
    }

    fn assistant_part(
        &mut self,
        message_id: String,
        mut part: Part,
        turn_id: String,
        created_at_ms: i64,
        error: bool,
        out: &mut Vec<Out>,
    ) {
        let existing = self
            .history
            .iter()
            .rposition(|m| m.role == Role::Assistant && m.message_id == message_id);
        let size = existing.map_or_else(
            || {
                let request = match &self.current_turn {
                    Some((t, r)) if *t == turn_id => r.as_deref(),
                    _ => None,
                };
                id_bytes(&message_id, &turn_id, request)
            },
            |i| self.history[i].bytes(),
        );
        let count = existing.map_or(0, |i| self.history[i].parts.len());
        if let Some(i) = existing {
            let m = &self.history[i];
            if m.parts
                .iter()
                .any(|p| p.id() == part.id() || p.id() == TRUNCATED_ID)
            {
                return; // repeat, or the message already stopped growing
            }
        }
        // Cap the message (its bytes and its part count): keep what fits,
        // then one final marker part.
        let mut marker = false;
        if size + part_bytes(&part) > MAX_MESSAGE_BYTES || count + 2 > MAX_PARTS {
            marker = true;
            let fixed = part_bytes(&part) - text_len(&part);
            let room = MAX_MESSAGE_BYTES.saturating_sub(size + fixed);
            match &mut part {
                Part::Text { markdown, .. } if count + 2 <= MAX_PARTS => {
                    let cut = truncate_at(markdown, room).len();
                    markdown.truncate(cut);
                }
                Part::Text { markdown, .. } => markdown.clear(),
                Part::Tool { .. } | Part::Output { .. } | Part::Approval(_) => {}
            }
        }
        let mut new_parts = Vec::new();
        let empty = matches!(&part, Part::Text { markdown, .. } if markdown.is_empty());
        let keep = !(marker && (empty || matches!(part, Part::Tool { .. })));
        if keep {
            new_parts.push(part);
        }
        if marker {
            new_parts.push(truncated_marker());
        }
        match existing {
            Some(i) => {
                // r8: a later version goes out whole and replaces the
                // previous one (bounded: a message is capped above).
                for p in new_parts {
                    self.history_bytes += part_bytes(&p);
                    self.version = next_version();
                    self.history[i].parts.push(p);
                }
                self.history[i].error |= error;
                let message = self.history[i].clone();
                self.trim_history();
                out.push(Out::Message(message));
            }
            None => {
                let request_id = match &self.current_turn {
                    Some((t, r)) if *t == turn_id => r.clone(),
                    _ => None,
                };
                let message = ChatMessage {
                    message_id,
                    role: Role::Assistant,
                    origin: None,
                    turn_id,
                    request_id,
                    created_at_ms,
                    parts: new_parts,
                    task: None,
                    files: Vec::new(),
                    error,
                    command: false,
                };
                self.push_message(message.clone());
                out.push(Out::Message(message));
            }
        }
    }

    /// An approval card (r7 §6a) for this conversation: a new assistant
    /// message `approval-<approval_id>`, or the same message again with the
    /// card's new state (clients replace a message they have by its id).
    pub fn approval_card(&mut self, card: ApprovalCard, created_at_ms: i64) -> Out {
        let message_id = format!("approval-{}", card.approval_id);
        if let Some(m) = self.history.iter_mut().find(|m| m.message_id == message_id) {
            let old = m.bytes();
            m.parts = vec![Part::Approval(card)];
            let new = m.bytes();
            let message = m.clone();
            self.history_bytes = self.history_bytes - old + new;
            self.version = next_version();
            return Out::Message(message);
        }
        let turn_id = self
            .current_turn
            .as_ref()
            .map_or_else(|| "approval".to_string(), |(t, _)| t.clone());
        let message = ChatMessage {
            message_id,
            role: Role::Assistant,
            origin: None,
            turn_id,
            request_id: None,
            created_at_ms,
            parts: vec![Part::Approval(card)],
            task: None,
            files: Vec::new(),
            error: false,
            command: false,
        };
        self.push_message(message.clone());
        Out::Message(message)
    }

    /// A prompt would go in as today's now: the agent ready, no prompt
    /// pending (a mid-turn message then is one).
    pub fn takes_prompt(&self) -> bool {
        self.status.state == State::Ready && self.pending.is_none()
    }

    /// Terminal input `bytes`, which `input_count` counts, goes to the agent.
    /// Before the session starts, an Enter or a digit answers what the agent
    /// asks first (Claude: whether to trust the folder), and nothing up to it
    /// is a draft. Not once text was typed: that may be a prompt.
    pub fn on_input(&mut self, bytes: &[u8], input_count: u64) {
        if self.started {
            return;
        }
        self.typed_early |= types_text(bytes);
        let enter = bytes.ends_with(b"\r") && !bytes.ends_with(b"\x1b\r");
        if !self.typed_early && (enter || matches!(bytes, [b'0'..=b'9'])) {
            self.took_input(input_count);
        }
    }

    /// The count up to which terminal input is gone from the agent's input.
    pub fn input_mark(&self) -> u64 {
        self.input_mark
    }

    /// The `input_count`th terminal input left nothing of those typed since
    /// the mark.
    pub fn input_emptied(&mut self, input_count: u64) {
        self.input_mark = input_count;
    }

    /// The input was seen empty, whatever was typed or put back into it.
    pub fn input_is_empty(&mut self, input_count: u64) {
        self.input_mark = input_count;
        self.put_back = self.put_back.map(|_| false);
    }

    /// Whether the typed text is set aside, for one message.
    pub fn set_aside(&mut self, aside: bool) {
        self.aside = aside;
    }

    /// The agent took what its input held, up to the `input_count`th.
    fn took_input(&mut self, input_count: u64) {
        self.input_mark = input_count;
        self.put_back = None;
    }

    /// A key typed at the terminal. At an Esc before the answer's first word
    /// Claude puts the prompt back into its input and records nothing: a
    /// draft, until it is sent or a Ctrl+C clears it (then true). An open
    /// menu takes the key.
    pub fn on_key(&mut self, bytes: &[u8]) -> bool {
        if self.status.menu {
            return false;
        }
        match (bytes, self.put_back) {
            (b"\x03", Some(true)) => {
                self.put_back = Some(false);
                return true;
            }
            (b"\x1b" | b"\x03", None) if self.unanswered() => self.put_back = Some(true),
            _ => {}
        }
        false
    }

    /// The app's own Esc: a prompt it puts back holds nothing up, since a
    /// phone couldn't clear it.
    pub fn on_interrupt(&mut self) {
        if self.put_back.is_none() && self.unanswered() {
            self.put_back = Some(false);
        }
    }

    /// A turn runs and nothing of its answer was read.
    fn unanswered(&self) -> bool {
        self.status.state == State::Working
            && match self.open_turn() {
                Some(turn) => !self
                    .history
                    .iter()
                    .rev()
                    .filter(|m| !m.command)
                    .take_while(|m| m.turn_id == turn)
                    .any(|m| m.role == Role::Assistant),
                // Its entry isn't read yet.
                None => !self.delivery_hold,
            }
    }

    /// A text came back into the agent's input, and nothing took it since.
    pub fn has_put_back(&self) -> bool {
        self.put_back == Some(true)
    }

    /// Terminal input (`input_count`) arrived since the agent took a prompt
    /// typed there or its last turn ended, or a draft was left of it then
    /// (`runtime::typed`): a pasted prompt would submit it.
    pub fn has_unsent_input(&self, input_count: u64) -> bool {
        !self.aside && (self.put_back == Some(true) || input_count != self.input_mark)
    }

    /// Validate and, if allowed, return the text to paste (the caller pastes it with
    /// `send_paste`). `Err` carries the `Out`s to send to the asking conversation; a
    /// repeated request that is still in flight has nothing new to report (empty vec).
    pub fn submit(
        &mut self,
        request_id: &str,
        generation: &str,
        text: &str,
        input_count: u64,
        remote_controlled: bool,
    ) -> Result<String, Vec<Out>> {
        let text = self.admit(
            request_id,
            generation,
            text,
            input_count,
            remote_controlled,
            Sent::Prompt,
        )?;
        self.paste_as_prompt(request_id, &text);
        Ok(text)
    }

    /// A chat message the host gives (`deliver: "queue"`): a prompt while the
    /// agent is ready and no prompt is pending (`Submitted::Turn`); else
    /// the text to write into the busy agent's input (`Submitted::Busy`),
    /// recorded as delivered until the agent records it (`mark_delivered`
    /// once written, `delivery_failed` when not). Refused as a prompt is,
    /// but for the agent being busy: before its first prompt (Codex), while
    /// it waits for an approval (its Enter would answer the dialog), with
    /// unsent terminal input, and while a terminal viewer has control.
    pub fn submit_message(
        &mut self,
        request_id: &str,
        generation: &str,
        text: &str,
        input_count: u64,
        remote_controlled: bool,
    ) -> Result<Submitted, Vec<Out>> {
        let text = self.admit(
            request_id,
            generation,
            text,
            input_count,
            remote_controlled,
            Sent::Message,
        )?;
        if self.status.state == State::Ready && self.pending.is_none() {
            self.paste_as_prompt(request_id, &text);
            return Ok(Submitted::Turn(text));
        }
        // Its receipt follows the write; here it only waits for its record.
        self.record(request_id, RequestState::Accepted);
        while self.delivered.len() >= MAX_DELIVERED {
            self.delivered.pop_front();
        }
        self.delivered
            .push_back(DeliveredMark::new(Some(request_id.to_string()), &text));
        Ok(Submitted::Busy(text))
    }

    /// The command `text` (`clean_command`): refused as a chat message is. Its
    /// message comes with the worker's `LogItem::Command`, and nothing waits
    /// for a record of it.
    pub fn submit_command(
        &mut self,
        request_id: &str,
        generation: &str,
        text: &str,
        input_count: u64,
        remote_controlled: bool,
    ) -> Result<(), Vec<Out>> {
        self.admit(
            request_id,
            generation,
            text,
            input_count,
            remote_controlled,
            Sent::Command,
        )?;
        self.record(request_id, RequestState::Accepted);
        Ok(())
    }

    /// The `!` command `text`: as `submit_command`, but only to an agent that
    /// is ready. Its text is judged already (`SessionHost::receive_command`).
    pub fn submit_shell(
        &mut self,
        request_id: &str,
        generation: &str,
        text: &str,
        input_count: u64,
    ) -> Result<(), Vec<Out>> {
        self.admit(
            request_id,
            generation,
            text,
            input_count,
            false,
            Sent::Shell,
        )?;
        self.record(request_id, RequestState::Accepted);
        Ok(())
    }

    /// The checks of what is sent to the agent, in order; the cleaned text.
    fn admit(
        &mut self,
        request_id: &str,
        generation: &str,
        text: &str,
        input_count: u64,
        remote_controlled: bool,
        sent: Sent,
    ) -> Result<String, Vec<Out>> {
        let err = |text: &str| {
            Err(vec![Out::Error {
                text: text.to_string(),
                request_id: Some(request_id.to_string()),
            }])
        };
        if self.exited {
            return err("the agent exited; start it again");
        }
        if generation != self.generation {
            return err("the agent was restarted; reopen the chat");
        }
        if let Some(state) = self.requests.get(request_id) {
            return Err(match state {
                RequestState::Pending => Vec::new(),
                RequestState::Accepted => vec![Out::Accepted {
                    request_id: request_id.to_string(),
                }],
                RequestState::Completed { turn_id, outcome } => vec![
                    Out::Accepted {
                        request_id: request_id.to_string(),
                    },
                    Out::Complete {
                        turn_id: turn_id.clone(),
                        request_id: Some(request_id.to_string()),
                        outcome: *outcome,
                    },
                ],
                RequestState::Failed(text) => vec![Out::Error {
                    text: text.clone(),
                    request_id: Some(request_id.to_string()),
                }],
            });
        }
        // The rules are the sender's text's; Atem's own lines after it name
        // its files.
        let (own, files) = files::split(text);
        let mid_turn = matches!(sent, Sent::Message | Sent::Command);
        let clean = match sent {
            Sent::Command => clean_command(&own),
            Sent::Shell => check_chat_text(text).map(|()| text),
            _ => clean_prompt(&own, !files.is_empty()),
        };
        if let Err(e) = clean {
            return err(e);
        }
        if self.status.state == State::Unknown {
            let detail = self.status.detail.clone();
            return err(detail.as_deref().unwrap_or(NOT_READY));
        }
        if sent != Sent::Prompt && self.status.state == State::Waiting {
            return err(crate::session_protocol::host::DETAIL_APPROVAL_WAITING);
        }
        if !mid_turn && !self.takes_prompt() {
            return err(crate::session_protocol::host::DETAIL_AGENT_BUSY);
        }
        if self.has_unsent_input(input_count) {
            return err(crate::session_protocol::host::DETAIL_UNSENT_INPUT);
        }
        if remote_controlled {
            return err("a terminal viewer has control; release it first");
        }
        Ok(text.to_string())
    }

    /// A prompt that goes in as today's: pending until the agent records it.
    fn paste_as_prompt(&mut self, request_id: &str, text: &str) {
        self.expired = None;
        self.pending = Some(Pending {
            request_id: request_id.to_string(),
            text: text.to_string(),
            pasted_at: None,
            hook_seen: false,
            log_seen: false,
            hook_turn: None,
            log_turn: None,
            pasted_ms: None,
            hook_closed: false,
            log_closed: false,
        });
        self.record(request_id, RequestState::Pending);
    }

    /// A mid-turn message's busy write went to the agent (`sent_ms`, unix ms,
    /// taken right before it was sent): no record from before is its.
    pub fn mark_delivered(&mut self, request_id: &str, now: Instant, sent_ms: i64) {
        if let Some(d) = self
            .delivered
            .iter_mut()
            .find(|d| d.request_id.as_deref() == Some(request_id))
        {
            d.at_ms = sent_ms;
            d.written = Some(now);
        }
    }

    /// A mid-turn message's busy write didn't reach the agent (or its fate is
    /// unknown): nothing waits for its record. `reason` is recorded.
    pub fn delivery_failed(&mut self, request_id: &str, reason: &str) {
        self.delivered
            .retain(|d| d.request_id.as_deref() != Some(request_id));
        self.record(request_id, RequestState::Failed(reason.to_string()));
    }

    /// A worker wrote a mid-turn message at `at_ms` (unix ms), of `request_id`
    /// when the broker named it: its records pair with it as the broker's
    /// do, so the worker's own status and history agree (and an adopting
    /// broker's history names its request).
    pub fn delivered_write(
        &mut self,
        text: &str,
        at_ms: i64,
        now: Instant,
        request_id: Option<String>,
    ) {
        while self.delivered.len() >= MAX_DELIVERED {
            self.delivered.pop_front();
        }
        let mut mark = DeliveredMark::new(request_id, text);
        mark.at_ms = at_ms;
        mark.written = Some(now);
        self.delivered.push_back(mark);
    }

    /// A mid-turn message this worker wrote didn't reach the agent after all.
    pub fn delivered_write_failed(&mut self, text: &str, at_ms: i64) {
        let prompt = PromptMark::new(text, 0, None).prompt;
        if let Some(i) = self
            .delivered
            .iter()
            .position(|d| d.prompt == prompt && d.at_ms == at_ms)
        {
            self.delivered.remove(i);
        }
    }

    /// Mid-turn messages' timers (`DELIVERY_HOLD`): one whose hook never came
    /// (the agent never took it) is forgotten, and a turn end held for a
    /// taken one's record makes the session ready once it is due.
    pub fn delivery_tick(&mut self, now: Instant, now_ms: i64) -> Vec<Out> {
        let mut out = Vec::new();
        for d in self.delivered.iter_mut() {
            d.written.get_or_insert(now);
        }
        self.delivered.retain(|d| {
            d.hook_ms.is_some()
                || d.written
                    .is_none_or(|w| now.saturating_duration_since(w) < DELIVERY_HOLD)
        });
        if !self.delivery_hold {
            self.hold_seen = None;
            return out;
        }
        let since = *self.hold_seen.get_or_insert(now);
        if now.saturating_duration_since(since) < DELIVERY_HOLD {
            return out;
        }
        // Its record never came: the agent dropped it (Esc cleared its
        // queue, a hook blocked it).
        self.delivered.retain(|d| d.hook_ms.is_none());
        self.delivery_hold = false;
        self.hold_seen = None;
        if self.live() && self.open_turn().is_none() {
            self.after_turn(now_ms, &mut out);
        }
        out
    }

    /// Call right after a successful paste so the 10 s acceptance clock
    /// starts then; `sent_ms` (unix ms, taken right before the paste was
    /// sent) is what the agent's own records of the prompt must not
    /// predate.
    pub fn mark_pasted(&mut self, request_id: &str, now: Instant, sent_ms: i64) {
        if let Some(p) = &mut self.pending
            && p.request_id == request_id
        {
            p.pasted_at = Some(now);
            p.pasted_ms = Some(sent_ms);
        }
    }

    /// The paste itself failed (queue full): report it, never resend.
    pub fn paste_failed(&mut self, request_id: &str, reason: &str) -> Vec<Out> {
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.request_id == request_id)
        {
            self.pending = None;
        }
        self.record(request_id, RequestState::Failed(reason.to_string()));
        vec![Out::Error {
            text: reason.to_string(),
            request_id: Some(request_id.to_string()),
        }]
    }

    pub fn tick(&mut self, now: Instant) -> Vec<Out> {
        // A paste whose clock was not started (no `mark_pasted`) starts at the first tick.
        if let Some(p) = &mut self.pending {
            p.pasted_at.get_or_insert(now);
        }
        let expired = self.pending.as_ref().is_some_and(|p| {
            p.pasted_at
                .is_some_and(|t| now.saturating_duration_since(t) >= ACCEPT_TIMEOUT)
        });
        if !expired {
            return Vec::new();
        }
        let p = self.pending.take().unwrap();
        self.expired = Some((p.request_id.clone(), p.text.clone()));
        let text = "delivery unknown; check the terminal";
        self.record(&p.request_id, RequestState::Failed(text.into()));
        vec![Out::Error {
            text: text.into(),
            request_id: Some(p.request_id),
        }]
    }

    /// Whole messages, oldest first: the newest ones that fit `max_messages` and
    /// `max_bytes` (sum of part text lengths), strictly older than `before` when given
    /// (an unknown `before` gives nothing). The newest message is always included even
    /// if it alone exceeds `max_bytes` (messages are capped at 131 072 bytes).
    pub fn history(
        &self,
        before: Option<&str>,
        max_messages: usize,
        max_bytes: usize,
    ) -> Vec<ChatMessage> {
        let end = match before {
            None => self.history.len(),
            Some(id) => match self.history.iter().position(|m| m.message_id == id) {
                Some(i) => i,
                None => return Vec::new(),
            },
        };
        let mut picked = Vec::new();
        let mut bytes = 0usize;
        for m in self.history.iter().take(end).rev() {
            let size = m.bytes();
            if picked.len() >= max_messages || (!picked.is_empty() && bytes + size > max_bytes) {
                break;
            }
            bytes += size;
            picked.push(m.clone());
        }
        picked.reverse();
        picked
    }

    /// Content that was already in a log the adapter switched to (a resume of
    /// another session): it goes into history only. Nothing is sent, and status,
    /// the current turn, pending prompts and request records are left alone. The
    /// App closes open conversations afterwards so clients reload the history.
    pub fn on_backfill(&mut self, item: LogItem) {
        if self.exited {
            return;
        }
        let mut ignored = Vec::new();
        match item {
            LogItem::UserMessage {
                id,
                turn_id,
                text,
                created_at_ms,
            } => {
                // Resuming a session read earlier must not repeat its prompts.
                if self.history.iter().any(|m| m.message_id == id) {
                    return;
                }
                let message = user_message(id, turn_id, &text, None, created_at_ms);
                self.push_message(message);
            }
            LogItem::Shell {
                id,
                turn_id,
                text,
                created_at_ms,
            } => {
                if self.shell_at(&id, &turn_id).is_none() {
                    self.push_message(shell_message(id, turn_id, &text, created_at_ms));
                }
            }
            LogItem::ShellOutput {
                id,
                turn_id,
                text,
                exit_code,
            } => {
                self.shell_output(&id, &turn_id, Part::Output { text, exit_code });
            }
            LogItem::AssistantPart {
                message_id,
                part,
                turn_id,
                created_at_ms,
                error,
            } => {
                let part = redact_part(part);
                // Old turns carry no request id: pass a turn that is never current.
                let current = self.current_turn.take();
                self.assistant_part(
                    message_id,
                    part,
                    turn_id,
                    created_at_ms,
                    error,
                    &mut ignored,
                );
                self.current_turn = current;
            }
            LogItem::Backfill(item) => self.on_backfill(*item),
            LogItem::TurnStarted { .. }
            | LogItem::TurnEnded { .. }
            | LogItem::CommandEnded
            | LogItem::UnknownCommand { .. }
            | LogItem::Queued { .. }
            | LogItem::Command { .. }
            | LogItem::LeftInInput
            | LogItem::Problem { .. }
            | LogItem::ToolResult { .. } => {}
        }
    }

    pub fn on_process_exit(&mut self, now_ms: i64) -> Vec<Out> {
        let mut out = Vec::new();
        if self.exited {
            return out;
        }
        self.exited = true;
        self.delivered.clear();
        self.delivery_hold = false;
        self.status.menu = false;
        self.set_status(State::Unknown, None, now_ms, &mut out);
        let request_id = self.pending.take().map(|p| p.request_id);
        if let Some(r) = &request_id {
            self.record(r, RequestState::Failed("the agent exited".into()));
        }
        out.push(Out::Error {
            text: "the agent exited".into(),
            request_id,
        });
        out
    }
}

#[cfg(test)]
#[path = "session_mid_turn_tests.rs"]
mod mid_turn_tests;

#[cfg(test)]
#[path = "session_command_tests.rs"]
mod command_tests;

#[cfg(test)]
#[path = "session_shell_tests.rs"]
mod shell_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_restored_session_continues_with_its_status_and_history() {
        let mut first = ChatSession::new("g1".into(), 0);
        first.on_event(started(), 1, 0);
        first.on_log(
            LogItem::UserMessage {
                id: "u1".into(),
                turn_id: "t1".into(),
                text: "hello".into(),
                created_at_ms: 2,
            },
            2,
            0,
        );
        first.on_log(
            LogItem::TurnEnded {
                turn_id: "t1".into(),
                outcome: Outcome::Done,
                at_ms: 3,
            },
            3,
            1,
        );
        let snapshot = first.snapshot(50, 1024 * 1024);
        let wire: ChatSnapshot =
            serde_json::from_str(&serde_json::to_string(&snapshot).unwrap()).unwrap();
        let mut restored = ChatSession::restore("g2".into(), wire);
        assert_eq!(restored.generation(), "g2");
        assert_eq!(restored.status().state, State::Ready);
        assert_eq!(restored.history(None, 50, 1024 * 1024).len(), 1);
        // A new prompt is accepted at once (ready, no draft).
        assert!(restored.submit("r1", "g2", "next", 1, false).is_ok());
    }
    #[test]
    fn a_wait_held_past_its_turn_survives_a_snapshot() {
        // Codex's approval outlasted the turn; a new broker restores the
        // session from the worker's snapshot: still waiting, no prompt.
        let mut s = ready();
        s.on_log(
            LogItem::TurnStarted {
                turn_id: "t1".into(),
                by_user: true,
            },
            2,
            0,
        );
        s.on_event(
            AgentEvent::WaitingForPermission {
                detail: "approve in the terminal".into(),
                outlasts_turn: true,
            },
            3,
            0,
        );
        s.on_log(
            LogItem::TurnEnded {
                turn_id: "t1".into(),
                outcome: Outcome::Done,
                at_ms: 4,
            },
            4,
            0,
        );
        assert_eq!(s.status().state, State::Waiting);
        let wire: ChatSnapshot =
            serde_json::from_str(&serde_json::to_string(&s.snapshot(50, 1 << 20)).unwrap())
                .unwrap();
        let mut restored = ChatSession::restore("g2".into(), wire);
        assert_eq!(restored.status().state, State::Waiting);
        let r = restored.submit("r1", "g2", "next", 0, false);
        assert!(
            matches!(&r, Err(outs) if outs.iter().any(|o| matches!(o, Out::Error { .. }))),
            "{r:?}"
        );
        // the wait ends: ready (its turn is over)
        restored.on_event(AgentEvent::ToolFinished, 5, 0);
        assert_eq!(restored.status().state, State::Ready);
        let r = restored.submit("r2", "g2", "next", 0, false);
        assert!(r.is_ok(), "{r:?}");
    }

    use std::path::PathBuf;

    fn started() -> AgentEvent {
        AgentEvent::SessionStarted {
            session_id: "s".into(),
            log_path: PathBuf::from("/x"),
            source: "startup".into(),
            same_log: false,
        }
    }
    fn ready() -> ChatSession {
        let mut s = ChatSession::new("g1".into(), 0);
        s.on_event(started(), 1, 0);
        s
    }

    #[test]
    fn late_initial_start_hook_does_not_consume_a_terminal_draft() {
        let mut s = ChatSession::new("g1".into(), 0);
        s.on_event(started(), 1, 3);
        assert_eq!(s.status().state, State::Ready);
        assert!(s.has_unsent_input(3));
        assert!(s.submit("r", "g1", "remote prompt", 3, false).is_err());
    }

    /// A command of the agent's own that ended leaves no draft of it, only
    /// what was typed since.
    #[test]
    fn a_command_that_ended_is_no_draft() {
        let mut s = ready();
        assert!(s.has_unsent_input(7));
        s.on_log(LogItem::CommandEnded, 2, 7);
        assert!(!s.has_unsent_input(7) && s.has_unsent_input(8));
        assert!(s.submit("r", "g1", "remote prompt", 7, false).is_ok());
        // One of a log read back says nothing of the input.
        let mut s = ready();
        s.on_log(LogItem::Backfill(Box::new(LogItem::CommandEnded)), 2, 7);
        assert!(s.has_unsent_input(7));
        // Nor does one before the session starts.
        let mut s = ChatSession::new("g1".into(), 0);
        s.on_log(LogItem::CommandEnded, 2, 7);
        assert_eq!(s.input_mark, 0);
    }

    /// Before the session starts, keys that answer a question of the agent's
    /// are no draft, and typed text is.
    #[test]
    fn keys_that_answer_a_question_before_the_start_are_no_draft() {
        const DOWN: &[u8] = b"\x1b[B";
        const PASTE: &[u8] = b"\x1b[200~fix\x1b[201~";
        for (typed, draft) in [
            (&[DOWN, b"\r"][..], false),
            (&[b"1"], false),
            (&[b"\x1bOB\r", b"\t", b" ", b"\r", b"2", b"\r"], false),
            // An earlier prompt recalled, an image pasted, a new line.
            (&[b"\r", b"\x1b[A"], true),
            (&[b"\r", b"\x16"], true),
            (&[b"\r", b"\x1b\r"], true),
            (&[DOWN, b"\r", b"fix"], true),
            (&[b"\r", b"f", b"1"], true),
            (&[b"\r", PASTE], true),
            (&[b"\r", "修".as_bytes()], true),
            // Maybe a prompt, whose turn isn't seen yet.
            (&[b"\r", b"fix", b"\r", DOWN, b"\r"], true),
            (&[b"\r", b"fix\r"], true),
        ] {
            let mut s = ChatSession::new("g1".into(), 0);
            let mut count = 0;
            for bytes in typed {
                count += 1;
                s.on_input(bytes, count);
            }
            s.on_event(started(), 1, count);
            assert_eq!(s.has_unsent_input(count), draft, "{typed:?}");
        }
        // Once it runs, any key may be one.
        let mut s = ready();
        s.on_input(b"\r", 1);
        assert!(s.has_unsent_input(1));
    }
    fn user(id: &str, turn: &str, text: &str) -> LogItem {
        LogItem::UserMessage {
            id: id.into(),
            turn_id: turn.into(),
            text: text.into(),
            created_at_ms: 5,
        }
    }
    fn text_part(id: &str, t: &str) -> Part {
        Part::Text {
            id: id.into(),
            markdown: t.into(),
        }
    }
    fn asst(mid: &str, part: Part, turn: &str) -> LogItem {
        LogItem::AssistantPart {
            message_id: mid.into(),
            part,
            turn_id: turn.into(),
            created_at_ms: 6,
            error: false,
        }
    }
    fn end(turn: &str, outcome: Outcome) -> LogItem {
        LogItem::TurnEnded {
            turn_id: turn.into(),
            outcome,
            at_ms: 6,
        }
    }
    fn completes(outs: &[Out]) -> Vec<&Out> {
        outs.iter()
            .filter(|o| matches!(o, Out::Complete { .. }))
            .collect()
    }
    fn err_text(r: Result<String, Vec<Out>>) -> String {
        match r.unwrap_err().remove(0) {
            Out::Error { text, .. } => text,
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn an_approval_card_is_one_message_replaced_as_its_state_changes() {
        use crate::chat::adapter::{ApprovalCard, ApprovalCardState};
        let mut s = ready();
        let card = |state| ApprovalCard {
            id: "approval".into(),
            approval_id: "a1".into(),
            tool: "Bash".into(),
            summary: "npm test".into(),
            always_rules: vec![],
            state,
            rule_id: None,
            note: None,
            reason: None,
            questions: None,
            plan: None,
            answers: None,
        };
        let Out::Message(first) = s.approval_card(card(ApprovalCardState::Pending), 5) else {
            panic!()
        };
        assert_eq!(first.message_id, "approval-a1");
        assert_eq!(first.role, Role::Assistant);
        let Out::Message(again) = s.approval_card(card(ApprovalCardState::Denied), 9) else {
            panic!()
        };
        assert_eq!(again.message_id, first.message_id);
        assert_eq!(again.created_at_ms, 5, "the same message");
        let history = s.history(None, 50, 1 << 20);
        let cards: Vec<&ChatMessage> = history
            .iter()
            .filter(|m| m.message_id == "approval-a1")
            .collect();
        assert_eq!(cards.len(), 1);
        assert_eq!(
            cards[0].parts,
            vec![Part::Approval(card(ApprovalCardState::Denied))]
        );
        // What ended while no runtime ran is closed; what still waits isn't.
        for id in ["a2", "a3"] {
            let approval_id = id.into();
            let pending = card(ApprovalCardState::Pending);
            s.approval_card(
                ApprovalCard {
                    approval_id,
                    ..pending
                },
                9,
            );
        }
        let changed = s.close_pending_cards(&["a3".into()], "gone");
        let [message] = &changed[..] else {
            panic!("{changed:?}")
        };
        assert_eq!(message.message_id, "approval-a2");
        let Part::Approval(closed) = &message.parts[0] else {
            panic!()
        };
        assert_eq!(closed.state, ApprovalCardState::Closed);
        assert_eq!(closed.note.as_deref(), Some("gone"));
    }

    #[test]
    fn a_log_turn_start_means_working() {
        let start = || LogItem::TurnStarted {
            turn_id: "t".into(),
            by_user: true,
        };
        let mut s = ChatSession::new("g".into(), 0);
        assert!(s.on_log(start(), 1, 0).is_empty(), "not started yet");
        s.on_event(started(), 2, 0);
        s.on_backfill(start());
        assert_eq!(s.status().state, State::Ready, "history only");
        assert_eq!(
            s.on_log(start(), 3, 0),
            vec![Out::Status(Status {
                state: State::Working,
                since_ms: 3,
                detail: None,
                menu: false,
            })]
        );
        // a turn without a prompt (compaction): no Complete, ready again
        let o = s.on_log(end("t", Outcome::Done), 4, 0);
        assert!(
            !o.iter().any(|o| matches!(o, Out::Complete { .. })),
            "{o:?}"
        );
        assert_eq!(s.status().state, State::Ready);
        assert!(s.history(None, 50, 1 << 20).is_empty());
        // a prompted turn still completes
        s.on_log(user("u1", "t2", "go"), 5, 0);
        let o = s.on_log(end("t2", Outcome::Done), 6, 0);
        assert!(o.contains(&Out::Complete {
            turn_id: "t2".into(),
            request_id: None,
            outcome: Outcome::Done
        }));
    }

    #[test]
    fn a_local_prompt_from_before_the_paste_never_satisfies_a_remote_one() {
        let hook = |turn: &str, text: &str, at: i64| AgentEvent::PromptSubmitted {
            text: text.into(),
            turn_id: Some(turn.into()),
            at_ms: Some(at),
        };
        let user_at = |id: &str, turn: &str, text: &str, at: i64| LogItem::UserMessage {
            id: id.into(),
            turn_id: turn.into(),
            text: text.into(),
            created_at_ms: at,
        };
        let accepted = |o: &[Out]| o.iter().any(|o| matches!(o, Out::Accepted { .. }));
        // Hook first: the same text typed in the terminal just before the
        // paste (its hook and log entry predate it) is a local turn.
        let mut s = ready();
        s.submit("r", "g1", "go", 0, false).unwrap();
        s.mark_pasted("r", Instant::now(), 1000);
        assert!(!accepted(&s.on_event(hook("L", "go", 990), 2, 0)));
        let o = s.on_log(user_at("uL", "L", "go", 995), 3, 0);
        assert!(!accepted(&o));
        assert!(o.iter().any(|o| matches!(o, Out::Message(m)
            if m.origin == Some(Origin::Local) && m.request_id.is_none())));
        // The remote prompt's own records come after it.
        assert!(!accepted(&s.on_event(hook("R", "go", 1010), 4, 0)));
        let o = s.on_log(user_at("uR", "R", "go", 1020), 5, 0);
        assert!(o.contains(&Out::Accepted {
            request_id: "r".into()
        }));
        // Log first (the hook's turn not known yet): the same.
        let mut s = ready();
        s.submit("r", "g1", "go", 0, false).unwrap();
        s.mark_pasted("r", Instant::now(), 1000);
        let o = s.on_log(user_at("uL", "L", "go", 999), 2, 0);
        assert!(!accepted(&o));
        assert!(
            o.iter()
                .any(|o| matches!(o, Out::Message(m) if m.request_id.is_none()))
        );
        assert!(!accepted(&s.on_event(hook("L", "go", 998), 3, 0)));
        s.on_log(user_at("uR", "R", "go", 1001), 4, 0);
        assert!(accepted(&s.on_event(hook("R", "go", 1000), 5, 0)));
        // Only the first turn from after the paste: another prompt there
        // means the pasted one wasn't submitted (yet); a later turn with
        // its text is not paired.
        let mut s = ready();
        s.submit("r", "g1", "go", 0, false).unwrap();
        s.mark_pasted("r", Instant::now(), 1000);
        s.on_event(hook("X", "other", 1005), 2, 0);
        s.on_log(user_at("uX", "X", "other", 1006), 3, 0);
        s.on_event(hook("Y", "go", 1010), 4, 0);
        let o = s.on_log(user_at("uY", "Y", "go", 1011), 5, 0);
        assert!(!accepted(&o));
        assert!(
            o.iter()
                .any(|o| matches!(o, Out::Message(m) if m.request_id.is_none()))
        );
    }

    #[test]
    fn a_whole_second_time_counts_to_the_end_of_its_second() {
        let mut s = ready();
        s.submit("r", "g1", "go", 0, false).unwrap();
        s.mark_pasted("r", Instant::now(), 2500);
        // a filesystem keeping seconds: the hook's file says 2000
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "go".into(),
                turn_id: None,
                at_ms: Some(2000),
            },
            1,
            0,
        );
        let o = s.on_log(
            LogItem::UserMessage {
                id: "u".into(),
                turn_id: "t".into(),
                text: "go".into(),
                created_at_ms: 2501,
            },
            2,
            0,
        );
        assert!(o.contains(&Out::Accepted {
            request_id: "r".into()
        }));
    }

    #[test]
    fn acceptance_needs_the_hooks_turn() {
        let hook = |turn: &str| AgentEvent::PromptSubmitted {
            text: "go".into(),
            turn_id: Some(turn.into()),
            at_ms: None,
        };
        let mut s = ChatSession::new("g".into(), 0);
        s.on_event(started(), 1, 0);
        s.submit("r", "g", "go", 0, false).unwrap();
        // the remote prompt's hook names turn R; a local prompt with the
        // same text logged in turn L is not it
        s.on_event(hook("R"), 2, 0);
        let o = s.on_log(user("uL", "L", "go"), 3, 0);
        assert!(!o.iter().any(|o| matches!(o, Out::Accepted { .. })));
        assert!(o.iter().any(|o| matches!(o, Out::Message(m)
            if m.origin == Some(Origin::Local) && m.request_id.is_none())));
        let o = s.on_log(user("uR", "R", "go"), 4, 0);
        assert!(o.contains(&Out::Accepted {
            request_id: "r".into()
        }));
        // log first: the hook must name the logged turn
        let mut s = ChatSession::new("g".into(), 0);
        s.on_event(started(), 1, 0);
        s.submit("r", "g", "go", 0, false).unwrap();
        s.on_log(user("uR", "R", "go"), 2, 0);
        let o = s.on_event(hook("L"), 3, 0);
        assert!(!o.iter().any(|o| matches!(o, Out::Accepted { .. })));
        let o = s.on_event(hook("R"), 4, 0);
        assert!(o.contains(&Out::Accepted {
            request_id: "r".into()
        }));
    }

    #[test]
    fn prompts_compare_whitespace_blind() {
        assert!(same_prompt("a b\nc ", "a b\nc"));
        assert!(same_prompt("two\nlines", "two\n\nlines"));
        assert!(!same_prompt("ab", "a c"));
        // whitespace runs are one space, never nothing
        assert!(!same_prompt("ab", "a b"));
        assert!(same_prompt("a  b", "a\n\tb"));
        // Sent with the backslash Claude would add, and read without it.
        assert!(same_prompt("a <\\pasted_content>", "a <pasted_content>"));
        assert!(same_prompt("a <\\/pasted_content>", "a </pasted_content>"));
    }

    #[test]
    fn status_table() {
        let mut s = ChatSession::new("g".into(), 0);
        assert_eq!(s.status().state, State::Unknown);
        // events before a session started do not change status
        assert!(s.on_event(AgentEvent::ToolStarted, 1, 0).is_empty());
        // a turn end before the session started neither sets Ready nor the input mark
        assert!(
            s.on_event(AgentEvent::TurnEnded { at_ms: None }, 1, 9)
                .is_empty()
        );
        assert!(s.on_log(end("t", Outcome::Done), 1, 9).is_empty());
        assert_eq!(s.status().state, State::Unknown);
        assert!(
            s.on_event(
                AgentEvent::PromptSubmitted {
                    text: "x".into(),
                    turn_id: None,
                    at_ms: None,
                },
                1,
                0
            )
            .is_empty()
        );
        let o = s.on_event(started(), 10, 0);
        assert_eq!(
            o,
            vec![Out::Status(Status {
                state: State::Ready,
                since_ms: 10,
                detail: None,
                menu: false,
            })]
        );
        // repeated Ready is no change
        assert!(
            s.on_event(AgentEvent::TurnEnded { at_ms: None }, 11, 0)
                .is_empty()
        );
        assert_eq!(s.status().since_ms, 10);
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "x".into(),
                turn_id: None,
                at_ms: None,
            },
            20,
            0,
        );
        assert_eq!(
            (s.status().state, s.status().since_ms),
            (State::Working, 20)
        );
        assert!(s.on_event(AgentEvent::ToolStarted, 21, 0).is_empty());
        // ToolFinished while Working changes nothing
        assert!(s.on_event(AgentEvent::ToolFinished, 22, 0).is_empty());
        let o = s.on_event(
            AgentEvent::WaitingForPermission {
                detail: "raw secret text".into(),
                outlasts_turn: false,
            },
            30,
            0,
        );
        assert_eq!(s.status().state, State::Waiting);
        assert_eq!(
            s.status().detail.as_deref(),
            Some("approve in the terminal")
        );
        assert_eq!(o.len(), 1);
        // approval given: the tool finished, the agent works again
        s.on_event(AgentEvent::ToolFinished, 31, 0);
        assert_eq!(
            (s.status().state, s.status().since_ms),
            (State::Working, 31)
        );
        assert_eq!(s.status().detail, None);
        s.on_event(AgentEvent::TurnEnded { at_ms: None }, 40, 0);
        assert_eq!((s.status().state, s.status().since_ms), (State::Ready, 40));
        assert_eq!(s.status().detail, None);
        assert_eq!(s.heartbeat(), Out::Status(s.status().clone()));
    }

    #[test]
    fn turn_end_from_hook_and_log_completes_once() {
        // log-then-hook (the App's order)
        let mut s = ready();
        s.on_log(user("u1", "t1", "hi"), 2, 0);
        s.on_event(AgentEvent::ToolStarted, 3, 0);
        let o = s.on_log(end("t1", Outcome::Done), 4, 0);
        assert_eq!(completes(&o).len(), 1);
        assert!(completes(&s.on_event(AgentEvent::TurnEnded { at_ms: None }, 4, 0)).is_empty());
        // hook-first
        s.on_log(user("u2", "t2", "again"), 5, 0);
        let o = s.on_event(AgentEvent::TurnEnded { at_ms: None }, 6, 0);
        assert_eq!(
            completes(&o),
            vec![&Out::Complete {
                turn_id: "t2".into(),
                request_id: None,
                outcome: Outcome::Done
            }]
        );
        assert!(completes(&s.on_log(end("t2", Outcome::Interrupted), 6, 0)).is_empty());
    }

    #[test]
    fn problem_items_produce_no_output() {
        let mut s = ready();
        let p = LogItem::Problem {
            detail: "bad".into(),
            fatal: false,
        };
        assert!(s.on_log(p, 2, 0).is_empty());
    }

    #[test]
    fn late_turn_end_completes_a_request_whose_delivery_was_unknown() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "go");
        let t = Instant::now();
        s.tick(t);
        s.tick(t + Duration::from_secs(11));
        // the transcript proves delivery after all
        s.on_log(user("u1", "t1", "go"), 20, 0);
        let o = s.on_log(end("t1", Outcome::Done), 21, 0);
        assert!(matches!(
            completes(&o)[0],
            Out::Complete { request_id: Some(r), .. } if r == "r1"
        ));
        let again = s.submit("r1", "g1", "go", 0, false).unwrap_err();
        assert!(matches!(again[1], Out::Complete { .. }));
    }

    #[test]
    fn timed_out_request_only_matches_the_next_user_entry() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "continue");
        let t = Instant::now();
        s.tick(t);
        s.tick(t + Duration::from_secs(11));
        s.on_log(user("u1", "t1", "something else"), 20, 0);
        s.on_log(end("t1", Outcome::Done), 21, 0);
        s.on_log(user("u2", "t2", "continue"), 22, 0);
        let m = s.history(None, 1, usize::MAX).remove(0);
        assert_eq!(m.origin, Some(Origin::Local));
        assert_eq!(m.request_id, None);
    }

    #[test]
    fn oversized_user_message_gets_a_separate_truncated_part() {
        let mut s = ready();
        s.on_log(user("u1", "t1", &"a".repeat(140_000)), 2, 0);
        let m = &s.history(None, 1, usize::MAX)[0];
        assert_eq!(m.parts.len(), 2);
        assert_eq!(m.parts[1].id(), TRUNCATED_ID);
        let room = MAX_MESSAGE_BYTES - ("u1".len() + "t1".len() + "text".len() + PART_OVERHEAD);
        assert!(matches!(&m.parts[0], Part::Text { markdown, .. } if markdown.len() == room));
        assert!(m.bytes() - part_bytes(&m.parts[1]) <= MAX_MESSAGE_BYTES);
    }

    #[test]
    fn turn_end_without_open_turn_emits_no_complete() {
        let mut s = ready();
        assert!(completes(&s.on_event(AgentEvent::TurnEnded { at_ms: None }, 2, 0)).is_empty());
    }

    #[test]
    fn interrupt_outcome_wins() {
        let mut s = ready();
        s.on_log(user("u1", "t1", "hi"), 2, 0);
        let o = s.on_log(end("t1", Outcome::Interrupted), 3, 0);
        assert!(matches!(
            completes(&o)[0],
            Out::Complete {
                outcome: Outcome::Interrupted,
                ..
            }
        ));
        assert!(completes(&s.on_event(AgentEvent::TurnEnded { at_ms: None }, 3, 0)).is_empty());
    }

    fn submit_ok(s: &mut ChatSession, rid: &str, text: &str) {
        assert_eq!(s.submit(rid, "g1", text, 0, false).unwrap(), text);
    }

    /// One pass as the worker and the broker feed it: the hook events but
    /// turn ends, then the log, then the hook turn ends.
    fn pass(s: &mut ChatSession, events: Vec<AgentEvent>, log: Vec<LogItem>, now: i64) -> Vec<Out> {
        let (ends, others): (Vec<_>, Vec<_>) = events
            .into_iter()
            .partition(|e| matches!(e, AgentEvent::TurnEnded { .. }));
        let mut out = Vec::new();
        for e in others {
            out.extend(s.on_event(e, now, 0));
        }
        for item in log {
            out.extend(s.on_log(item, now, 0));
        }
        for e in ends {
            out.extend(s.on_event(e, now, 0));
        }
        out
    }

    fn stop_at(at: i64) -> AgentEvent {
        AgentEvent::TurnEnded { at_ms: Some(at) }
    }

    fn prompt_hook_at(text: &str, at: i64) -> AgentEvent {
        AgentEvent::PromptSubmitted {
            text: text.into(),
            turn_id: None,
            at_ms: Some(at),
        }
    }

    fn user_at(id: &str, turn: &str, text: &str, at: i64) -> LogItem {
        LogItem::UserMessage {
            id: id.into(),
            turn_id: turn.into(),
            text: text.into(),
            created_at_ms: at,
        }
    }

    fn end_at(turn: &str, at: i64) -> LogItem {
        LogItem::TurnEnded {
            turn_id: turn.into(),
            outcome: Outcome::Done,
            at_ms: at,
        }
    }

    /// Turn 1's transcript end makes the session ready before its Stop
    /// hook is read; the next prompt goes in; the next pass reads turn 1's
    /// Stop with turn 2's prompt hook and transcript entry. That Stop ends
    /// nothing of turn 2, nor makes it ready: turn 2 completes at its own
    /// end. Also on a filesystem keeping whole seconds (the reader counts
    /// an event's time to the end of its second), where turn 1's Stop and
    /// turn 2's entry share a second.
    #[test]
    fn a_stop_read_after_the_next_prompt_began_ends_nothing_of_it() {
        for whole_seconds in [false, true] {
            let file = |at: i64| file_time(at, whole_seconds);
            let mut s = ready();
            submit_ok(&mut s, "r1", "first");
            s.mark_pasted("r1", Instant::now(), 1_000);
            let o = pass(
                &mut s,
                vec![prompt_hook_at("first", file(1_010))],
                vec![user_at("u1", "t1", "first", 1_020)],
                1,
            );
            assert!(o.contains(&Out::Accepted {
                request_id: "r1".into()
            }));
            // Pass 1: the transcript's end of turn 1, its Stop not read yet.
            let o = pass(&mut s, vec![], vec![end_at("t1", 1_500)], 2);
            assert_eq!(completes(&o).len(), 1, "{o:?}");
            assert_eq!(s.status().state, State::Ready);
            submit_ok(&mut s, "r2", "second");
            s.mark_pasted("r2", Instant::now(), 1_600);
            // Pass 2: turn 1's Stop, turn 2's prompt hook and entry.
            let o = pass(
                &mut s,
                vec![stop_at(file(1_550)), prompt_hook_at("second", file(1_650))],
                vec![user_at("u2", "t2", "second", 1_700)],
                3,
            );
            assert!(
                o.contains(&Out::Accepted {
                    request_id: "r2".into()
                }),
                "{o:?}"
            );
            assert!(
                completes(&o).is_empty(),
                "whole seconds {whole_seconds}: {o:?}"
            );
            assert_eq!(
                s.status().state,
                State::Working,
                "whole seconds {whole_seconds}"
            );
            assert_eq!(s.current_request_id(), Some("r2"));
            // Turn 2's own end completes it, once.
            let o = pass(
                &mut s,
                vec![stop_at(file(4_010))],
                vec![end_at("t2", 4_000)],
                4,
            );
            assert_eq!(
                completes(&o),
                vec![&Out::Complete {
                    turn_id: "t2".into(),
                    request_id: Some("r2".into()),
                    outcome: Outcome::Done
                }]
            );
            assert_eq!(s.status().state, State::Ready);
        }
    }

    /// A turn's own Stop is never dropped: in the same second as its
    /// prompt on a filesystem keeping whole seconds (no earlier turn's Stop
    /// is unread), and without any transcript end.
    #[test]
    fn a_turns_own_stop_in_the_same_second_still_completes_it() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "quick");
        s.mark_pasted("r1", Instant::now(), 1_000);
        pass(
            &mut s,
            vec![prompt_hook_at("quick", 1_999)],
            vec![user_at("u1", "t1", "quick", 1_100)],
            1,
        );
        let o = pass(&mut s, vec![stop_at(1_999)], vec![], 2);
        assert_eq!(
            completes(&o),
            vec![&Out::Complete {
                turn_id: "t1".into(),
                request_id: Some("r1".into()),
                outcome: Outcome::Done
            }]
        );
        assert_eq!(s.status().state, State::Ready);
        // Its transcript end, read later, completes nothing more; a Stop
        // after the turn's start completes the next turn at once.
        assert!(completes(&pass(&mut s, vec![], vec![end_at("t1", 1_200)], 3)).is_empty());
        pass(&mut s, vec![], vec![user_at("u2", "t2", "next", 2_500)], 4);
        let o = pass(&mut s, vec![stop_at(2_600)], vec![], 5);
        assert_eq!(completes(&o).len(), 1, "{o:?}");
    }

    /// Some `Out::Status` in `outs` says ready.
    fn says_ready(outs: &[Out]) -> bool {
        outs.iter()
            .any(|o| matches!(o, Out::Status(st) if st.state == State::Ready))
    }

    /// The time an event file shows for `at` (unix ms): on a filesystem
    /// keeping whole seconds the reader counts it to the end of its second.
    fn file_time(at: i64, whole_seconds: bool) -> i64 {
        if whole_seconds {
            at / 1000 * 1000 + 999
        } else {
            at
        }
    }

    /// A session in turn 1 (`t1`), the remote prompt `r1`'s, accepted.
    fn in_turn_one(whole_seconds: bool) -> ChatSession {
        let mut s = ready();
        submit_ok(&mut s, "r1", "first");
        s.mark_pasted("r1", Instant::now(), 1_000);
        let o = pass(
            &mut s,
            vec![prompt_hook_at("first", file_time(1_010, whole_seconds))],
            vec![user_at("u1", "t1", "first", 1_020)],
            1,
        );
        assert!(o.contains(&Out::Accepted {
            request_id: "r1".into()
        }));
        s
    }

    /// Turn 2's entry (its prompt `text`), then its own end: it completes
    /// once (with `r2` when it was a chat prompt), and only then is the
    /// session ready.
    fn turn_two_runs_to_its_end(
        s: &mut ChatSession,
        text: &str,
        remote: bool,
        whole_seconds: bool,
        case: &str,
    ) {
        let o = pass(s, vec![], vec![user_at("u2", "t2", text, 2_700)], 10);
        assert_eq!(
            o.contains(&Out::Accepted {
                request_id: "r2".into()
            }),
            remote,
            "{case}: {o:?}"
        );
        assert!(!says_ready(&o), "{case}: {o:?}");
        assert_eq!(s.status().state, State::Working, "{case}");
        assert_eq!(s.current_turn_id(), Some("t2"), "{case}");
        let o = pass(
            s,
            vec![stop_at(file_time(5_010, whole_seconds))],
            vec![end_at("t2", 5_000)],
            11,
        );
        assert_eq!(
            completes(&o),
            vec![&Out::Complete {
                turn_id: "t2".into(),
                request_id: remote.then(|| "r2".to_string()),
                outcome: Outcome::Done
            }],
            "{case}"
        );
        assert_eq!(s.status().state, State::Ready, "{case}");
    }

    /// #126: turn 1's transcript end made the session ready before its
    /// Stop hook was read; the next prompt went in. One pass reads turn 1's
    /// Stop with turn 2's prompt hook, before turn 2's transcript entry
    /// (Claude runs the hook before it writes the entry, so no turn start
    /// is known yet); the next pass reads the entry. That Stop ends
    /// nothing: the session stays working throughout, and a chat prompt in
    /// between is refused. Turn 2 sent from chat or typed in the terminal
    /// (then no chat prompt waits for acceptance, so only the status
    /// refuses one); also on a filesystem keeping whole seconds, where turn
    /// 1's Stop and turn 2's hook share a second.
    #[test]
    fn a_stop_read_with_the_next_prompts_hook_before_its_entry_keeps_it_working() {
        for whole_seconds in [false, true] {
            for remote in [true, false] {
                let case = format!("whole seconds {whole_seconds}, remote {remote}");
                let mut s = in_turn_one(whole_seconds);
                // Turn 1's transcript end, its Stop not read yet.
                let o = pass(&mut s, vec![], vec![end_at("t1", 1_500)], 2);
                assert_eq!(completes(&o).len(), 1, "{case}: {o:?}");
                assert_eq!(s.status().state, State::Ready, "{case}");
                if remote {
                    submit_ok(&mut s, "r2", "second");
                    s.mark_pasted("r2", Instant::now(), 1_600);
                }
                // Turn 1's Stop and turn 2's prompt hook; no entry yet.
                let o = pass(
                    &mut s,
                    vec![
                        stop_at(file_time(1_550, whole_seconds)),
                        prompt_hook_at("second", file_time(1_650, whole_seconds)),
                    ],
                    vec![],
                    3,
                );
                assert!(completes(&o).is_empty(), "{case}: {o:?}");
                assert!(!says_ready(&o), "{case}: {o:?}");
                assert_eq!(s.status().state, State::Working, "{case}");
                let r = s.submit("r3", "g1", "third", 0, false);
                assert!(
                    matches!(&r, Err(outs) if matches!(outs.as_slice(),
                        [Out::Error { text, .. }] if text == "the agent is busy; wait for the current turn to finish")),
                    "{case}: {r:?}"
                );
                turn_two_runs_to_its_end(&mut s, "second", remote, whole_seconds, &case);
            }
        }
    }

    /// The same race with turn 1's transcript end read in that pass too (a
    /// prompt queued in the terminal goes in as the turn ends), with or
    /// without turn 2's entry, or with turn 1 interrupted (no Stop): turn
    /// 1's end completes it, but makes nothing ready while turn 2's prompt,
    /// which went in after it, waits for its entry. Also when turn 2's
    /// prompt is turn 1's again (`continue` twice): the hook is still a new
    /// prompt's, not turn 1's own read late.
    #[test]
    fn a_turn_end_read_with_the_next_prompts_hook_keeps_it_working() {
        for whole_seconds in [false, true] {
            for second in ["second", "first"] {
                for (outcome, entry_too) in [
                    (Outcome::Done, false),
                    (Outcome::Done, true),
                    (Outcome::Interrupted, false),
                ] {
                    let case = format!(
                        "whole seconds {whole_seconds}, prompt 2 {second:?}, {outcome:?}, entry {entry_too}"
                    );
                    let mut s = in_turn_one(whole_seconds);
                    // Claude fires no Stop for an interrupted turn.
                    let mut events = Vec::new();
                    if outcome == Outcome::Done {
                        events.push(stop_at(file_time(1_550, whole_seconds)));
                    }
                    events.push(prompt_hook_at(second, file_time(1_650, whole_seconds)));
                    let mut log = vec![LogItem::TurnEnded {
                        turn_id: "t1".into(),
                        outcome,
                        at_ms: 1_500,
                    }];
                    if entry_too {
                        log.push(user_at("u2", "t2", second, 1_700));
                    }
                    let o = pass(&mut s, events, log, 2);
                    assert_eq!(
                        completes(&o),
                        vec![&Out::Complete {
                            turn_id: "t1".into(),
                            request_id: Some("r1".into()),
                            outcome
                        }],
                        "{case}"
                    );
                    assert!(!says_ready(&o), "{case}: {o:?}");
                    assert_eq!(s.status().state, State::Working, "{case}");
                    assert!(s.submit("r3", "g1", "third", 0, false).is_err(), "{case}");
                    if entry_too {
                        assert_eq!(s.current_turn_id(), Some("t2"), "{case}");
                        let o = pass(
                            &mut s,
                            vec![stop_at(file_time(5_010, whole_seconds))],
                            vec![end_at("t2", 5_000)],
                            11,
                        );
                        assert_eq!(completes(&o).len(), 1, "{case}: {o:?}");
                        assert_eq!(s.status().state, State::Ready, "{case}");
                    } else {
                        turn_two_runs_to_its_end(&mut s, second, false, whole_seconds, &case);
                    }
                }
            }
        }
    }

    /// A genuine turn end is never dropped. Turn 1's own Stop read alone
    /// ends it and completes its prompt's receipt, as before; read in one
    /// pass with the next prompt's hook, before that prompt's entry, it
    /// still ends turn 1 and completes its receipt, and only the status
    /// stays with turn 2 (working). A prompt hook whose entry never comes
    /// (a prompt blocked by a hook) holds no end recorded after it.
    #[test]
    fn a_turns_own_stop_still_ends_it_with_the_next_prompts_hook_pending() {
        let r1_done = Out::Complete {
            turn_id: "t1".into(),
            request_id: Some("r1".into()),
            outcome: Outcome::Done,
        };
        for whole_seconds in [false, true] {
            let case = format!("whole seconds {whole_seconds}");
            // Alone.
            let mut s = in_turn_one(whole_seconds);
            let o = pass(
                &mut s,
                vec![stop_at(file_time(1_500, whole_seconds))],
                vec![],
                2,
            );
            assert_eq!(completes(&o), vec![&r1_done], "{case}");
            assert_eq!(s.status().state, State::Ready, "{case}");
            // Its transcript end, read later, completes nothing more.
            let o = pass(&mut s, vec![], vec![end_at("t1", 1_400)], 3);
            assert!(completes(&o).is_empty(), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Ready, "{case}");

            // With the next prompt's hook (its transcript end not read).
            let mut s = in_turn_one(whole_seconds);
            let o = pass(
                &mut s,
                vec![
                    stop_at(file_time(1_500, whole_seconds)),
                    prompt_hook_at("second", file_time(2_650, whole_seconds)),
                ],
                vec![],
                2,
            );
            assert_eq!(completes(&o), vec![&r1_done], "{case}");
            assert!(!says_ready(&o), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Working, "{case}");
            // Its transcript end, read later, changes nothing.
            let o = pass(&mut s, vec![], vec![end_at("t1", 1_400)], 3);
            assert!(completes(&o).is_empty() && !says_ready(&o), "{case}: {o:?}");
            turn_two_runs_to_its_end(&mut s, "second", false, whole_seconds, &case);

            // A prompt hook with no entry, then turn 1's own end after it.
            let mut s = in_turn_one(whole_seconds);
            let o = pass(
                &mut s,
                vec![prompt_hook_at("blocked", file_time(1_300, whole_seconds))],
                vec![],
                2,
            );
            assert!(o.is_empty(), "{case}: {o:?}");
            let o = pass(
                &mut s,
                vec![stop_at(file_time(2_510, whole_seconds))],
                vec![end_at("t1", 2_500)],
                3,
            );
            assert_eq!(completes(&o), vec![&r1_done], "{case}");
            assert_eq!(s.status().state, State::Ready, "{case}");
        }
    }

    type Pass = (Vec<AgentEvent>, Vec<LogItem>);

    /// What a pass decides: the turns it completed (and how), and the
    /// status after it.
    fn decided(
        s: &mut ChatSession,
        (events, log): &Pass,
        now: i64,
    ) -> (Vec<(String, Outcome)>, State) {
        let done = pass(s, events.clone(), log.clone(), now)
            .into_iter()
            .filter_map(|o| match o {
                Out::Complete {
                    turn_id, outcome, ..
                } => Some((turn_id, outcome)),
                _ => None,
            })
            .collect();
        (done, s.status().state)
    }

    /// The worker's chat snapshot as it reaches a broker.
    fn over_the_wire(worker: &ChatSession) -> ChatSnapshot {
        let json = serde_json::to_string(&worker.snapshot(500, 1 << 20)).unwrap();
        serde_json::from_str(&json).unwrap()
    }

    /// Checks that a broker adopting the worker after any of `passes`
    /// (`restore`), or catching up after losing that pass (`catch_up`),
    /// decides as the worker from then on; returns the worker's decisions.
    fn brokers_decide_as_the_worker(
        passes: &[Pass],
        case: &str,
    ) -> Vec<(Vec<(String, Outcome)>, State)> {
        let mut worker = ready();
        let all: Vec<_> = passes
            .iter()
            .enumerate()
            .map(|(i, p)| decided(&mut worker, p, i as i64))
            .collect();
        for adopt in 1..passes.len() {
            for caught_up in [false, true] {
                let case = format!("{case}, adopted after pass {adopt}, caught up {caught_up}");
                let mut worker = ready();
                let mut broker = if caught_up {
                    // Restored a pass earlier; that pass was lost on the
                    // way, so the broker reloads the worker's history and
                    // catches up with its state.
                    for (i, p) in passes[..adopt - 1].iter().enumerate() {
                        decided(&mut worker, p, i as i64);
                    }
                    let mut broker = ChatSession::restore("g2".into(), over_the_wire(&worker));
                    decided(&mut worker, &passes[adopt - 1], adopt as i64 - 1);
                    let snapshot = over_the_wire(&worker);
                    broker.reload(snapshot.history.clone());
                    broker.catch_up(&snapshot);
                    broker
                } else {
                    for (i, p) in passes[..adopt].iter().enumerate() {
                        decided(&mut worker, p, i as i64);
                    }
                    ChatSession::restore("g2".into(), over_the_wire(&worker))
                };
                assert_eq!(broker.status(), worker.status(), "{case}");
                for (i, p) in passes.iter().enumerate().skip(adopt) {
                    let w = decided(&mut worker, p, i as i64);
                    let b = decided(&mut broker, p, i as i64);
                    assert_eq!(b, w, "{case}, pass {i}");
                    assert_eq!(w, all[i], "{case}, pass {i}");
                }
            }
        }
        all
    }

    /// A broker that adopts the worker mid-race decides as the worker does,
    /// on a filesystem keeping whole seconds: the mark of a turn whose
    /// transcript end was read and its Stop not yet goes with the snapshot
    /// (`restore`), and with the catch-up after the broker lost a pass on
    /// the way (`catch_up`). The races: turn 1's Stop read with turn 2's
    /// prompt hook before turn 2's entry (#126), or with that entry too, in
    /// its second (#125: only the mark tells that Stop is turn 1's). Turns
    /// typed in the terminal (a worker's chat names no request).
    #[test]
    fn a_broker_adopting_the_worker_mid_race_decides_as_it_does() {
        let at = |t: i64| file_time(t, true);
        let start: Pass = (
            vec![prompt_hook_at("first", at(1_010))],
            vec![user_at("u1", "t1", "first", 1_020)],
        );
        let t1_ends: Pass = (vec![], vec![end_at("t1", 1_500)]);
        let stop_and_hook = vec![stop_at(at(1_550)), prompt_hook_at("second", at(1_650))];
        let t2_entry = user_at("u2", "t2", "second", 1_700);
        let t2_ends: Pass = (vec![stop_at(at(5_010))], vec![end_at("t2", 5_000)]);
        let races: [Vec<Pass>; 2] = [
            vec![
                start.clone(),
                t1_ends.clone(),
                (stop_and_hook.clone(), vec![]),
                (vec![], vec![t2_entry.clone()]),
                t2_ends.clone(),
            ],
            vec![start, t1_ends, (stop_and_hook, vec![t2_entry]), t2_ends],
        ];
        for (race, passes) in races.iter().enumerate() {
            // The worker's own decisions: turn 2 runs until its end.
            let mut worker = ready();
            let all: Vec<_> = passes
                .iter()
                .enumerate()
                .map(|(i, p)| decided(&mut worker, p, i as i64))
                .collect();
            let t2_done = all
                .iter()
                .position(|(done, _)| done.contains(&("t2".to_string(), Outcome::Done)));
            assert_eq!(t2_done, Some(passes.len() - 1), "race {race}: {all:?}");
            assert_eq!(all[1].1, State::Ready, "race {race}: {all:?}");
            assert!(
                all[2..passes.len() - 1]
                    .iter()
                    .all(|(_, state)| *state == State::Working),
                "race {race}: {all:?}"
            );
            brokers_decide_as_the_worker(passes, &format!("race {race}"));
        }
    }

    /// An older entry with the waiting hook's prompt, read in the hook's
    /// pass, isn't that hook's entry (a stalled worker: turn 1, `continue`,
    /// ran whole between two passes, and `continue` went in again): it
    /// leaves the hook waiting, so turn 1's end makes nothing ready. On a
    /// filesystem keeping whole seconds turn 2's own entry, in its hook's
    /// second, can't be told from it either: the hook keeps waiting (fail
    /// closed), and only an end after its second makes the session ready.
    #[test]
    fn an_older_entry_with_the_same_prompt_leaves_the_hook_waiting() {
        for whole_seconds in [false, true] {
            let case = format!("whole seconds {whole_seconds}");
            let at = |t: i64| file_time(t, whole_seconds);
            let mut s = ready();
            // Turn 1's hook; its entry not read yet.
            let o = pass(
                &mut s,
                vec![prompt_hook_at("continue", at(1_010))],
                vec![],
                1,
            );
            assert_eq!(s.status().state, State::Working, "{case}: {o:?}");
            // Turn 1's entry, end and Stop with turn 2's hook, same prompt.
            let o = pass(
                &mut s,
                vec![stop_at(at(1_550)), prompt_hook_at("continue", at(1_650))],
                vec![user_at("u1", "t1", "continue", 1_020), end_at("t1", 1_500)],
                2,
            );
            assert_eq!(completes(&o).len(), 1, "{case}: {o:?}");
            assert!(!says_ready(&o), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Working, "{case}");
            assert!(s.submit("r3", "g1", "third", 0, false).is_err(), "{case}");
            turn_two_runs_to_its_end(&mut s, "continue", false, whole_seconds, &case);
        }
    }

    /// On a filesystem keeping whole seconds a turn can end in its prompt
    /// hook's second. Its entry answers its hook by the prompt (entries come
    /// in prompt order), so the turn ends ready, in the worker and in a
    /// broker that adopted it or caught up with it. So when two equal
    /// prompts are queued within one second (`continue` twice): turn 1's
    /// entry answers turn 1's hook, turn 2's waits for turn 2's entry, and
    /// turn 1's end in that second makes nothing ready.
    #[test]
    fn a_turn_ending_in_its_hooks_second_ends_ready() {
        let at = |t: i64| file_time(t, true);
        let passes: Vec<Pass> = vec![
            (
                vec![prompt_hook_at("first", at(1_010))],
                vec![user_at("u1", "t1", "first", 1_020)],
            ),
            (vec![stop_at(at(1_550))], vec![end_at("t1", 1_500)]),
        ];
        let all = brokers_decide_as_the_worker(&passes, "one turn");
        assert_eq!(
            all[1],
            (vec![("t1".to_string(), Outcome::Done)], State::Ready)
        );

        // Two equal prompts within one second.
        let mut s = ready();
        pass(
            &mut s,
            vec![prompt_hook_at("continue", at(1_010))],
            vec![user_at("u1", "t1", "continue", 1_100)],
            1,
        );
        let o = pass(
            &mut s,
            vec![stop_at(at(1_550)), prompt_hook_at("continue", at(1_650))],
            vec![end_at("t1", 1_500)],
            2,
        );
        assert_eq!(completes(&o).len(), 1, "{o:?}");
        assert!(!says_ready(&o), "{o:?}");
        assert_eq!(s.status().state, State::Working);
        assert!(s.submit("r3", "g1", "third", 0, false).is_err());
        let o = pass(
            &mut s,
            vec![],
            vec![user_at("u2", "t2", "continue", 1_700)],
            3,
        );
        assert!(!says_ready(&o), "{o:?}");
        assert_eq!(s.status().state, State::Working);
        assert_eq!(s.current_turn_id(), Some("t2"));
        let o = pass(
            &mut s,
            vec![stop_at(at(1_950))],
            vec![end_at("t2", 1_900)],
            4,
        );
        assert_eq!(
            completes(&o),
            vec![&Out::Complete {
                turn_id: "t2".into(),
                request_id: None,
                outcome: Outcome::Done
            }]
        );
        assert_eq!(s.status().state, State::Ready);
    }

    /// The waiting prompts go with the snapshot and the catch-up, so a
    /// broker that adopts the worker, or catches up after losing a pass,
    /// decides as the worker: a hook waiting for its entry when an older
    /// turn end is read a pass later (as when Codex's capped rollout read
    /// leaves it for the next pass), and an entry read a pass before its
    /// hook (on a filesystem keeping whole seconds, its turn then ending in
    /// the hook's second).
    #[test]
    fn an_adopting_broker_takes_the_workers_waiting_prompts() {
        let at = |t: i64| file_time(t, true);
        let hook_waits: Vec<Pass> = vec![
            (
                vec![prompt_hook_at("first", at(1_010))],
                vec![user_at("u1", "t1", "first", 1_020)],
            ),
            (vec![prompt_hook_at("second", at(2_650))], vec![]),
            (vec![], vec![end_at("t1", 1_500)]),
            (vec![], vec![user_at("u2", "t2", "second", 2_700)]),
            (vec![stop_at(at(5_010))], vec![end_at("t2", 5_000)]),
        ];
        let all = brokers_decide_as_the_worker(&hook_waits, "hook waits");
        assert_eq!(
            all[2],
            (vec![("t1".to_string(), Outcome::Done)], State::Working)
        );
        assert_eq!(
            all[4],
            (vec![("t2".to_string(), Outcome::Done)], State::Ready)
        );
        let entry_first: Vec<Pass> = vec![
            (vec![], vec![user_at("u1", "t1", "first", 1_020)]),
            (vec![prompt_hook_at("first", at(1_010))], vec![]),
            (vec![stop_at(at(1_550))], vec![end_at("t1", 1_500)]),
        ];
        let all = brokers_decide_as_the_worker(&entry_first, "entry first");
        assert_eq!(
            all[2],
            (vec![("t1".to_string(), Outcome::Done)], State::Ready)
        );
    }

    /// At most `MAX_WAITING_PROMPTS` hooks wait for their entries (commands
    /// whose entries the reader skips, or blocked prompts, are the way
    /// there; every regular prompt's entry ends the wait of all older
    /// hooks). Past the bound the oldest goes, counted; the newest, which
    /// decides what an end may do, always stays. While a dropped hook's
    /// entry may still come, an entry pairing the newest may be that one:
    /// the newest keeps its wait (fail toward working, for that turn), at
    /// most as many times as hooks were dropped. A turn's own end, after
    /// its own hook, is ready all the same.
    #[test]
    fn the_waiting_prompts_are_bounded() {
        // Commands with no entries (three dropped), then regular prompts.
        let mut s = ready();
        for n in 1..=MAX_WAITING_PROMPTS as i64 + 3 {
            pass(
                &mut s,
                vec![prompt_hook_at(&format!("c{n}"), n * 1_000)],
                vec![],
                n,
            );
        }
        assert_eq!(s.waiting.len(), MAX_WAITING_PROMPTS);
        for (n, p) in ["p", "q", "r", "s", "t"].into_iter().enumerate() {
            let t = 20_000 + 1_000 * n as i64;
            let turn = format!("t{p}");
            pass(
                &mut s,
                vec![prompt_hook_at(p, t + 10)],
                vec![user_at(&format!("u{p}"), &turn, p, t + 100)],
                t,
            );
            // Four entries taken as maybe the dropped hooks' (three
            // dropped before, one by p's own hook): each keeps only its
            // own hook waiting; the fifth ends every wait.
            assert_eq!(s.waiting.len(), if n < 4 { 1 } else { 0 }, "{p}");
            let o = pass(
                &mut s,
                vec![stop_at(t + 550)],
                vec![end_at(&turn, t + 500)],
                t,
            );
            assert_eq!(completes(&o).len(), 1, "{p}: {o:?}");
            assert_eq!(s.status().state, State::Ready, "{p}");
        }

        // Nine equal prompts queued, their entries read late: the first's
        // hook was dropped, and no entry ends the newest hook's wait
        // before its own does.
        let mut s = ready();
        for n in 1..=MAX_WAITING_PROMPTS as i64 + 1 {
            pass(
                &mut s,
                vec![prompt_hook_at("continue", n * 1_000)],
                vec![],
                n,
            );
        }
        let newest = s.waiting.back().cloned();
        for n in 1..=MAX_WAITING_PROMPTS as i64 {
            let turn = format!("t{n}");
            let o = pass(
                &mut s,
                vec![],
                vec![
                    user_at(&format!("u{n}"), &turn, "continue", n * 1_000 + 100),
                    end_at(&turn, n * 1_000 + 500),
                ],
                10 + n,
            );
            assert!(!says_ready(&o), "entry {n}: {o:?}");
            assert_eq!(s.status().state, State::Working, "entry {n}");
            assert_eq!(s.waiting.back().cloned(), newest, "entry {n}");
        }
        pass(
            &mut s,
            vec![],
            vec![user_at("u9", "t9", "continue", 9_100)],
            20,
        );
        assert!(s.waiting.is_empty());
        let o = pass(&mut s, vec![], vec![end_at("t9", 9_500)], 21);
        assert_eq!(completes(&o).len(), 1, "{o:?}");
        assert_eq!(s.status().state, State::Ready);
    }

    /// A Codex-shaped prompt hook: it names its turn.
    fn turn_hook_at(text: &str, turn: &str, at: i64) -> AgentEvent {
        AgentEvent::PromptSubmitted {
            text: text.into(),
            turn_id: Some(turn.into()),
            at_ms: Some(at),
        }
    }

    /// The newest waiting hook decides what a turn end may do. A typed
    /// skill's hook waits for good (the reader skips its entries); its turn
    /// ends, and its end and Stop are read with the next prompt's hook: the
    /// session stays working, though the skill's hook is older than that
    /// end, and turn 3 then ends ready.
    #[test]
    fn the_newest_waiting_hook_decides() {
        for whole_seconds in [false, true] {
            let case = format!("whole seconds {whole_seconds}");
            let at = |t: i64| file_time(t, whole_seconds);
            let mut s = in_turn_one(whole_seconds);
            pass(
                &mut s,
                vec![stop_at(at(1_550))],
                vec![end_at("t1", 1_500)],
                2,
            );
            assert_eq!(s.status().state, State::Ready, "{case}");
            pass(
                &mut s,
                vec![prompt_hook_at("/review", at(3_010))],
                vec![],
                3,
            );
            let o = pass(
                &mut s,
                vec![stop_at(at(6_010)), prompt_hook_at("next", at(6_650))],
                vec![end_at("t1", 6_000)],
                4,
            );
            assert!(!says_ready(&o), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Working, "{case}");
            pass(&mut s, vec![], vec![user_at("u3", "t3", "next", 6_700)], 5);
            assert!(s.waiting.is_empty(), "{case}");
            let o = pass(
                &mut s,
                vec![stop_at(at(9_010))],
                vec![end_at("t3", 9_000)],
                6,
            );
            assert_eq!(completes(&o).len(), 1, "{case}: {o:?}");
            assert_eq!(s.status().state, State::Ready, "{case}");
        }
    }

    /// A carried queue is bound as a live one: `restore` and `catch_up`
    /// keep the newest `MAX_WAITING_PROMPTS` hooks, and one more read then
    /// drops the oldest.
    #[test]
    fn a_carried_queue_is_bound_as_a_live_one() {
        let mut worker = ready();
        let mut snapshot = over_the_wire(&worker);
        for n in 1..=2 * MAX_WAITING_PROMPTS as i64 {
            snapshot
                .waiting_prompts
                .push(PromptMark::new(&format!("p{n}"), n * 1_000, None));
        }
        let newest: Vec<_> = snapshot.waiting_prompts[MAX_WAITING_PROMPTS..].to_vec();
        let mut restored = ChatSession::restore("g2".into(), snapshot.clone());
        worker.catch_up(&snapshot);
        for s in [&mut restored, &mut worker] {
            assert_eq!(s.waiting.iter().cloned().collect::<Vec<_>>(), newest);
            assert_eq!(s.prompts_dropped, MAX_WAITING_PROMPTS);
            s.on_event(prompt_hook_at("one more", 40_000), 1, 0);
            assert_eq!(s.waiting.len(), MAX_WAITING_PROMPTS);
            assert_eq!(s.waiting.front(), newest.get(1));
        }
    }

    /// A Stop that ends nothing (the previous turn's, read with the next
    /// prompt's hook) leaves the link a timed-out chat prompt's entry may
    /// still claim: the entry read next is that prompt's, and its turn
    /// completes its request.
    #[test]
    fn a_stale_stop_keeps_a_timed_out_prompts_link() {
        let mut s = in_turn_one(false);
        pass(&mut s, vec![], vec![end_at("t1", 1_500)], 2);
        submit_ok(&mut s, "r2", "second");
        let t = Instant::now();
        s.tick(t);
        let o = s.tick(t + Duration::from_secs(11));
        assert!(matches!(&o[..], [Out::Error { .. }]), "{o:?}");
        pass(
            &mut s,
            vec![stop_at(1_550), prompt_hook_at("second", 1_650)],
            vec![],
            3,
        );
        let o = pass(
            &mut s,
            vec![],
            vec![user_at("u2", "t2", "second", 1_700)],
            4,
        );
        assert!(
            o.iter()
                .any(|o| matches!(o, Out::Message(m) if m.request_id.as_deref() == Some("r2"))),
            "{o:?}"
        );
        let o = pass(&mut s, vec![stop_at(5_010)], vec![end_at("t2", 5_000)], 5);
        assert_eq!(
            completes(&o),
            vec![&Out::Complete {
                turn_id: "t2".into(),
                request_id: Some("r2".into()),
                outcome: Outcome::Done
            }]
        );
    }

    /// An entry recorded surely after the newest waiting hook, with another
    /// text (the prompt recorded otherwise than the hook gave it), ends the
    /// wait: an older hook left waiting would take the next equal entry
    /// and leave that entry's own hook waiting, holding its turn's end in
    /// the hook's second on a filesystem keeping whole seconds.
    #[test]
    fn an_entry_with_another_text_after_its_hook_ends_the_wait() {
        let at = |t: i64| file_time(t, true);
        let mut s = ready();
        pass(
            &mut s,
            vec![prompt_hook_at("continue", at(1_010))],
            vec![user_at("u1", "t1", "continue [image]", 2_100)],
            1,
        );
        assert!(s.waiting.is_empty());
        pass(
            &mut s,
            vec![stop_at(at(2_550))],
            vec![end_at("t1", 2_500)],
            2,
        );
        assert_eq!(s.status().state, State::Ready);
        pass(
            &mut s,
            vec![prompt_hook_at("continue", at(3_010))],
            vec![user_at("u2", "t2", "continue", 3_100)],
            3,
        );
        let o = pass(
            &mut s,
            vec![stop_at(at(3_550))],
            vec![end_at("t2", 3_500)],
            4,
        );
        assert_eq!(completes(&o).len(), 1, "{o:?}");
        assert_eq!(s.status().state, State::Ready);
    }

    /// A Codex hook naming the current turn (a prompt into the running turn,
    /// or one read after its entry) starts no turn and waits for nothing:
    /// on a filesystem keeping whole seconds, that turn's end in the hook's
    /// second makes the session ready.
    #[test]
    fn a_hook_naming_the_current_turn_waits_for_nothing() {
        let at = |t: i64| file_time(t, true);
        let mut s = ready();
        pass(
            &mut s,
            vec![turn_hook_at("go", "t1", at(110))],
            vec![user_at("u1", "t1", "go", 120)],
            1,
        );
        pass(
            &mut s,
            vec![turn_hook_at("also this", "t1", at(1_010))],
            vec![],
            2,
        );
        assert!(s.waiting.is_empty());
        let o = pass(&mut s, vec![], vec![end_at("t1", 1_500)], 3);
        assert_eq!(completes(&o).len(), 1, "{o:?}");
        assert_eq!(s.status().state, State::Ready);
    }

    /// An agent may stamp a prompt's transcript entry when the prompt was
    /// submitted, before its prompt hook runs; and the fake agent stamps a
    /// whole turn so. The entry still answers its hook (prompt order and
    /// the prompt decide, never the times), so the turn's transcript end
    /// makes the session ready without waiting for its Stop; the #126 race
    /// stays working; and a prompt queued while the previous turn ran,
    /// stamped before that turn's Stop, isn't ended by that Stop read with
    /// it (#125's rule weighs the Stop against the turn's hook, not its
    /// entry).
    #[test]
    fn an_entry_stamped_before_its_hook_still_answers_it() {
        for whole_seconds in [false, true] {
            let case = format!("whole seconds {whole_seconds}");
            let at = |t: i64| file_time(t, whole_seconds);
            // One turn stamped at submission (1 600), its hook at 1 650; its
            // Stop read a pass after its transcript end.
            let mut s = ready();
            submit_ok(&mut s, "r1", "first");
            s.mark_pasted("r1", Instant::now(), 1_000);
            let o = pass(
                &mut s,
                vec![prompt_hook_at("first", at(1_650))],
                vec![user_at("u1", "t1", "first", 1_600), end_at("t1", 1_600)],
                1,
            );
            assert!(
                o.contains(&Out::Accepted {
                    request_id: "r1".into()
                }),
                "{case}: {o:?}"
            );
            assert_eq!(completes(&o).len(), 1, "{case}: {o:?}");
            assert_eq!(s.status().state, State::Ready, "{case}");
            // #126's race: turn 1's Stop with turn 2's hook; turn 2's entry,
            // stamped at its submission, the next pass.
            let o = pass(
                &mut s,
                vec![stop_at(at(1_700)), prompt_hook_at("second", at(3_650))],
                vec![],
                2,
            );
            assert!(!says_ready(&o), "{case}: {o:?}");
            let o = pass(
                &mut s,
                vec![],
                vec![user_at("u2", "t2", "second", 3_600)],
                3,
            );
            assert!(!says_ready(&o), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Working, "{case}");
            let o = pass(&mut s, vec![], vec![end_at("t2", 3_600)], 4);
            assert_eq!(completes(&o).len(), 1, "{case}: {o:?}");
            assert_eq!(s.status().state, State::Ready, "{case}");
            // A prompt queued while turn 3 ran, stamped then (before turn
            // 3's Stop), its hook after that Stop: turn 3's Stop, read
            // with them, ends nothing of turn 4.
            pass(
                &mut s,
                vec![prompt_hook_at("third", at(5_010))],
                vec![user_at("u3", "t3", "third", 5_000)],
                5,
            );
            pass(&mut s, vec![], vec![end_at("t3", 6_000)], 6);
            let o = pass(
                &mut s,
                vec![stop_at(at(6_050)), prompt_hook_at("fourth", at(7_650))],
                vec![user_at("u4", "t4", "fourth", 5_500)],
                7,
            );
            assert!(completes(&o).is_empty(), "{case}: {o:?}");
            assert!(!says_ready(&o), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Working, "{case}");
            let o = pass(
                &mut s,
                vec![stop_at(at(9_010))],
                vec![end_at("t4", 9_000)],
                8,
            );
            assert_eq!(
                completes(&o),
                vec![&Out::Complete {
                    turn_id: "t4".into(),
                    request_id: None,
                    outcome: Outcome::Done
                }],
                "{case}"
            );
            assert_eq!(s.status().state, State::Ready, "{case}");
        }
    }

    /// #125's rule when an earlier equal prompt left a hook whose entry
    /// never came (Esc during the hook check, then the same text typed
    /// again): the entries pair one hook behind, so the hook a turn's entry
    /// answered may be an older turn's. A Stop surely before either that
    /// hook or the turn's entry is an earlier turn's, so the previous
    /// turn's late Stop, read with a chat prompt's hook and entry, ends
    /// nothing of that prompt's turn and completes no receipt early.
    #[test]
    fn a_stale_equal_hook_never_lets_a_late_stop_end_the_turn() {
        for whole_seconds in [false, true] {
            let case = format!("whole seconds {whole_seconds}");
            let at = |t: i64| file_time(t, whole_seconds);
            let mut s = ready();
            pass(
                &mut s,
                vec![prompt_hook_at("go", at(1_010))],
                vec![user_at("u0", "t0", "go", 1_020)],
                1,
            );
            pass(
                &mut s,
                vec![stop_at(at(2_550))],
                vec![end_at("t0", 2_500)],
                2,
            );
            // `continue`'s hook alone (Esc during the hook check).
            pass(
                &mut s,
                vec![prompt_hook_at("continue", at(4_010))],
                vec![],
                3,
            );
            // Typed again: turn 1, which ends (its Stop not read yet).
            pass(
                &mut s,
                vec![prompt_hook_at("continue", at(5_010))],
                vec![user_at("u1", "t1", "continue", 5_020)],
                4,
            );
            pass(&mut s, vec![], vec![end_at("t1", 6_000)], 5);
            assert_eq!(s.status().state, State::Ready, "{case}");
            // A chat prompt `continue`: turn 1's Stop read with its hook and
            // entry.
            submit_ok(&mut s, "r2", "continue");
            s.mark_pasted("r2", Instant::now(), 7_000);
            let o = pass(
                &mut s,
                vec![stop_at(at(6_050)), prompt_hook_at("continue", at(7_300))],
                vec![user_at("u2", "t2", "continue", 7_350)],
                6,
            );
            assert!(
                o.contains(&Out::Accepted {
                    request_id: "r2".into()
                }),
                "{case}: {o:?}"
            );
            assert!(completes(&o).is_empty(), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Working, "{case}");
            let o = pass(
                &mut s,
                vec![stop_at(at(9_010))],
                vec![end_at("t2", 9_000)],
                7,
            );
            assert_eq!(
                completes(&o),
                vec![&Out::Complete {
                    turn_id: "t2".into(),
                    request_id: Some("r2".into()),
                    outcome: Outcome::Done
                }],
                "{case}"
            );
            assert_eq!(s.status().state, State::Ready, "{case}");
        }
    }

    /// The same through the start of #126's own window: a pass reads turn
    /// 1's end and turn 2's entry, but not its hook (published between the
    /// pass's two reads), then turn 1's late Stop; the hook comes the next
    /// pass. That Stop ends nothing, so it leaves turn 2's entry ahead of
    /// its hook, which then waits for nothing; and turn 3, `continue`
    /// again, sent from chat with turn 2's late Stop read with its hook and
    /// entry, completes only at its own end.
    #[test]
    fn a_stale_stop_leaves_the_entry_ahead_of_its_hook() {
        for whole_seconds in [false, true] {
            let case = format!("whole seconds {whole_seconds}");
            let at = |t: i64| file_time(t, whole_seconds);
            let mut s = in_turn_one(whole_seconds);
            pass(
                &mut s,
                vec![stop_at(at(1_550))],
                vec![end_at("t1", 1_500), user_at("u2", "t2", "continue", 1_700)],
                2,
            );
            assert!(s.entry_ahead.is_some(), "{case}");
            pass(
                &mut s,
                vec![prompt_hook_at("continue", at(1_650))],
                vec![],
                3,
            );
            assert!(s.waiting.is_empty(), "{case}");
            pass(&mut s, vec![], vec![end_at("t2", 3_000)], 4);
            assert_eq!(s.status().state, State::Ready, "{case}");
            submit_ok(&mut s, "r3", "continue");
            s.mark_pasted("r3", Instant::now(), 3_500);
            let o = pass(
                &mut s,
                vec![stop_at(at(3_050)), prompt_hook_at("continue", at(3_650))],
                vec![user_at("u3", "t3", "continue", 3_700)],
                5,
            );
            assert!(completes(&o).is_empty(), "{case}: {o:?}");
            assert_eq!(s.status().state, State::Working, "{case}");
            let o = pass(
                &mut s,
                vec![stop_at(at(6_010))],
                vec![end_at("t3", 6_000)],
                6,
            );
            assert_eq!(
                completes(&o),
                vec![&Out::Complete {
                    turn_id: "t3".into(),
                    request_id: Some("r3".into()),
                    outcome: Outcome::Done
                }],
                "{case}"
            );
        }
    }

    /// An entry ahead of its hook lasts until its turn ends (by the
    /// transcript or by a Stop): a later prompt with the same text then
    /// gets a hook of its own, which waits, so #126's race stays working.
    #[test]
    fn an_entry_ahead_ends_with_its_turn() {
        for by_stop in [false, true] {
            let case = format!("ended by its Stop {by_stop}");
            let mut s = ready();
            // Turn 1's entry with no hook seen.
            pass(
                &mut s,
                vec![],
                vec![user_at("u1", "t1", "continue", 1_020)],
                1,
            );
            assert!(s.entry_ahead.is_some(), "{case}");
            if by_stop {
                pass(&mut s, vec![stop_at(1_510)], vec![], 2);
                // The next prompt's hook, then turn 1's transcript end read
                // late: held.
                let o = pass(
                    &mut s,
                    vec![prompt_hook_at("continue", 1_650)],
                    vec![end_at("t1", 1_500)],
                    3,
                );
                assert!(!says_ready(&o), "{case}: {o:?}");
            } else {
                pass(&mut s, vec![], vec![end_at("t1", 1_500)], 2);
                let o = pass(
                    &mut s,
                    vec![stop_at(1_550), prompt_hook_at("continue", 1_650)],
                    vec![],
                    3,
                );
                assert!(!says_ready(&o), "{case}: {o:?}");
            }
            assert!(s.entry_ahead.is_none(), "{case}");
            assert_eq!(s.waiting.len(), 1, "{case}");
            assert_eq!(s.status().state, State::Working, "{case}");
        }
    }

    /// A broker that adopts the worker decides as it does with an
    /// early-stamped entry: the hook that began the turn (its time carried
    /// in the snapshot) tells the previous turn's late Stop from the turn's
    /// own, read a pass later; so does a hook that answered an entry read
    /// ahead of it; and a carried count of dropped hooks keeps the newest
    /// waiting as the worker does (a filesystem keeping whole seconds, the
    /// turn ending within its hook's second).
    #[test]
    fn adopting_brokers_decide_as_the_worker_with_early_stamps_and_drops() {
        let at = |t: i64| file_time(t, false);
        // A prompt queued while turn 3 ran, stamped then; turn 3's Stop read
        // a pass after turn 4's hook and entry.
        let queued: Vec<Pass> = vec![
            (
                vec![prompt_hook_at("third", at(5_010))],
                vec![user_at("u3", "t3", "third", 5_000)],
            ),
            (vec![], vec![end_at("t3", 6_000)]),
            (
                vec![prompt_hook_at("fourth", at(7_650))],
                vec![user_at("u4", "t4", "fourth", 5_500)],
            ),
            (vec![stop_at(at(6_050))], vec![]),
            (vec![stop_at(at(9_010))], vec![end_at("t4", 9_000)]),
        ];
        let all = brokers_decide_as_the_worker(&queued, "queued");
        assert_eq!(all[3], (vec![], State::Working));
        assert_eq!(
            all[4],
            (vec![("t4".to_string(), Outcome::Done)], State::Ready)
        );
        // Turn 2's entry, stamped early, read a pass before its hook.
        let ahead: Vec<Pass> = vec![
            (
                vec![prompt_hook_at("first", at(1_010))],
                vec![user_at("u1", "t1", "first", 1_020)],
            ),
            (
                vec![],
                vec![end_at("t1", 1_500), user_at("u2", "t2", "second", 1_520)],
            ),
            (
                vec![stop_at(at(1_550)), prompt_hook_at("second", at(1_650))],
                vec![],
            ),
            (vec![stop_at(at(4_010))], vec![end_at("t2", 4_000)]),
        ];
        let all = brokers_decide_as_the_worker(&ahead, "ahead");
        assert_eq!(all[2], (vec![], State::Working));
        assert_eq!(
            all[3],
            (vec![("t2".to_string(), Outcome::Done)], State::Ready)
        );
        // Nine prompt hooks (one dropped), then the newest's entry and its
        // end within its second.
        let whole = |t: i64| file_time(t, true);
        let hooks: Vec<AgentEvent> = (1..=MAX_WAITING_PROMPTS as i64 + 1)
            .map(|n| prompt_hook_at(&format!("c{n}"), whole(n * 1_000)))
            .collect();
        let dropped: Vec<Pass> = vec![
            (hooks, vec![]),
            (vec![], vec![user_at("u9", "t9", "c9", 9_100)]),
            (vec![], vec![end_at("t9", 9_500)]),
        ];
        let all = brokers_decide_as_the_worker(&dropped, "dropped");
        assert_eq!(
            all[2],
            (vec![("t9".to_string(), Outcome::Done)], State::Working)
        );
    }

    #[test]
    fn remote_prompt_is_accepted_only_after_hook_and_log() {
        for hook_first in [true, false] {
            let mut s = ready();
            submit_ok(&mut s, "r1", "do it\n");
            let hook = AgentEvent::PromptSubmitted {
                text: "do it".into(), // trailing whitespace is trimmed on both sides
                turn_id: None,
                at_ms: None,
            };
            let log = user("u1", "t1", "do it");
            let (a, b) = if hook_first {
                let a = s.on_event(hook, 2, 0);
                let b = s.on_log(log, 2, 0);
                (a, b)
            } else {
                let a = s.on_log(log, 2, 0);
                let b = s.on_event(hook, 2, 0);
                (a, b)
            };
            let acc = Out::Accepted {
                request_id: "r1".into(),
            };
            assert!(!a.contains(&acc), "accepted too early");
            assert!(b.contains(&acc));
            let m = s.history(None, 10, 1000);
            assert_eq!(m[0].origin, Some(Origin::Remote));
            assert_eq!(m[0].request_id.as_deref(), Some("r1"));
        }
    }

    #[test]
    fn local_prompt_is_origin_local_without_request_id() {
        let mut s = ready();
        let o = s.on_log(user("u1", "t1", "typed"), 2, 0);
        match &o[0] {
            Out::Message(m) => {
                assert_eq!(m.role, Role::User);
                assert_eq!(m.origin, Some(Origin::Local));
                assert_eq!(m.request_id, None);
            }
            o => panic!("{o:?}"),
        }
    }

    #[test]
    fn assistant_parts_become_whole_message_versions_and_repeats_are_ignored() {
        let mut s = ready();
        let o = s.on_log(asst("m1", text_part("p1", "a"), "t1"), 2, 0);
        assert!(
            matches!(&o[0], Out::Message(m) if m.role == Role::Assistant && m.parts.len() == 1)
        );
        let tool = Part::Tool {
            id: "p2".into(),
            name: "Bash".into(),
            summary: "ls".into(),
        };
        let o = s.on_log(asst("m1", tool.clone(), "t1"), 3, 0);
        assert!(
            matches!(&o[..], [Out::Message(m)] if m.message_id == "m1" && m.parts.len() == 2 && m.parts[1] == tool)
        );
        assert!(
            s.on_log(asst("m1", text_part("p1", "again"), "t1"), 4, 0)
                .is_empty()
        );
        assert_eq!(s.history(None, 10, 1000)[0].parts.len(), 2);
    }

    #[test]
    fn assistant_reply_to_remote_prompt_carries_request_id() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "go");
        s.on_log(user("u1", "t1", "go"), 2, 0);
        let o = s.on_log(asst("m1", text_part("p", "ok"), "t1"), 3, 0);
        assert!(matches!(&o[0], Out::Message(m) if m.request_id.as_deref() == Some("r1")));
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "go".into(),
                turn_id: None,
                at_ms: None,
            },
            3,
            0,
        );
        let o = s.on_log(end("t1", Outcome::Done), 4, 0);
        assert!(matches!(
            completes(&o)[0],
            Out::Complete { request_id: Some(r), .. } if r == "r1"
        ));
        // after completion a duplicate returns Accepted + Complete
        let again = s.submit("r1", "g1", "go", 0, false).unwrap_err();
        assert!(matches!(again[0], Out::Accepted { .. }));
        assert!(matches!(again[1], Out::Complete { .. }));
    }

    #[test]
    fn a_requests_user_message_is_known_after_it_was_evicted() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "go");
        s.on_log(user("u1", "t1", "go"), 2, 0);
        s.on_log(asst("m1", text_part("p", "ok"), "t1"), 3, 0);
        assert_eq!(s.user_message_of("r1"), Some("u1"));
        s.evict(1);
        assert!(!s.retains("u1"));
        // r8 §D: the completed receipt's result still names it.
        assert_eq!(s.user_message_of("r1"), Some("u1"));
        assert_eq!(s.user_message_of("r2"), None);
    }

    #[test]
    fn submit_checks_in_order_with_exact_errors() {
        let mut s = ChatSession::new("g1".into(), 0);
        assert_eq!(
            err_text(s.submit("r", "other", "hi", 0, false)),
            "the agent was restarted; reopen the chat"
        );
        let long = "a".repeat(32_769);
        assert_eq!(
            err_text(s.submit("r", "g1", &long, 0, false)),
            "prompt too long (max 32768 bytes)"
        );
        assert_eq!(
            err_text(s.submit("r", "g1", "a\x1b[201~b", 0, false)),
            "prompt contains control characters"
        );
        assert_eq!(
            err_text(s.submit("r", "g1", "hi", 0, false)),
            "chat is not ready yet"
        );
        s.on_event(started(), 1, 0);
        s.on_event(AgentEvent::ToolStarted, 2, 0);
        assert_eq!(
            err_text(s.submit("r", "g1", "hi", 0, false)),
            "the agent is busy; wait for the current turn to finish"
        );
        s.on_event(AgentEvent::TurnEnded { at_ms: None }, 3, 0);
        assert_eq!(
            err_text(s.submit("r", "g1", "hi", 2, false)),
            "the terminal has unsent input; finish or clear it there"
        );
        assert_eq!(
            err_text(s.submit("r", "g1", "hi", 0, true)),
            "a terminal viewer has control; release it first"
        );
        // errors do not consume the request id
        assert!(s.submit("r", "g1", "hi", 0, false).is_ok());
        // a second prompt while one waits for acceptance is busy
        assert_eq!(
            err_text(s.submit("r2", "g1", "hi2", 0, false)),
            "the agent is busy; wait for the current turn to finish"
        );
    }

    #[test]
    fn duplicate_request_returns_recorded_state_and_never_pastes() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "go");
        assert!(s.submit("r1", "g1", "go", 0, false).unwrap_err().is_empty());
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "go".into(),
                turn_id: None,
                at_ms: None,
            },
            2,
            0,
        );
        s.on_log(user("u1", "t1", "go"), 2, 0);
        assert_eq!(
            s.submit("r1", "g1", "go", 0, false).unwrap_err(),
            vec![Out::Accepted {
                request_id: "r1".into()
            }]
        );
        // a failed one answers with the earlier error
        let mut s = ready();
        submit_ok(&mut s, "r2", "go");
        let t = Instant::now();
        s.tick(t);
        s.tick(t + Duration::from_secs(11));
        assert_eq!(
            err_text(s.submit("r2", "g1", "go", 0, false)),
            "delivery unknown; check the terminal"
        );
    }

    #[test]
    fn typing_after_turn_end_blocks_submit_and_next_turn_end_clears_it() {
        let mut s = ready();
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "x".into(),
                turn_id: None,
                at_ms: None,
            },
            2,
            0,
        );
        s.on_event(AgentEvent::TurnEnded { at_ms: None }, 3, 5);
        assert!(s.submit("r1", "g1", "hi", 5, false).is_ok());
        let mut s = ready();
        s.on_event(AgentEvent::TurnEnded { at_ms: None }, 3, 5);
        assert!(s.submit("r1", "g1", "hi", 6, false).is_err());
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "typed".into(),
                turn_id: None,
                at_ms: None,
            },
            4,
            6,
        );
        s.on_event(AgentEvent::TurnEnded { at_ms: None }, 5, 6);
        assert!(s.submit("r2", "g1", "hi", 6, false).is_ok());
    }

    #[test]
    fn delivery_unknown_after_10s_and_no_resend() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "go");
        let t = Instant::now();
        assert!(s.tick(t).is_empty());
        assert!(s.tick(t + Duration::from_secs(9)).is_empty());
        let o = s.tick(t + Duration::from_secs(10));
        assert_eq!(
            o,
            vec![Out::Error {
                text: "delivery unknown; check the terminal".into(),
                request_id: Some("r1".into())
            }]
        );
        assert!(s.tick(t + Duration::from_secs(30)).is_empty());
        // the chat can be used again, the request cannot
        assert!(s.submit("r1", "g1", "go", 0, false).is_err());
        assert!(s.submit("r3", "g1", "go", 0, false).is_ok());
    }

    #[test]
    fn paste_failed_reports_once_and_records() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "go");
        let o = s.paste_failed(
            "r1",
            "Terminal input queue full or closed; input was not queued",
        );
        assert_eq!(o.len(), 1);
        assert!(s.submit("r2", "g1", "go", 0, false).is_ok());
    }

    #[test]
    fn history_respects_counts_bytes_and_before() {
        let mut s = ready();
        for i in 0..5 {
            s.on_log(user(&format!("u{i}"), &format!("t{i}"), "0123456789"), 2, 0);
        }
        let ids = |v: Vec<ChatMessage>| v.into_iter().map(|m| m.message_id).collect::<Vec<_>>();
        assert_eq!(ids(s.history(None, 2, 1000)), ["u3", "u4"]);
        // Each counts 82 bytes: its ids, the part's id and cost, its text.
        assert_eq!(ids(s.history(None, 10, 170)), ["u3", "u4"]);
        assert_eq!(ids(s.history(Some("u3"), 10, 1000)), ["u0", "u1", "u2"]);
        assert_eq!(ids(s.history(Some("u3"), 1, 1000)), ["u2"]);
        assert!(s.history(Some("nope"), 10, 1000).is_empty());
        assert!(s.history(Some("u0"), 10, 1000).is_empty());
        // the newest message is returned even if it alone exceeds max_bytes
        assert_eq!(ids(s.history(None, 10, 3)), ["u4"]);
    }

    #[test]
    fn catching_up_completes_a_turn_whose_end_was_dropped() {
        let hook = |turn: &str, at: i64| AgentEvent::PromptSubmitted {
            text: "go".into(),
            turn_id: Some(turn.into()),
            at_ms: Some(at),
        };
        let mut s = ready();
        s.submit("r", "g1", "go", 0, false).unwrap();
        s.mark_pasted("r", Instant::now(), 1000);
        s.on_event(hook("t1", 1010), 2, 0);
        s.on_log(
            LogItem::UserMessage {
                id: "u1".into(),
                turn_id: "t1".into(),
                text: "go".into(),
                created_at_ms: 1020,
            },
            3,
            0,
        );
        assert_eq!(s.status().state, State::Working);
        // The worker saw the turn end interrupted; that never arrived here.
        let mut worker = s.snapshot(0, 0);
        worker.state = State::Ready;
        worker.since_ms = 50;
        worker.current_turn = Some("t1".into());
        worker.last_completed = Some("t1".into());
        worker.last_outcome = Some(Outcome::Interrupted);
        worker.input_mark = 4;
        let o = s.catch_up(&worker);
        assert!(o.contains(&Out::Complete {
            turn_id: "t1".into(),
            request_id: Some("r".into()),
            outcome: Outcome::Interrupted
        }));
        assert!(
            o.iter()
                .any(|o| matches!(o, Out::Status(st) if st.state == State::Ready))
        );
        assert_eq!(s.status().state, State::Ready);
        // Once is enough.
        assert!(s.catch_up(&worker).is_empty());
    }

    #[test]
    fn history_is_bounded_to_500_messages() {
        let mut s = ready();
        for i in 0..520 {
            s.on_log(user(&format!("u{i}"), "t", "x"), 2, 0);
        }
        let all = s.history(None, 10_000, usize::MAX);
        assert_eq!(all.len(), 500);
        assert_eq!(all[0].message_id, "u20");
    }

    #[test]
    fn oversized_message_stops_growing_with_a_truncated_part() {
        let mut s = ready();
        s.on_log(asst("m", text_part("p1", &"a".repeat(130_000)), "t"), 2, 0);
        let o = s.on_log(asst("m", text_part("p2", &"b".repeat(2000)), "t"), 3, 0);
        // One whole new version: the kept part, then the marker.
        assert!(matches!(&o[..], [Out::Message(m)] if m.parts.len() == 3));
        assert!(
            s.on_log(asst("m", text_part("p3", "more"), "t"), 4, 0)
                .is_empty()
        );
        let m = &s.history(None, 1, usize::MAX)[0];
        assert!(m.bytes() <= MAX_MESSAGE_BYTES + part_bytes(&truncated_marker()));
        assert!(
            matches!(m.parts.last().unwrap(), Part::Text { markdown, .. } if markdown == TRUNCATED)
        );
    }

    #[test]
    fn redaction_masks_secret_values_in_text_and_tool_summaries() {
        let key = "sk-proj-abcdef1234567890ABCDEF";
        let mut s = ready();
        s.on_log(user("u1", "t1", &format!("my key is {key}")), 2, 0);
        s.on_log(
            asst("m1", text_part("p1", &format!("saw {key}")), "t1"),
            3,
            0,
        );
        s.on_log(
            asst(
                "m1",
                Part::Tool {
                    id: "p2".into(),
                    name: "Bash".into(),
                    summary: format!("curl -H 'Authorization: {key}'"),
                },
                "t1",
            ),
            4,
            0,
        );
        let dump = format!("{:?}", s.history(None, 10, usize::MAX));
        assert!(!dump.contains("abcdef1234567890"), "{dump}");
        assert!(dump.contains("[redacted]"));
        assert_eq!(redact("cred get OpenAI:dialf"), "cred get OpenAI:dialf");

        // An MCP call's was redacted text by text: as a whole it would lose a field.
        let call = Part::Tool {
            id: "p3".into(),
            name: "mcp__s3_gateway__GetObjectVersionTorrentById".into(),
            summary: r#"{"link":"https://x.example","to":"bob@x.example"}"#.into(),
        };
        s.on_log(asst("m2", call.clone(), "t1"), 5, 0);
        let page = format!("{:?}", s.history(None, 10, usize::MAX));
        assert!(page.contains(&format!("{call:?}")), "{page}");
    }

    fn restart(source: &str, same_log: bool) -> AgentEvent {
        AgentEvent::SessionStarted {
            session_id: "s".into(),
            log_path: PathBuf::from("/x"),
            source: source.into(),
            same_log,
        }
    }

    #[test]
    fn compact_or_resume_on_the_same_log_keeps_the_turn() {
        for source in ["compact", "resume"] {
            let mut s = ready();
            submit_ok(&mut s, "r1", "go");
            s.on_event(
                AgentEvent::PromptSubmitted {
                    text: "go".into(),
                    turn_id: None,
                    at_ms: None,
                },
                2,
                0,
            );
            let since = s.status().since_ms;
            // typing during the turn moved the input count; compaction must not
            // hide it, nor end the pending prompt or the turn
            assert!(
                s.on_event(restart(source, true), 3, 7).is_empty(),
                "{source}"
            );
            assert_eq!(s.status().state, State::Working);
            assert_eq!(s.status().since_ms, since);
            let o = s.on_log(user("u1", "t1", "go"), 4, 7);
            assert!(o.contains(&Out::Accepted {
                request_id: "r1".into()
            }));
            let o = s.on_log(end("t1", Outcome::Done), 5, 7);
            assert!(matches!(
                completes(&o)[0],
                Out::Complete { request_id: Some(r), .. } if r == "r1"
            ));
        }
        // any SessionStarted on the same log while a turn is in progress keeps it
        let mut s = ready();
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "x".into(),
                turn_id: None,
                at_ms: None,
            },
            2,
            0,
        );
        assert!(s.on_event(restart("", true), 3, 4).is_empty());
        assert_eq!(s.status().state, State::Working);
        // compact while idle keeps the input mark too
        let mut s = ready();
        s.on_event(restart("compact", true), 3, 4);
        assert_eq!(
            err_text(s.submit("r", "g1", "hi", 4, false)),
            "the terminal has unsent input; finish or clear it there"
        );
    }

    #[test]
    fn startup_clear_or_a_new_log_resets_to_ready() {
        for (source, same_log) in [("startup", true), ("clear", true), ("resume", false)] {
            let mut s = ready();
            s.on_event(
                AgentEvent::PromptSubmitted {
                    text: "x".into(),
                    turn_id: None,
                    at_ms: None,
                },
                2,
                0,
            );
            let o = s.on_event(restart(source, same_log), 3, 4);
            assert_eq!(
                o,
                vec![Out::Status(Status {
                    state: State::Ready,
                    since_ms: 3,
                    detail: None,
                    menu: false,
                })],
                "{source} {same_log}"
            );
            assert!(s.submit("r", "g1", "hi", 4, false).is_ok());
        }
    }

    #[test]
    fn backfill_lands_in_history_without_outs_or_status() {
        let mut s = ready();
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "x".into(),
                turn_id: None,
                at_ms: None,
            },
            2,
            0,
        );
        // on_backfill returns nothing: no Outs by construction
        s.on_backfill(user("u1", "t1", "old prompt"));
        s.on_backfill(asst("m1", text_part("p1", "old reply"), "t1"));
        s.on_backfill(asst("m1", text_part("p2", "more"), "t1"));
        s.on_backfill(end("t1", Outcome::Done));
        s.on_backfill(end("t1", Outcome::Interrupted));
        // wrapped items given to on_log are backfill too
        let wrapped = LogItem::Backfill(Box::new(user("u2", "t2", "older")));
        assert!(s.on_log(wrapped, 3, 0).is_empty());
        assert_eq!(s.status().state, State::Working);
        let h = s.history(None, 10, usize::MAX);
        assert_eq!(h.len(), 3);
        assert_eq!(h[0].origin, Some(Origin::Local));
        assert_eq!(h[1].parts.len(), 2);
        assert!(h.iter().all(|m| m.request_id.is_none()));
    }

    #[test]
    fn resuming_a_session_read_before_does_not_repeat_its_prompts() {
        let mut s = ready();
        s.on_log(user("u1", "t1", "first"), 2, 0);
        s.on_log(asst("m1", text_part("p1", "reply"), "t1"), 3, 0);
        // /clear, then /resume of the same session: its file is read again
        s.on_backfill(user("u1", "t1", "first"));
        s.on_backfill(asst("m1", text_part("p1", "reply"), "t1"));
        let h = s.history(None, 10, usize::MAX);
        assert_eq!(h.len(), 2);
        assert_eq!(h[1].parts.len(), 1);
    }

    #[test]
    fn commands_and_shell_mode_are_refused() {
        let mut s = ready();
        for (text, why) in [
            ("/clear", NO_COMMANDS),
            ("  /model opus", NO_COMMANDS),
            (
                "!rm -rf x",
                "shell commands (!) are not available from the chat",
            ),
            (
                "\n\t!ls",
                "shell commands (!) are not available from the chat",
            ),
        ] {
            assert_eq!(err_text(s.submit("r", "g1", text, 0, false)), why);
        }
        // a duplicate request id is still answered from the record first
        submit_ok(&mut s, "r1", "go");
        assert!(
            s.submit("r1", "g1", "/clear", 0, false)
                .unwrap_err()
                .is_empty()
        );
        let mut s = ready();
        submit_ok(&mut s, "r2", "# remember this");
        let mut s = ready();
        submit_ok(&mut s, "r3", "explain a/b and !x");
    }

    /// A prompt with files reads back as its sender's own text and the
    /// files, live and from the agent's record alike.
    #[test]
    fn a_prompts_files_are_taken_off_its_text() {
        use crate::chat::files::{FileRef, prompt};
        let dir = tempfile::tempdir().unwrap();
        let file = |n: u32, name: &str| {
            let file_id = format!("11111111-1111-4111-8111-{n:012}");
            let at = format!("runtime/files/ses-abcdefgh2345/{file_id}/{name}");
            FileRef {
                file_id,
                name: name.into(),
                size: 3,
                media_type: "text/plain".into(),
                path: dir.path().join(at).to_string_lossy().into_owned(),
            }
        };
        let files = [file(1, "a.txt"), file(2, "b (1).png")];
        let text_of = |m: &ChatMessage| match &m.parts[..] {
            [Part::Text { markdown, .. }] => markdown.clone(),
            [] => String::new(),
            other => panic!("{other:?}"),
        };
        for own in ["look at these", ""] {
            let sent = prompt(own, &files);
            let mut s = ready();
            submit_ok(&mut s, "r1", &sent);
            s.on_event(
                AgentEvent::PromptSubmitted {
                    text: sent.clone(),
                    turn_id: None,
                    at_ms: None,
                },
                2,
                0,
            );
            let outs = s.on_log(user("u1", "t1", &sent), 2, 0);
            let live = outs.iter().find_map(|o| match o {
                Out::Message(m) => Some(m.clone()),
                _ => None,
            });
            let live = live.expect("the user's message");
            assert_eq!(live.request_id.as_deref(), Some("r1"));
            assert_eq!((text_of(&live), &live.files[..]), (own.into(), &files[..]));
            assert_eq!(live.parts.is_empty(), own.is_empty());
            let mut again = ready();
            again.on_backfill(user("u1", "t1", &sent));
            let read = &again.history(None, 10, usize::MAX)[0];
            assert_eq!((&read.parts, &read.files), (&live.parts, &live.files));
        }
        // Atem's lines count neither as the sender's text nor against it.
        let mut s = ready();
        let long = "x".repeat(MAX_PROMPT_BYTES);
        submit_ok(&mut s, "r1", &prompt(&long, &files));
        let mut s = ready();
        assert_eq!(
            err_text(s.submit("r1", "g1", &prompt("/clear", &files), 0, false)),
            "commands and shell mode are not available from chat"
        );
    }

    #[test]
    fn prompt_match_ignores_leading_whitespace_too() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "  go");
        s.on_event(
            AgentEvent::PromptSubmitted {
                text: "go".into(),
                turn_id: None,
                at_ms: None,
            },
            2,
            0,
        );
        let o = s.on_log(user("u1", "t1", "go "), 2, 0);
        assert!(o.contains(&Out::Accepted {
            request_id: "r1".into()
        }));
    }

    #[test]
    fn history_is_bounded_to_8_mib() {
        let mut s = ready();
        let big = "a".repeat(120_000);
        for i in 0..80 {
            s.on_log(asst(&format!("m{i}"), text_part("p", &big), "t"), 2, 0);
        }
        let all = s.history(None, 10_000, usize::MAX);
        let total: usize = all.iter().map(ChatMessage::bytes).sum();
        assert!(total <= 8 * 1024 * 1024, "{total}");
        assert_eq!(all.len(), 8 * 1024 * 1024 / 120_000);
        assert_eq!(all.last().unwrap().message_id, "m79");
        // growing a message part by part counts too
        let mut s = ready();
        for i in 0..69 {
            s.on_log(asst(&format!("m{i}"), text_part("p", &big), "t"), 2, 0);
        }
        s.on_log(asst("m68", text_part("q", "b"), "t"), 2, 0);
        let all = s.history(None, 10_000, usize::MAX);
        let total: usize = all.iter().map(ChatMessage::bytes).sum();
        assert!(total <= 8 * 1024 * 1024, "{total}");
        assert_eq!(all.last().unwrap().parts.len(), 2);
    }

    #[test]
    fn process_exit_goes_unknown_and_refuses_submits() {
        let mut s = ready();
        submit_ok(&mut s, "r1", "go");
        let o = s.on_process_exit(50);
        assert!(o.contains(&Out::Status(Status {
            state: State::Unknown,
            since_ms: 50,
            detail: None,
            menu: false,
        })));
        assert!(o.contains(&Out::Error {
            text: "the agent exited".into(),
            request_id: Some("r1".into())
        }));
        assert_eq!(
            err_text(s.submit("r9", "g1", "go", 0, false)),
            "the agent exited; start it again"
        );
        assert_eq!(
            err_text(s.submit("r9", "wrong", "go", 0, false)),
            "the agent exited; start it again"
        );
        assert!(s.on_event(started(), 60, 0).is_empty());
        assert_eq!(s.status().state, State::Unknown);
    }

    fn plain(id: &str, turn: &str) -> ChatMessage {
        ChatMessage {
            message_id: id.into(),
            role: Role::Assistant,
            origin: None,
            turn_id: turn.into(),
            request_id: None,
            created_at_ms: 0,
            parts: vec![Part::Text {
                id: "p1".into(),
                markdown: id.into(),
            }],
            task: None,
            files: Vec::new(),
            error: false,
            command: false,
        }
    }

    /// r8 §C: eviction is truncation (persistent, with the turn it cut);
    /// a hole after an evicted message becomes truncation; a hole at the
    /// live edge is named by the next message.
    #[test]
    fn eviction_truncates_and_holes_follow_the_timeline() {
        let mut s = ChatSession::new("g".into(), 0);
        for (id, turn) in [("m1", "t1"), ("m2", "t1"), ("m3", "t2")] {
            s.put_message(plain(id, turn));
        }
        assert!(!s.truncated() && s.first_pos() == 0);
        assert!(s.add_hole(Some("m3"), None, Some(2)));
        s.put_message(plain("m4", "t3"));
        assert_eq!(s.holes()[0].before.as_deref(), Some("m4"));
        assert!(s.add_hole(Some("m1"), Some("m2"), None));
        s.evict(1);
        assert!(s.truncated());
        assert_eq!(s.first_pos(), 1);
        assert_eq!(s.oldest_retained(), Some("m2"));
        assert_eq!(s.last_evicted_turn(), Some("t1"));
        assert_eq!(s.holes().len(), 1, "the hole after m1 is truncation now");
        assert!(!s.add_hole(Some("m1"), Some("m2"), None));
        // The newest message always stays.
        s.evict(10);
        assert_eq!(s.oldest_retained(), Some("m4"));
        let snapshot = s.snapshot(10, 1 << 20);
        assert!(snapshot.truncated);
        let back = ChatSession::restore("g".into(), snapshot);
        assert!(back.truncated() && back.last_evicted_turn() == Some("t2"));
    }

    /// r8 §C: a reload replaces the history with the worker's and names
    /// what it recovered after its retained neighbour; positions are
    /// numbered anew (another snapshot).
    #[test]
    fn a_reload_reports_what_it_recovered() {
        let mut s = ChatSession::new("g".into(), 0);
        s.put_message(plain("m1", "t1"));
        s.put_message(plain("m4", "t2"));
        assert_eq!(s.reloads(), 0);
        let mut changed = plain("m4", "t2");
        changed.parts.push(Part::Text {
            id: "p2".into(),
            markdown: "more".into(),
        });
        let recovered = s.reload(vec![
            plain("m1", "t1"),
            plain("m2", "t1"),
            plain("m3", "t1"),
            changed.clone(),
        ]);
        let got: Vec<(String, Option<String>)> = recovered
            .into_iter()
            .map(|(m, after)| (m.message_id, after))
            .collect();
        assert_eq!(
            got,
            [
                ("m2".to_string(), Some("m1".to_string())),
                ("m3".to_string(), Some("m2".to_string())),
                ("m4".to_string(), Some("m3".to_string())),
            ]
        );
        assert_eq!(s.reloads(), 1);
        assert_eq!(s.retained().count(), 4);
        assert_eq!(s.retained().last(), Some(&changed));
    }

    /// r8 §B: one message is always below the page's 1 MiB serialized
    /// bound, however its text escapes, and its part count is capped.
    #[test]
    fn a_message_stays_far_below_a_mebibyte_however_it_escapes() {
        let wire = |m: &ChatMessage| {
            crate::chat::history::wire_size(&crate::chat::wire::history_message(
                &"c".repeat(128),
                "ses-aaaaaaaaaaaa",
                "22222222-2222-4222-8222-222222222222",
                u64::MAX,
                m,
                Some(&"p".repeat(64)),
            ))
        };
        let mut s = ready();
        // Control characters escape to 6 bytes each.
        s.on_log(user("u1", "t1", &"\u{1}".repeat(200_000)), 2, 0);
        s.on_log(
            asst("m", text_part("p1", &"\u{1}".repeat(200_000)), "t1"),
            3,
            0,
        );
        // Thousands of tiny parts: capped.
        for n in 0..5000 {
            s.on_log(
                asst("many", text_part(&format!("q{n}"), "\u{1}"), "t1"),
                4,
                0,
            );
        }
        let all = s.history(None, 10, usize::MAX);
        assert_eq!(all.len(), 3);
        for m in &all {
            assert!(m.bytes() <= MAX_MESSAGE_BYTES + part_bytes(&truncated_marker()));
            assert!(m.parts.len() <= MAX_PARTS, "{}", m.parts.len());
            assert!(wire(m) < 800 * 1024, "{}: {}", m.message_id, wire(m));
        }
        assert_eq!(all[2].parts.last().unwrap().id(), TRUNCATED_ID);
    }

    /// The history's version moves with every change of the retained
    /// history (a message, a part, a card's state, an eviction, a
    /// replacement) and with nothing else; two sessions never share one.
    #[test]
    fn the_history_version_moves_with_the_history_only() {
        use crate::chat::adapter::{ApprovalCard, ApprovalCardState};
        let mut s = ready();
        let mut seen = vec![s.history_version()];
        let mut moved = |s: &ChatSession, what: &str| {
            let v = s.history_version();
            assert!(!seen.contains(&v), "{what}");
            seen.push(v);
        };
        s.on_log(user("u1", "t1", "hello"), 2, 0);
        moved(&s, "a prompt");
        s.on_log(asst("m1", text_part("p1", "hi"), "t1"), 3, 0);
        moved(&s, "a reply");
        s.on_log(asst("m1", text_part("p2", "more"), "t1"), 3, 0);
        moved(&s, "a part");
        let still = s.history_version();
        s.on_log(asst("m1", text_part("p2", "more"), "t1"), 3, 0);
        s.on_event(AgentEvent::ToolStarted, 4, 0);
        assert_eq!(s.history_version(), still, "a repeated part, a status");
        let card = |state| ApprovalCard {
            id: "approval".into(),
            approval_id: "a1".into(),
            tool: "Bash".into(),
            summary: "ls".into(),
            always_rules: Vec::new(),
            state,
            rule_id: None,
            note: None,
            reason: None,
            questions: None,
            plan: None,
            answers: None,
        };
        s.approval_card(card(ApprovalCardState::Pending), 5);
        moved(&s, "a card");
        s.approval_card(card(ApprovalCardState::Allowed), 5);
        moved(&s, "a card's state");
        s.evict(1);
        moved(&s, "an eviction");
        let whole: Vec<ChatMessage> = s.retained().cloned().collect();
        s.replace_history(whole);
        moved(&s, "a replacement");
        let other = ready();
        assert!(!seen.contains(&other.history_version()), "another session");
    }

    // ── Task turns (designs/task-results.md §3) ──

    /// §3.1: a mark names the task and the sender's text as chat-v1 shows
    /// text (redacted); a blank or dropped prompt leaves only the id, and
    /// the text is bounded at 32 KiB.
    #[test]
    fn a_task_mark_names_the_task_and_its_redacted_prompt() {
        assert_eq!(
            TaskMark::of("t-1", "Tell me time"),
            TaskMark {
                task_id: "t-1".into(),
                prompt: Some("Tell me time".into()),
            }
        );
        assert_eq!(
            TaskMark::of("t-1", "key is sk-proj-abcdef1234567890ABCDEF ok").prompt,
            Some("key is [redacted] ok".into())
        );
        for blank in ["", " \n\t"] {
            assert_eq!(TaskMark::of("t-1", blank).prompt, None, "{blank:?}");
        }
        let long = TaskMark::of("t-1", &"é".repeat(MAX_PROMPT_BYTES));
        let prompt = long.prompt.unwrap();
        assert!(prompt.len() <= MAX_PROMPT_BYTES && prompt.len() > MAX_PROMPT_BYTES - 2);
    }

    /// §3.2, §3.5: a retained user message takes its task's mark, counted
    /// in its size and the history's, the history's version moving; marking
    /// it again with the same mark, an assistant message or a message not
    /// retained changes nothing. A new mark replaces the old one (a prompt
    /// dropped with its task's payloads).
    #[test]
    fn a_retained_user_message_takes_its_tasks_mark() {
        let mut s = ready();
        s.on_log(user("u1", "t1", "framed text"), 2, 0);
        s.on_log(asst("m1", text_part("p1", "hi"), "t1"), 3, 0);
        let before = s.task_mark("u1").cloned();
        assert_eq!(before, None);
        let (bytes, total, version) = (
            s.retained().next().unwrap().bytes(),
            s.history_bytes,
            s.history_version(),
        );
        let mark = TaskMark::of("task-1", "Tell me time");
        assert!(s.mark_task("u1", mark.clone()));
        let marked = s.retained().next().unwrap();
        assert_eq!(marked.task.as_ref(), Some(&mark));
        let grew = PART_OVERHEAD + "task-1".len() + "Tell me time".len();
        assert_eq!(marked.bytes(), bytes + grew);
        assert_eq!(s.history_bytes, total + grew);
        assert_ne!(s.history_version(), version);
        let version = s.history_version();
        assert!(!s.mark_task("u1", mark.clone()), "the same mark");
        assert!(!s.mark_task("m1", mark.clone()), "an assistant message");
        assert!(!s.mark_task("gone", mark.clone()), "not retained");
        assert_eq!(s.history_version(), version);
        assert_eq!(s.task_mark("m1"), None);
        // The prompt dropped: only the id stays, the size with it.
        assert!(s.mark_task("u1", TaskMark::of("task-1", "")));
        assert_eq!(s.task_mark("u1").unwrap().prompt, None);
        assert_eq!(
            s.history_bytes,
            total + PART_OVERHEAD + "task-1".len(),
            "the history's bytes follow"
        );
        let counted: usize = s.retained().map(ChatMessage::bytes).sum();
        assert_eq!(s.history_bytes, counted);
    }

    /// §3.2: a reload replaces the history with the worker's, which never
    /// carries marks: the messages it retains keep theirs, also in what it
    /// recovered.
    #[test]
    fn a_reload_keeps_the_task_marks_of_what_it_retains() {
        let mut s = ChatSession::new("g".into(), 0);
        let mut u1 = plain("u1", "t1");
        u1.role = Role::User;
        s.put_message(u1.clone());
        s.put_message(plain("m1", "t1"));
        let mark = TaskMark::of("task-1", "Tell me time");
        assert!(s.mark_task("u1", mark.clone()));
        let mut changed = u1.clone();
        changed.parts.push(Part::Text {
            id: "p2".into(),
            markdown: "more".into(),
        });
        let recovered = s.reload(vec![changed, plain("m0", "t1"), plain("m1", "t1")]);
        assert_eq!(s.task_mark("u1"), Some(&mark));
        let back: Vec<(String, Option<TaskMark>)> = recovered
            .into_iter()
            .map(|(m, _)| (m.message_id, m.task))
            .collect();
        assert_eq!(
            back,
            [
                ("u1".to_string(), Some(mark.clone())),
                ("m0".to_string(), None)
            ]
        );
        let counted: usize = s.retained().map(ChatMessage::bytes).sum();
        assert_eq!(s.history_bytes, counted);
        // One the worker no longer has is gone with it.
        s.reload(vec![plain("m1", "t1")]);
        assert_eq!(s.task_mark("u1"), None);
    }

    /// The worker protocol carries messages unchanged: an unmarked message
    /// serializes without `task` and reads back without it (a message from
    /// a worker of an earlier build too); a marked one round-trips.
    #[test]
    fn a_task_mark_is_absent_from_an_unmarked_messages_record() {
        let plain = plain("u1", "t1");
        let text = serde_json::to_string(&plain).unwrap();
        assert!(!text.contains("task"), "{text}");
        let back: ChatMessage = serde_json::from_str(&text).unwrap();
        assert_eq!(back, plain);
        let mut marked = plain.clone();
        marked.task = Some(TaskMark::of("task-1", ""));
        let text = serde_json::to_string(&marked).unwrap();
        assert!(text.contains(r#""task":{"task_id":"task-1"}"#), "{text}");
        assert_eq!(serde_json::from_str::<ChatMessage>(&text).unwrap(), marked);
    }
}
