use atem_client::session::questions::{Question, QuestionAnswer};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Part {
    Text {
        id: String,
        markdown: String,
    },
    Tool {
        id: String,
        name: String,
        summary: String,
    },
    /// What a `!` command printed, on the message that has the command
    /// (`chat::shell`). Its text is empty when it printed nothing.
    Output {
        text: String,
        /// Where the agent says it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<u8>,
    },
    /// An approval card (r7 §6a): the agent's permission prompt and where it
    /// stands. Made by the broker, never by an adapter.
    Approval(ApprovalCard),
}
impl Part {
    pub fn id(&self) -> &str {
        match self {
            Part::Text { id, .. } | Part::Tool { id, .. } => id,
            Part::Output { .. } => "output",
            Part::Approval(card) => &card.id,
        }
    }
}

/// What a chat-v1 approval card shows: the tool, the redacted summary, the
/// "always allow" rules it offers and the card's state; `rule_id` names the
/// Atem session rule that allowed it (`auto_allowed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub id: String,
    pub approval_id: String,
    pub tool: String,
    pub summary: String,
    pub always_rules: Vec<crate::session_protocol::wire::AlwaysRule>,
    pub state: ApprovalCardState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// A short note on how it ended (e.g. the session rule wasn't kept).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// On a final card of an approval that was opened: why it closed, the
    /// `approval_closed` reason (r8 `approval.card_reason`). `None` while
    /// pending and on `auto_allowed` (no approval was opened).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<crate::session_protocol::wire::ApprovalCloseReason>,
    /// What the agent asks, as in the approval's request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub questions: Option<Vec<Question>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    /// Beside `Answered`: what was chosen. Beside `AnsweredTerminal`: what Codex
    /// got there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answers: Option<Vec<QuestionAnswer>>,
}

impl ApprovalCard {
    /// Its bytes in a message: every text and id.
    pub fn bytes(&self) -> usize {
        let rules: usize = self
            .always_rules
            .iter()
            .map(|r| r.rule_id.len() + r.label.len() + r.scope.len())
            .sum();
        let optional = |text: &Option<String>| text.as_ref().map_or(0, String::len);
        let questions: usize = self
            .questions
            .iter()
            .flatten()
            .map(|q| {
                let options = q.options.iter();
                let options: usize = options.map(|o| o.label.len() + o.description.len()).sum();
                q.header.len() + q.question.len() + options
            })
            .sum();
        let answers = self.answers.iter().flatten();
        let answers: usize = answers.map(|a| optional(&a.text)).sum();
        self.approval_id.len()
            + self.tool.len()
            + self.summary.len()
            + rules
            + optional(&self.rule_id)
            + optional(&self.note)
            + optional(&self.plan)
            + questions
            + answers
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCardState {
    Pending,
    Allowed,
    AlwaysAllowed,
    Denied,
    /// Claude's questions were answered from an app.
    Answered,
    AnsweredTerminal,
    Expired,
    Closed,
    /// Allowed by an Atem session rule without asking (r7.2).
    AutoAllowed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Done,
    Interrupted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum AgentEvent {
    SessionStarted {
        session_id: String,
        log_path: PathBuf,
        /// Why the session (re)started, as the agent names it (Claude: `startup`,
        /// `resume`, `clear`, `compact`); empty when not given.
        source: String,
        /// The adapter keeps reading the same log (compaction, or a resume of the
        /// session already shown): the turn in progress continues.
        same_log: bool,
    },
    PromptSubmitted {
        text: String,
        /// The turn the prompt starts, when the agent names it (Codex);
        /// acceptance then needs the log's prompt of that turn.
        #[serde(default)]
        turn_id: Option<String>,
        /// When the hook fired (its event file's time, unix ms): a remote
        /// prompt pairs only with a hook from after its paste.
        #[serde(default)]
        at_ms: Option<i64>,
    },
    /// The agent can't take a prompt yet, and why (Codex before its first
    /// prompt): the status stays unknown with this detail, and a chat
    /// submit is refused with it.
    NotReady {
        detail: String,
    },
    ToolStarted,
    ToolFinished,
    WaitingForPermission {
        detail: String,
        /// The wait outlasts the turn's end (Codex: an approval belongs to
        /// a tool call that can outlive the turn, and its own dialog may
        /// come after it): a turn end leaves the status waiting, and the
        /// wait's `ToolFinished` then makes it ready.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        outlasts_turn: bool,
    },
    TurnEnded {
        /// When the agent reported it (its event file's time, unix ms): it
        /// answers only a permission prompt opened before.
        #[serde(default)]
        at_ms: Option<i64>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum LogItem {
    /// A prompt as recorded in the log. `id` is the entry uuid.
    UserMessage {
        id: String,
        turn_id: String,
        text: String,
        created_at_ms: i64,
    },
    /// A `!` command as recorded in the log, once it is over; `text` has the
    /// `!`. It is no prompt: no hook tells of it, and nothing waits for it.
    Shell {
        id: String,
        turn_id: String,
        text: String,
        created_at_ms: i64,
    },
    /// What the `!` command recorded as `id` printed (`chat::shell::output`).
    ShellOutput {
        id: String,
        /// The command's.
        turn_id: String,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        exit_code: Option<u8>,
    },
    /// One part of an assistant message (`message_id` groups parts).
    AssistantPart {
        message_id: String,
        part: Part,
        turn_id: String,
        created_at_ms: i64,
        /// The agent's word for an error that ended its turn, not its answer
        /// ([`super::session::ChatMessage::error`]).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        error: bool,
    },
    /// A turn started according to the log (Codex's `task_started`): the
    /// agent is working, also on a turn without a prompt (compaction).
    /// `by_user`: a message started it, no `!` command.
    TurnStarted {
        turn_id: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        by_user: bool,
    },
    /// The turn ended according to the log (end_turn or interrupt), at
    /// `at_ms` (the entry's time, unix ms; 0 when it has none).
    TurnEnded {
        turn_id: String,
        outcome: Outcome,
        #[serde(default)]
        at_ms: i64,
    },
    /// A command of the agent's own that starts no turn (Claude's `/model`)
    /// ran and its dialog closed: what was typed for it is gone.
    CommandEnded,
    /// The agent doesn't know the command `name` (without its `/`). For the
    /// worker only (`runtime::worker_command`), never forwarded or shown.
    UnknownCommand { name: String },
    /// One more message or command waits in Claude's queue for its turn to
    /// end, or one left it. For the worker only, as `UnknownCommand`.
    Queued { waits: bool },
    /// A command sent from the chat ran, or waits in the agent's queue: made
    /// by the worker, never by an adapter. `at_ms` is when it was typed. A `!`
    /// command runs from now on.
    Command {
        request_id: String,
        text: String,
        at_ms: i64,
    },
    /// The text of a `!` command that doesn't run is still in the agent's
    /// input, after the turn's end: made by the worker, as `Command`.
    LeftInInput,
    /// Content that was already in a log the adapter switched to (a resume of
    /// another session): history only, never live events. Never nested.
    Backfill(Box<LogItem>),
    /// Something could not be read; `fatal` = format changed, withdraw chat.
    Problem { detail: String, fatal: bool },
    /// A tool call that ended in an error result (Claude's transcript): the
    /// user refused it in the terminal (`Rejected`), or it failed or a hook
    /// denied it (`Failed`). For the worker's approvals only (it ends a
    /// waiting permission prompt); never forwarded or shown. `input` is the
    /// tool input as compact JSON (keys sorted), `text` the result's text
    /// (bounded), `at_ms` the entry's time.
    ToolResult {
        tool_name: String,
        input: String,
        kind: ToolResultKind,
        text: String,
        at_ms: i64,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolResultKind {
    Rejected,
    Failed,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities {
    pub chat_v1: bool,
    pub reason: Option<String>,
    /// What this agent's chat can't provide (see the `UNAVAILABLE_*` names),
    /// for clients to say so instead of waiting for it.
    pub unavailable: &'static [&'static str],
}

/// Partial text while a reply is written (messages arrive whole).
pub const UNAVAILABLE_STREAMING: &str = "streaming";
/// The model's reasoning.
pub const UNAVAILABLE_REASONING: &str = "reasoning";
/// The model or API error behind a failed turn.
pub const UNAVAILABLE_ERROR_DETAILS: &str = "error_details";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LaunchPlan {
    pub extra_args: Vec<String>,
    pub session_id: Option<String>,
}

pub trait AgentAdapter: Send {
    fn prepare_launch(&mut self, args: &[String], dir: &Path) -> anyhow::Result<LaunchPlan>;
    fn poll_events(&mut self) -> Vec<AgentEvent>;
    fn poll_log(&mut self) -> Vec<LogItem>;
    fn capabilities(&self) -> Capabilities;
}
