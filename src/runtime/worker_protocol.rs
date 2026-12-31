//! Worker protocol v1 between the broker (`atem runtime`) and one `atem
//! worker`: JSON lines `{"v":1,"op":…}` over the worker's same-user Unix
//! socket. One broker connection at a time; the stream is ordered, so a
//! `set_input_epoch` the broker sends before a `write` is applied before it.
//!
//! Connection: the worker speaks first with `hello` — except on the very
//! first connection, where the broker first sends `start` (the launch
//! environment and secrets, never written to disk) and the worker answers with
//! `hello` once the agent runs. Terminal bytes are base64.

use crate::chat::adapter::{AgentEvent, LogItem};
use crate::runtime::protocol::LaunchEnv;
use crate::session_protocol::host::{DETAIL_ANSWER_STUCK, DETAIL_ANSWERED_THERE};
use crate::session_protocol::wire::{
    AlwaysRule, ApprovalCloseReason, ApprovalDecision, MAX_APPROVAL_MESSAGE_BYTES,
};
use atem_client::session::questions::{MAX_QUESTIONS, Question, QuestionAnswer};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

/// The worker protocol version.
pub const WORKER_PROTOCOL: u32 = 1;
/// Longest line either side accepts (a `screen` restore is base64).
pub const MAX_LINE: usize = 4 * 1024 * 1024;
/// Most raw bytes in one `output`.
pub const MAX_OUTPUT: usize = 16 * 1024;
/// Most raw bytes in one `write` (a fenced PTY write: a local paste is
/// written whole, so nothing can come between its pieces).
pub const MAX_WRITE: usize = crate::pty_session::MAX_FENCED;
/// Most bytes of text in one `paste`.
pub const MAX_PASTE: usize = 256 * 1024;
/// Why a consumed write (`consumed`) wasn't written: the remote `written`
/// ack's error.
pub const APPROVAL_HANDED: &str = "the approval was handed to the terminal; not written";
/// Why a chat prompt (`paste`) was consumed: the agent's own approval
/// dialog is open (or an approval waits), and the paste's Enter would
/// answer it.
pub const APPROVAL_IN_DIALOG: &str =
    "the agent's approval dialog is open in the terminal; answer it there; not written";
/// Why a chat prompt (`paste`) was consumed: the agent asks a question on
/// the screen (Claude's `AskUserQuestion` or plan-mode selector, Codex's
/// question or plan prompt), and the paste's Enter would pick an answer.
pub const QUESTION_IN_TERMINAL: &str =
    "the agent is asking a question in the terminal; answer it there; not written";

/// Why the worker holds chat prompts back now (`prompts_held`): an Enter
/// would answer what the agent shows. Read by name: a value a broker
/// doesn't know fails the line, so a new kind of hold is a flag beside it
/// (`all`), never a new value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Held {
    /// An approval waits, or the agent's own approval dialog is on the
    /// screen.
    Approval,
    /// A question on the screen (`chat::claude::question_on_screen`,
    /// `chat::codex::question_on_screen`, or Claude's question tool call
    /// open).
    Question,
}

impl Held {
    /// The `write_result` error of a chat prompt consumed while held.
    pub fn consumed_text(self) -> &'static str {
        match self {
            Held::Approval => APPROVAL_IN_DIALOG,
            Held::Question => QUESTION_IN_TERMINAL,
        }
    }
}
/// A step of Send Anyway.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsideStep {
    /// The agent's input is empty: the broker answers with the next message, or
    /// with `no_message`.
    Next,
    /// It is over. Where the typed text is; none: it wasn't touched. One that
    /// is back counts as one more terminal input.
    Over { draft: Option<Draft> },
}

/// Where a typed text is after a Send Anyway (chat-v1's `draft`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Draft {
    /// In the agent's input again.
    Back,
    /// A key at the terminal brings it back.
    SetAside,
}
/// The local frontend's notice when a tool like a waiting approval's call
/// ran: it may have been answered in the agent's own dialog, which only the
/// person there can say. The frontend puts its prefix for `{prefix}`.
pub const ANSWER_HINT: &str = "A tool ran while an approval waits. If you answered it here, {prefix} then a lets messages in at once";
/// The local frontend's notice for consumed input.
pub const APPROVAL_HANDED_NOTICE: &str =
    "Codex's approval was handed to the terminal; answer its dialog";

/// What the broker asks a new worker to run. Written to
/// `<state>/workers/<session_id>.spec.json` (0600) — without the environment,
/// which travels over the socket in `start`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerSpec {
    pub session_id: String,
    /// UUID v4, new for every agent process.
    pub process_gen: String,
    /// `claude` or `codex`.
    pub provider: String,
    #[serde(default)]
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub rows: u16,
    pub cols: u16,
    /// The worker's socket.
    pub socket: PathBuf,
    /// The repo key of `cwd` (its workspace's, `workspaces::repo_key`;
    /// outside every root `memory::repo::repo_key_for`), recorded at
    /// launch: the group the session belongs to is decided from it
    /// (`session_group`, designs/groups.md §4), and a scope's
    /// `groups` are compared with that group's id; a later `cd` never
    /// changes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_key: Option<String>,
    /// The group the launch named (its id; designs/groups.md §4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// The workspace `cwd` is (designs/agent-workspaces.md §5): its
    /// record's id; none for a local launch outside every root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// The workspace directory's identity as the launch resolved it: the
    /// worker starts the agent only in that directory (none: no
    /// workspace, nothing compared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_id: Option<super::workspaces::DirId>,
    /// The repo's own agent configuration stays out (§5): decided at the
    /// launch and checked again at its spawn boundary
    /// (`ResolvedWorkspace::still`), applied as the agent's flags
    /// (`agent_command`: Claude Code's `--setting-sources user
    /// --strict-mcp-config`; Codex has none).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_repo_config: bool,
    /// The model the agent was launched with (its `--model`/`-m`;
    /// designs/agent-auth.md §2); none: the CLI's own default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The models its profile offers (`Profile::models_offered`): what a
    /// `model` switch may name (§5).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    /// The `credentials` launch mode (designs/agent-auth.md §2): the worker
    /// runs the session's key proxy, its first credential in `start` (never
    /// here), and is non-dumpable.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credentials: bool,
    /// The profile a remote launch used (none for a local launch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

impl WorkerSpec {
    /// The spec of `request`'s worker, listening on `socket`, its launch
    /// repo `repo_key`.
    pub fn of(
        request: &super::adopt::SpawnRequest,
        socket: PathBuf,
        repo_key: Option<String>,
    ) -> Self {
        Self {
            session_id: request.session_id.to_string(),
            process_gen: request.process_gen.clone(),
            provider: request.provider.as_str().to_string(),
            args: request.args.clone(),
            cwd: request.cwd.clone(),
            rows: request.rows,
            cols: request.cols,
            socket,
            repo_key,
            group_id: request.group_id.clone(),
            workspace_id: request.workspace.as_ref().map(|w| w.id.clone()),
            dir_id: request.workspace.as_ref().map(|w| w.dir_id),
            no_repo_config: request.no_repo_config,
            model: request.model.clone(),
            models: request.models.clone(),
            credentials: request.credentials,
            profile_id: request.profile_id.clone(),
        }
    }
}

/// The worker record, `<state>/workers/<session_id>.json` (0600, replaced
/// atomically): what a new broker needs to find and verify the worker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerRecord {
    pub session_id: String,
    pub process_gen: String,
    pub provider: String,
    pub cwd: PathBuf,
    pub created_at_ms: u64,
    pub socket: PathBuf,
    pub worker_pid: u32,
    /// The worker process's start time as the OS reports it
    /// (`adopt::process_start_time`).
    pub start_time: u64,
    pub agent_pid: Option<u32>,
    pub agent_start_time: Option<u64>,
    /// The agent's exit status, once it exited (kept until a broker heard it).
    #[serde(default)]
    pub exited: Option<String>,
    /// The launch repo key from the spec (§R9.6), kept here because the
    /// spec is removed once the worker read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo_key: Option<String>,
    /// The spec's named group, which outlives a runtime restart with it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    /// The session's workspace from the spec (designs/agent-workspaces.md
    /// §5): what the runtime's session registry knows it by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workspace_id: Option<String>,
    /// The model as Atem last set it: the spec's, then each acknowledged
    /// `model` switch (designs/agent-auth.md §5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The spec's offered models.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub models: Vec<String>,
    /// The agent said it is signed out (§4), until it answers normally.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sign_in: bool,
    /// The spec's `credentials`: the worker runs the session's key proxy,
    /// which a new broker refreshes for `repo_key`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub credentials: bool,
    /// The spec's profile: a new broker's refreshes check it still lists
    /// `credentials`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
}

/// How a `credentials` session's credential goes upstream
/// (`creds::read::KeyKind`): an Anthropic API key as `x-api-key`, an
/// Anthropic auth token as `Authorization: Bearer`, Codex's OpenAI key as
/// `Authorization: Bearer` to OpenAI's API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialKind {
    ApiKey,
    AuthToken,
    OpenaiApiKey,
}

impl CredentialKind {
    /// Whether a session of `provider` takes this kind: Claude Code an
    /// Anthropic one, Codex an OpenAI key (the worker refuses any other:
    /// a key never reaches another provider's API).
    pub fn for_provider(self, provider: crate::session::Provider) -> bool {
        match provider {
            crate::session::Provider::Claude => {
                matches!(self, CredentialKind::ApiKey | CredentialKind::AuthToken)
            }
            crate::session::Provider::Codex => self == CredentialKind::OpenaiApiKey,
        }
    }
}

/// The account's provider credential (Claude Code's Anthropic one, Codex's
/// OpenAI key) for a `credentials` session's key proxy
/// (designs/agent-auth.md §2; e2e-encryption.md "The `credentials` launch
/// mode"): only ever in memory and on the worker's socket (`start`,
/// `credential`), wiped when dropped, never in a `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireCredential {
    pub kind: CredentialKind,
    /// Its scope's base URL (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`), else
    /// `https://api.anthropic.com` or `https://api.openai.com/v1` (OpenAI's
    /// with its `/v1`, as OpenAI's SDKs take it).
    pub upstream: String,
    pub value: zeroize::Zeroizing<String>,
}

impl WireCredential {
    /// #237's forms: the value 1 to 4,096 bytes of visible ASCII, the
    /// upstream at most 2,048 bytes of it (the proxy checks it whole at
    /// each request).
    pub fn valid(&self) -> bool {
        let visible = |t: &str| t.bytes().all(|b| (0x21..=0x7e).contains(&b));
        (1..=4096).contains(&self.value.len())
            && visible(&self.value)
            && (1..=2048).contains(&self.upstream.len())
            && visible(&self.upstream)
    }
}

impl std::fmt::Debug for WireCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let origin = reqwest::Url::parse(&self.upstream)
            .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or("")))
            .unwrap_or_else(|_| "<unparsable>".into());
        write!(f, "WireCredential({:?}, {origin}, ..)", self.kind)
    }
}

/// An MCP server of the account's a session gets (designs/credentials.md
/// "MCP servers"): its address and what the session's proxy puts in there,
/// or a program, which `atem mcp-server` starts. Like a [`WireCredential`]
/// only ever in memory and in `start`, wiped when dropped, its secrets never
/// in a `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpServer {
    /// What stands after `MCP:`.
    pub name: String,
    /// None: a program.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, zeroize::Zeroizing<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<zeroize::Zeroizing<String>>,
}

impl std::fmt::Debug for McpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "McpServer({}, ..)", self.name)
    }
}

/// Broker → worker.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum BrokerMsg {
    /// First connection only, before the agent runs: its environment
    /// (`None`: the worker's own).
    Start {
        #[serde(default)]
        env: Option<LaunchEnv>,
        /// A `credentials` launch's first credential (its spec says
        /// `credentials`): the worker's key proxy holds it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential: Option<WireCredential>,
        /// The MCP servers the agent gets.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        mcp: Vec<McpServer>,
    },
    /// Raw terminal input (base64), written only if `input_epoch` is not
    /// older than the worker's current one and, for a remote write,
    /// `not_after` (its lease's deadline, `pty_session::monotonic_ns`) has
    /// not passed at the PTY write boundary → `write_result`.
    Write {
        seq: u64,
        bytes: String,
        input_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        not_after: Option<u64>,
        /// Codex: every waiting hook gets "no decision" first (Codex hides
        /// its prompt while one waits); when that released one, this input
        /// is consumed, never written (`write_result` with `consumed`).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        release_approvals: bool,
        /// The app's Stop (`interrupt`), not a key at a terminal.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        interrupt: bool,
    },
    /// A chat prompt: a bracketed paste plus Enter, under the same rules →
    /// `write_result`. Codex: consumed (never written) while an approval
    /// sits in Codex's own dialog (`APPROVAL_IN_DIALOG`).
    Paste {
        seq: u64,
        text: String,
        input_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        not_after: Option<u64>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        release_approvals: bool,
        /// A chat message written while the agent works: the worker's chat
        /// pairs the agent's records of it (`ChatSession::delivered_write`).
        /// `force_send` is what the workers that run know it by.
        #[serde(
            rename = "force_send",
            default,
            skip_serializing_if = "std::ops::Not::not"
        )]
        mid_turn: bool,
        /// A mid-turn message's request: the worker's chat names it on the
        /// agent's record of it (an adopting broker's history then does).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
        /// A chat message: it was accepted when it was sent, and may go long
        /// after its sender's lease, so a change of control drops nothing of
        /// it. A worker that doesn't know this goes by `input_epoch`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        message: bool,
        /// A command of the agent's own (`/`) that a device sent, beside
        /// `mid_turn`: its `write_result` says what became of it
        /// (`worker_command`). Only for a worker whose `hello` has
        /// `commands`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        command: bool,
    },
    /// Closes the open menu (`prompts_held`'s `menu`), without touching a
    /// turn that runs → `write_result`, once the agent's input box is back
    /// or the menu didn't close.
    CloseMenu {
        seq: u64,
    },
    /// Send Anyway (`worker_aside`), offered with `prompts_held`'s `aside`:
    /// sets the text typed at the terminal aside for `messages` chat messages,
    /// each a `paste` at an `aside` `next`, and puts it back → `aside`.
    SetAside {
        seq: u64,
        messages: usize,
    },
    /// The answer to the `aside` `next` of `set_aside` `seq` when no message goes:
    /// the typed text is put back.
    NoMessage {
        seq: u64,
    },
    /// The write `seq`, sent next, goes in while a draft is set aside
    /// (`prompts_held`'s `draft_aside`), which Claude Code brings back after the
    /// Enter: broker and worker count that as one terminal input, and
    /// `input_emptied` follows if the box stays empty.
    BesideADraft {
        seq: u64,
    },
    /// A `model` switch (designs/agent-auth.md §5): `/model <model>` typed
    /// as keys, then Enter (`PtyInput::keys_fenced`), under the same rules
    /// and held like a paste → `write_result`, after the record keeps
    /// the model. A model the record doesn't offer is refused.
    Model {
        seq: u64,
        model: String,
        input_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        not_after: Option<u64>,
        /// The request of a `/model NAME` sent from the chat: the switch
        /// made, its message goes into the conversation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        command: Option<String>,
    },
    /// Raises the current input epoch (a lower one is ignored).
    SetInputEpoch {
        epoch: u64,
    },
    Resize {
        rows: u16,
        cols: u16,
    },
    /// Stops the agent; `exited` follows.
    Stop,
    /// → `screen`
    RequestScreen,
    /// The lease holder's answer to the waiting approval `request_id`,
    /// written for its hook → `approval_applied` (`ok: false` at once when
    /// it can't be handed over).
    ApprovalDecision {
        request_id: String,
        decision: ApprovalDecision,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rule_id: Option<String>,
        /// With `rule_id`: the identity and trust the rule is granted
        /// under, kept with it. A rule without one is never kept.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        granted_under: Option<RuleGrant>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
        /// With `answer`: the answers to its questions.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answers: Option<Vec<QuestionAnswer>>,
    },
    /// "No decision" for one waiting hook (the host closed its approval):
    /// the agent asks as usual. Nothing is reported back.
    ReleaseApproval {
        request_id: String,
    },
    /// The person at a local frontend says the agent's own approval dialog
    /// was answered there: every waiting hook gets "no decision" and closes
    /// `answered_terminal`; Codex's dialog waits end.
    ApprovalsAnswered,
    /// Revokes the Atem session rule `rule_id` (r7.2) →
    /// `approval_rule_revoked`, then `approval_rules` when it was active.
    RevokeApprovalRule {
        rule_id: String,
    },
    /// Drops every Atem session rule (the host's identity or trust
    /// generation changed) → `approval_rules` (empty).
    RevokeAllApprovalRules,
    /// → `approval_rules` with the current list (even when empty): a broker
    /// that registered the session asks for them.
    RequestApprovalRules,
    /// The broker accepted the unconfirmed rules `rule_ids` (granted under
    /// its current identity and trust): they allow again. Every other
    /// unconfirmed rule is dropped; confirmed ones are untouched →
    /// `approval_rules`.
    ConfirmApprovalRules {
        rule_ids: Vec<String>,
    },
    /// An approval card message the broker put in its chat history (made
    /// and updated only there): the worker keeps a copy in its history, so
    /// a later broker gets the card with the `chat_snapshot`.
    ChatCard {
        message: crate::chat::session::ChatMessage,
    },
    /// The broker's history is incomplete (a `chat` came with `gap`) →
    /// `chat_history_part`s, then `chat_history` with the worker's whole
    /// retained history.
    RequestChatHistory,
    /// The answer to `credential_refresh` `seq`: the credential resolved
    /// again, which the key proxy swaps in.
    Credential {
        seq: u64,
        credential: WireCredential,
    },
    /// The answer to `credential_refresh` `seq`, or unasked (no `seq`:
    /// `atem cred lock`, which drops the credential at once): why no
    /// credential resolved (`no_key` or a `cred_*` refusal).
    CredentialRefused {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seq: Option<u64>,
        refusal: atem_client::session::agent_options::Refusal,
        /// Drop the credential at once, whatever the code: the session may
        /// no longer hold one (its profile no longer lists `credentials`,
        /// or the host is no longer paired with its list pinned).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        drop: bool,
    },
}

/// The identity and trust generation an Atem session rule was granted
/// under (r7.2): a later broker accepts the rule only under the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleGrant {
    pub account_id: String,
    pub atem_device_id: String,
    pub host_trust_gen: u64,
}

/// One Atem session rule a worker holds. `confirmed`: granted or accepted
/// by the broker connected now; a rule is unconfirmed after every new
/// broker connection and allows nothing until the broker confirms it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldRule {
    pub rule: AlwaysRule,
    pub granted_under: RuleGrant,
    pub confirmed: bool,
}

impl std::fmt::Debug for BrokerMsg {
    // Never prints the environment, input bytes or paste text.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BrokerMsg::Start {
                env,
                credential,
                mcp,
            } => {
                write!(
                    f,
                    "Start({:?}, credential {}, {mcp:?})",
                    env.as_ref().map(|e| e.0.len()),
                    credential.is_some()
                )
            }
            BrokerMsg::Write {
                seq,
                bytes,
                input_epoch,
                ..
            } => write!(
                f,
                "Write(seq {seq}, epoch {input_epoch}, {} b64 chars)",
                bytes.len()
            ),
            BrokerMsg::Paste {
                seq,
                text,
                input_epoch,
                ..
            } => write!(
                f,
                "Paste(seq {seq}, epoch {input_epoch}, {} bytes)",
                text.len()
            ),
            BrokerMsg::Model {
                seq,
                model,
                input_epoch,
                ..
            } => write!(f, "Model(seq {seq}, epoch {input_epoch}, {model})"),
            BrokerMsg::CloseMenu { seq } => write!(f, "CloseMenu(seq {seq})"),
            BrokerMsg::SetAside { seq, messages } => {
                write!(f, "SetAside(seq {seq}, {messages} messages)")
            }
            BrokerMsg::NoMessage { seq } => write!(f, "NoMessage(seq {seq})"),
            BrokerMsg::BesideADraft { seq } => write!(f, "BesideADraft(seq {seq})"),
            BrokerMsg::SetInputEpoch { epoch } => write!(f, "SetInputEpoch({epoch})"),
            BrokerMsg::Resize { rows, cols } => write!(f, "Resize({rows}x{cols})"),
            BrokerMsg::Stop => f.write_str("Stop"),
            BrokerMsg::RequestScreen => f.write_str("RequestScreen"),
            BrokerMsg::ApprovalDecision {
                request_id,
                decision,
                rule_id,
                message,
                ..
            } => write!(
                f,
                "ApprovalDecision({request_id}, {decision:?}, rule {rule_id:?}, {} message bytes)",
                message.as_ref().map_or(0, String::len)
            ),
            BrokerMsg::ReleaseApproval { request_id } => write!(f, "ReleaseApproval({request_id})"),
            BrokerMsg::ApprovalsAnswered => f.write_str("ApprovalsAnswered"),
            BrokerMsg::RevokeApprovalRule { rule_id } => write!(f, "RevokeApprovalRule({rule_id})"),
            BrokerMsg::RevokeAllApprovalRules => f.write_str("RevokeAllApprovalRules"),
            BrokerMsg::RequestApprovalRules => f.write_str("RequestApprovalRules"),
            BrokerMsg::ConfirmApprovalRules { rule_ids } => {
                write!(f, "ConfirmApprovalRules({rule_ids:?})")
            }
            BrokerMsg::ChatCard { message } => write!(f, "ChatCard({})", message.message_id),
            BrokerMsg::RequestChatHistory => f.write_str("RequestChatHistory"),
            BrokerMsg::Credential { seq, credential } => {
                write!(f, "Credential({seq}, {credential:?})")
            }
            BrokerMsg::CredentialRefused { seq, refusal, drop } => {
                write!(
                    f,
                    "CredentialRefused({seq:?}, {}, drop {drop})",
                    refusal.as_str()
                )
            }
        }
    }
}

impl BrokerMsg {
    #[cfg(test)]
    pub fn write(seq: u64, bytes: &[u8], input_epoch: u64) -> Self {
        Self::write_until(seq, bytes, input_epoch, None, false)
    }

    /// A write that must not reach the PTY at or after `not_after`, after
    /// releasing the waiting approvals when `release_approvals` (Codex).
    pub fn write_until(
        seq: u64,
        bytes: &[u8],
        input_epoch: u64,
        not_after: Option<u64>,
        release_approvals: bool,
    ) -> Self {
        BrokerMsg::Write {
            seq,
            bytes: STANDARD.encode(bytes),
            input_epoch,
            not_after,
            release_approvals,
            interrupt: false,
        }
    }

    /// The app's Stop, by `write_until`'s rules.
    pub fn interrupt(
        seq: u64,
        input_epoch: u64,
        not_after: Option<u64>,
        release_approvals: bool,
    ) -> Self {
        BrokerMsg::Write {
            seq,
            bytes: STANDARD.encode(b"\x1b"),
            input_epoch,
            not_after,
            release_approvals,
            interrupt: true,
        }
    }
}

/// The agent's activity as its chat adapter reports it; `unknown` when it
/// can't be told (no adapter, hooks inactive, exited).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Activity {
    Ready,
    Working,
    Waiting,
    Unknown,
}

/// Worker → broker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WorkerMsg {
    /// First on every connection (after the agent started).
    Hello {
        session_id: String,
        process_gen: String,
        /// The worker's pid and OS start time (`adopt::process_start_time`).
        pid: u32,
        start_time: u64,
        agent_pid: Option<u32>,
        #[serde(default)]
        agent_start_time: Option<u64>,
        /// Output bytes produced so far.
        offset: u64,
        input_epoch: u64,
        /// Writes and pastes dropped for a stale epoch so far.
        dropped: u64,
        /// The exit status when the agent already exited.
        exited: Option<String>,
        /// The session has a chat adapter (Claude's; Codex's with Atem's
        /// Codex hooks on): it offers chat-v1.
        chat: bool,
        /// The worker's atem build (`cred_agent::build_id`).
        build: String,
        /// The record's model, offered models and sign-in state
        /// (designs/agent-auth.md §4, §5).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        models: Vec<String>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        sign_in: bool,
        /// It runs the session's key proxy (the `credentials` launch
        /// mode): it asks for `credential_refresh`es.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        credentials: bool,
        /// It follows a command typed from the chat (`worker_command`); a
        /// worker of an older build doesn't, and gets none.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        commands: bool,
        /// It follows a `!` command (`worker_shell`), as `commands`.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        shell: bool,
    },
    /// Raw PTY output (base64) starting at stream position `offset`.
    Output {
        bytes: String,
        offset: u64,
    },
    /// The canonical screen as ANSI (base64): reset, contents, input modes;
    /// `output` from `offset` on follows. Sent on `request_screen`, and
    /// unasked after output was skipped because the broker fell behind.
    Screen {
        restore: String,
        offset: u64,
        rows: u16,
        cols: u16,
    },
    /// What the chat adapter read since the last `chat`, in the order the
    /// App handles it (events, log, turn ends follow the log), with the
    /// terminal input count at that moment, without a draft's
    /// (`typed::Typed::sent`), and the adapter's capability. At most `worker_chat::BATCH_BYTES` of items; a text over the chat cap
    /// ends with `… (truncated)`. `gap`: items dropped right before these
    /// (no broker took them in time), so the history is incomplete.
    Chat {
        events: Vec<AgentEvent>,
        log: Vec<LogItem>,
        input_count: u64,
        chat_v1: bool,
        reason: Option<String>,
        /// What the adapter's chat can't provide (`Capabilities::unavailable`:
        /// `streaming`, `reasoning`, `always_allow`, `error_details`).
        #[serde(default)]
        unavailable: Vec<String>,
        #[serde(default)]
        gap: u64,
    },
    /// On every connection, before any `chat`: the worker's chat session
    /// (authoritative; it read everything held back meanwhile), so a broker
    /// that adopts this worker goes on from its status and history.
    /// `snapshot.history` holds the newest messages only when the whole
    /// retained history doesn't fit one line: the older ones come first, in
    /// `chat_history_part`s (oldest first) that the broker prepends.
    ChatSnapshot {
        snapshot: crate::chat::session::ChatSnapshot,
        input_count: u64,
        chat_v1: bool,
        reason: Option<String>,
        #[serde(default)]
        unavailable: Vec<String>,
        /// The approvals (`approval_id`) that still wait, told again right
        /// after it: every other card of the history still pending has ended.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        waiting: Vec<String>,
    },
    /// Older history ahead of a `chat_snapshot` or `chat_history`, at most
    /// `worker_chat::SNAPSHOT_CHUNK_BYTES` of messages per line.
    ChatHistoryPart {
        history: Vec<crate::chat::session::ChatMessage>,
    },
    /// Answers `request_chat_history`: the worker's chat state (status,
    /// turns, input mark) with the newest messages of its retained history
    /// in `snapshot.history` (older ones in the `chat_history_part`s before
    /// it).
    ChatHistory {
        snapshot: crate::chat::session::ChatSnapshot,
    },
    Activity {
        state: Activity,
    },
    Exited {
        status: String,
    },
    WriteResult {
        seq: u64,
        ok: bool,
        bytes_written: usize,
        /// Dropped for a stale input epoch (nothing written).
        #[serde(default)]
        dropped: bool,
        /// Refused before anything was queued (nothing written): the agent
        /// exited, invalid bytes, a paste with control characters, a full
        /// queue. A writer error after queueing leaves it false.
        #[serde(default)]
        no_effect: bool,
        /// Consumed (nothing written, `no_effect`): the input handed a
        /// waiting approval to the agent's own dialog, which the user
        /// hadn't seen yet (`APPROVAL_HANDED`).
        #[serde(default)]
        consumed: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Error {
        text: String,
    },
    /// For the session's frontend (e.g. where the session log was saved).
    Notice {
        text: String,
    },
    /// The agent said it is signed out (`needed`), or answered normally
    /// since (designs/agent-auth.md §4): kept in the record first.
    SignIn {
        needed: bool,
    },
    /// The `input_count`th terminal input emptied the agent's input: what was
    /// typed is no draft any more.
    InputEmptied {
        input_count: u64,
        /// Nor is a prompt that an Esc put back into it.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        all: bool,
    },
    /// How `set_aside` `seq` goes on.
    Aside {
        seq: u64,
        step: AsideStep,
    },
    /// Chat prompts are held back now, and why (`None`: no longer): sent on
    /// every change and on connecting. A chat message waits at the broker
    /// meanwhile rather than be consumed.
    PromptsHeld {
        why: Option<Held>,
        /// A question that holds every chat prompt and `model` switch, to
        /// a ready agent too (Codex's plan and rate-limit prompts, shown
        /// after a turn ended), which the broker refuses too; else a
        /// question holds mid-turn messages only (an approval always holds every
        /// one). Written only when on.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        all: bool,
        /// A menu that a command from the chat opened (`worker_command`):
        /// it holds every chat prompt and `model` switch. Never beside a
        /// `why`; written only when on.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        menu: bool,
        /// The input box holds text that `set_aside` can put aside without
        /// losing anything. Written only when on.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        aside: bool,
        /// Claude Code holds a draft that was set aside: told before the
        /// `input_emptied` of the empty box. Written only when on.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        draft_aside: bool,
    },
    /// The agent's permission prompt waits for a decision (its hook runs):
    /// what the card shows, redacted (`worker_approvals`); `always_rules` are
    /// the agent's own suggestions (Claude) or the Atem session rule the card
    /// offers (Codex). Claude's still waiting are told to every new broker
    /// again, after the `chat_snapshot`.
    ApprovalRequest {
        request_id: String,
        /// The approval's id for as long as it waits, whichever broker hears
        /// of it. A worker that doesn't send one asks each broker once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        approval_id: Option<String>,
        /// How long ago the agent asked.
        #[serde(default)]
        waited_ms: u64,
        tool: String,
        summary: String,
        always_rules: Vec<AlwaysRule>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        questions: Option<Vec<Question>>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        plan: Option<String>,
    },
    /// The prompt ended without the broker's decision being taken:
    /// `answered_terminal`, `interrupted`, `timed_out` or `process_ended`.
    ApprovalClosed {
        request_id: String,
        reason: ApprovalCloseReason,
    },
    /// What became of the broker's decision (see `ApplyOutcome`).
    ApprovalApplied {
        request_id: String,
        outcome: ApplyOutcome,
    },
    /// Something is in the way of an answer to this question, or no longer is: an
    /// app's is refused meanwhile (Codex, whose questions the worker answers by
    /// typing).
    ApprovalBusy {
        request_id: String,
        busy: Option<InTheWay>,
    },
    /// What the terminal answered to a question, before its `approval_closed`.
    ApprovalAnswers {
        request_id: String,
        answers: Vec<QuestionAnswer>,
    },
    /// The person's words of an answer went into the agent's input as a message:
    /// the chat's entry of it is theirs.
    ApprovalTyped {
        request_id: String,
        text: String,
        at_ms: i64,
    },
    /// The worker answered a request allow itself: it matched the Atem
    /// session rule `rule_id` (r7.2). `tool`/`summary` redacted as on a
    /// card; no approval was opened.
    ApprovalAutoAllowed {
        request_id: String,
        rule_id: String,
        tool: String,
        summary: String,
    },
    /// The session's Atem session rules (the whole list, with what each
    /// was granted under and whether this broker confirmed it), on every
    /// connection when there are any and whenever they change.
    ApprovalRules {
        rules: Vec<HeldRule>,
    },
    /// The answer to `revoke_approval_rule`: `ok` when the rule was active.
    ApprovalRuleRevoked {
        rule_id: String,
        ok: bool,
    },
    /// The hook took an `allow_always` choosing the request's session rule,
    /// but the session holds 32: allowed once, the rule not kept. Sent
    /// before that request's `approval_applied`.
    ApprovalRuleNotKept {
        request_id: String,
    },
    /// The key proxy wants its credential resolved again (about every 60 s,
    /// right after an upstream 401, or while it holds none) →
    /// `credential` or `credential_refused` with the same `seq`.
    CredentialRefresh {
        seq: u64,
    },
}

/// What became of a decision the broker sent for a waiting approval.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyOutcome {
    /// The hook took it and nothing contradicts it: the agent applied it
    /// (the contract's `completed`).
    Ok,
    /// The hook took it, but the terminal may have answered first: the tool
    /// ran after a deny, was refused after an allow, or the terminal's
    /// answer predates the claim (`outcome_unknown`).
    Unknown,
    /// Never handed over: unknown or closed request, a rule that wasn't
    /// offered, or the file couldn't be written (nothing reached the agent).
    NotDelivered,
    /// Something is in the way: not typed, or not to its end. The question gets
    /// a new card.
    Busy(InTheWay),
}

/// What is in the way of an answer that the worker would type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InTheWay {
    /// Somebody at the terminal is answering, or the screen isn't clearly the
    /// question.
    Somebody,
    /// An app's answer was typed in part: Codex didn't take its last key, or what
    /// it left still stands there.
    Stuck,
}

impl InTheWay {
    /// What the app hears.
    pub fn detail(self) -> &'static str {
        match self {
            InTheWay::Somebody => DETAIL_ANSWERED_THERE,
            InTheWay::Stuck => DETAIL_ANSWER_STUCK,
        }
    }
}

impl WorkerMsg {
    pub fn output(bytes: &[u8], offset: u64) -> Self {
        WorkerMsg::Output {
            bytes: STANDARD.encode(bytes),
            offset,
        }
    }
}

#[derive(Serialize)]
struct OutLine<'a, T> {
    v: u32,
    #[serde(flatten)]
    message: &'a T,
}

fn encode<T: Serialize>(message: &T) -> String {
    let mut line = serde_json::to_string(&OutLine {
        v: WORKER_PROTOCOL,
        message,
    })
    .expect("worker messages serialize");
    line.push('\n');
    line
}

pub fn encode_broker(message: &BrokerMsg) -> String {
    encode(message)
}

/// [`encode_broker`] into one buffer of exactly the line's size (counted
/// by a first pass that writes nothing, so no growth leaves a copy behind),
/// wiped when dropped: for the lines that may hold a credential (`start`,
/// `credential`).
pub fn encode_broker_wiped(message: &BrokerMsg) -> zeroize::Zeroizing<String> {
    /// A sink that only counts.
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let line = OutLine {
        v: WORKER_PROTOCOL,
        message,
    };
    let mut count = Count(0);
    serde_json::to_writer(&mut count, &line).expect("worker messages serialize");
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(count.0 + 1));
    serde_json::to_writer(&mut *bytes, &line).expect("worker messages serialize");
    bytes.push(b'\n');
    debug_assert_eq!(bytes.len(), count.0 + 1);
    // The buffer moves into the string: no copy.
    let bytes = std::mem::take(&mut *bytes);
    zeroize::Zeroizing::new(String::from_utf8(bytes).expect("JSON is UTF-8"))
}

pub fn encode_worker(message: &WorkerMsg) -> String {
    encode(message)
}

fn parse_line(line: &str) -> Result<serde_json::Value, String> {
    if line.len() > MAX_LINE {
        return Err("message too long".into());
    }
    let value: serde_json::Value =
        serde_json::from_str(line.trim_end()).map_err(|e| format!("invalid message: {e}"))?;
    match value.get("v").and_then(|v| v.as_u64()) {
        Some(v) if v == u64::from(WORKER_PROTOCOL) => Ok(value),
        Some(v) => Err(format!(
            "worker protocol {v} isn't supported (this atem speaks {WORKER_PROTOCOL})"
        )),
        None => Err("message without a version".into()),
    }
}

/// A broker line, checked for version and bounds.
pub fn decode_broker(line: &str) -> Result<BrokerMsg, String> {
    let message: BrokerMsg =
        serde_json::from_value(parse_line(line)?).map_err(|e| format!("invalid message: {e}"))?;
    match &message {
        BrokerMsg::Write { bytes, .. } => {
            write_bytes(bytes)?;
        }
        BrokerMsg::Paste { text, .. } if text.len() > MAX_PASTE => {
            return Err(format!("a paste holds at most {MAX_PASTE} bytes"));
        }
        BrokerMsg::Start {
            env, credential, ..
        } => {
            if let Some(env) = env {
                crate::session::check_env(&env.to_os())?;
            }
            if credential.as_ref().is_some_and(|c| !c.valid()) {
                return Err("a credential out of its form".into());
            }
        }
        BrokerMsg::Credential { credential, .. } if !credential.valid() => {
            return Err("a credential out of its form".into());
        }
        BrokerMsg::ApprovalDecision {
            message: Some(m), ..
        } if m.len() > MAX_APPROVAL_MESSAGE_BYTES => {
            return Err(format!(
                "an approval message holds at most {MAX_APPROVAL_MESSAGE_BYTES} bytes"
            ));
        }
        BrokerMsg::ApprovalDecision {
            answers: Some(answers),
            ..
        } if answers.len() > MAX_QUESTIONS
            || answers.iter().any(|a| a.problem_anywhere().is_some()) =>
        {
            return Err("answers out of their form".into());
        }
        BrokerMsg::Model { model, .. }
            if !atem_client::session::agent_options::is_model_name(model) =>
        {
            return Err("not a model name".into());
        }
        _ => {}
    }
    Ok(message)
}

pub fn decode_worker(line: &str) -> Result<WorkerMsg, String> {
    serde_json::from_value(parse_line(line)?).map_err(|e| format!("invalid message: {e}"))
}

/// `write` bytes decoded (1..=MAX_WRITE of them).
pub fn write_bytes(encoded: &str) -> Result<Vec<u8>, String> {
    let bytes = STANDARD
        .decode(encoded)
        .map_err(|_| "write bytes aren't base64".to_string())?;
    if bytes.is_empty() || bytes.len() > MAX_WRITE {
        return Err(format!("a write holds 1..={MAX_WRITE} bytes"));
    }
    Ok(bytes)
}

pub fn b64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

pub fn unb64(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::adapter::{Outcome, Part};

    fn credential() -> WireCredential {
        WireCredential {
            kind: CredentialKind::ApiKey,
            upstream: "https://api.anthropic.com".into(),
            value: "sk-ant-dummy-0001".to_string().into(),
        }
    }

    fn mcp_server() -> McpServer {
        McpServer {
            name: "GitHub Copilot".into(),
            url: Some("https://mcp.example.com/mcp".into()),
            headers: [("X-Key".to_string(), "sk-\"hunter4\"".to_string().into())].into(),
            query: Some("key=hunter5".to_string().into()),
        }
    }

    /// A credential out of #237's forms never reaches a worker: a value
    /// of 0 or 4,097 bytes or with a space, an empty upstream.
    #[test]
    fn credentials_are_checked_on_the_wire() {
        let with = |value: &str, upstream: &str| BrokerMsg::Credential {
            seq: 1,
            credential: WireCredential {
                kind: CredentialKind::AuthToken,
                upstream: upstream.into(),
                value: value.to_string().into(),
            },
        };
        let ok = "https://api.anthropic.com";
        assert!(decode_broker(&encode_broker(&with("k", ok))).is_ok());
        assert!(decode_broker(&encode_broker(&with(&"k".repeat(4096), ok))).is_ok());
        for (value, upstream) in [
            ("", ok),
            ("a b", ok),
            ("k\n", ok),
            (&*"k".repeat(4097), ok),
            ("k", ""),
        ] {
            assert!(
                decode_broker(&encode_broker(&with(value, upstream))).is_err(),
                "{value:?} {upstream:?}"
            );
        }
        let start = BrokerMsg::Start {
            env: None,
            credential: Some(WireCredential {
                value: String::new().into(),
                ..credential()
            }),
            mcp: Vec::new(),
        };
        assert!(decode_broker(&encode_broker(&start)).is_err());
        let line = encode_broker(&BrokerMsg::CredentialRefused {
            seq: None,
            refusal: atem_client::session::agent_options::Refusal::CredLocked,
            drop: false,
        });
        assert_eq!(
            line.trim_end(),
            r#"{"v":1,"op":"credential_refused","refusal":"cred_locked"}"#
        );
    }

    /// A line that may hold a credential is built in one buffer of exactly
    /// its size (a growth would leave a copy behind), below and above the
    /// 16 KiB the first build reserved, the same bytes `encode_broker`
    /// writes.
    #[test]
    fn a_wiped_line_is_sized_exactly() {
        for vars in [0, 1, 200, 2000] {
            let env: Vec<(String, String)> = (0..vars)
                .map(|i| (format!("VAR_{i}"), "v".repeat(40)))
                .collect();
            let start = BrokerMsg::Start {
                env: Some(LaunchEnv(env)),
                credential: Some(credential()),
                mcp: Vec::new(),
            };
            let wiped = encode_broker_wiped(&start);
            assert_eq!(wiped.as_str(), encode_broker(&start));
            assert_eq!(wiped.capacity(), wiped.len(), "{vars} vars");
            if vars == 2000 {
                assert!(wiped.len() > 16 * 1024);
            }
        }
        let answer = BrokerMsg::Credential {
            seq: 1,
            credential: credential(),
        };
        let wiped = encode_broker_wiped(&answer);
        assert_eq!(wiped.as_str(), encode_broker(&answer));
        assert_eq!(wiped.capacity(), wiped.len());
    }

    #[test]
    fn broker_messages_round_trip_as_versioned_lines() {
        let messages = vec![
            BrokerMsg::Start {
                env: Some(LaunchEnv(vec![("PATH".into(), "/bin".into())])),
                credential: None,
                mcp: Vec::new(),
            },
            BrokerMsg::Start {
                env: None,
                credential: None,
                mcp: Vec::new(),
            },
            BrokerMsg::Start {
                env: Some(LaunchEnv(vec![("PATH".into(), "/bin".into())])),
                credential: Some(credential()),
                mcp: Vec::new(),
            },
            BrokerMsg::Start {
                env: None,
                credential: None,
                mcp: vec![mcp_server()],
            },
            BrokerMsg::Credential {
                seq: 3,
                credential: credential(),
            },
            BrokerMsg::CredentialRefused {
                seq: Some(4),
                refusal: atem_client::session::agent_options::Refusal::CredLocked,
                drop: false,
            },
            BrokerMsg::CredentialRefused {
                seq: Some(5),
                refusal: atem_client::session::agent_options::Refusal::CredUnavailable,
                drop: true,
            },
            BrokerMsg::CredentialRefused {
                seq: None,
                refusal: atem_client::session::agent_options::Refusal::CredLocked,
                drop: false,
            },
            BrokerMsg::write(1, b"hi\r", 3),
            BrokerMsg::Paste {
                seq: 2,
                text: "fix it".into(),
                input_epoch: 3,
                not_after: None,
                release_approvals: false,
                mid_turn: false,
                request_id: None,
                message: false,
                command: false,
            },
            BrokerMsg::write_until(5, b"x", 3, Some(123_456_789), true),
            BrokerMsg::Paste {
                seq: 6,
                text: "go".into(),
                input_epoch: 3,
                not_after: Some(987_654_321),
                release_approvals: true,
                mid_turn: true,
                request_id: Some("f1".into()),
                message: true,
                command: false,
            },
            BrokerMsg::SetInputEpoch { epoch: 4 },
            BrokerMsg::Resize {
                rows: 30,
                cols: 100,
            },
            BrokerMsg::Stop,
            BrokerMsg::RequestScreen,
            BrokerMsg::ApprovalDecision {
                request_id: "a1".into(),
                decision: ApprovalDecision::AllowAlways,
                rule_id: Some("r0-ab".into()),
                granted_under: Some(RuleGrant {
                    account_id: "acct".into(),
                    atem_device_id: "dev".into(),
                    host_trust_gen: 3,
                }),
                message: None,
                answers: None,
            },
            BrokerMsg::ConfirmApprovalRules {
                rule_ids: vec!["r0-ab".into()],
            },
            BrokerMsg::ApprovalDecision {
                request_id: "a1".into(),
                decision: ApprovalDecision::Deny,
                rule_id: None,
                granted_under: None,
                message: Some("no".into()),
                answers: None,
            },
            BrokerMsg::ReleaseApproval {
                request_id: "a1".into(),
            },
            BrokerMsg::ApprovalsAnswered,
            BrokerMsg::ApprovalDecision {
                request_id: "a1".into(),
                decision: ApprovalDecision::Answer,
                rule_id: None,
                granted_under: None,
                message: None,
                answers: Some(vec![QuestionAnswer {
                    options: vec![0],
                    text: None,
                }]),
            },
            BrokerMsg::Model {
                seq: 5,
                model: "opus[1m]".into(),
                input_epoch: 2,
                not_after: Some(9),
                command: None,
            },
            BrokerMsg::BesideADraft { seq: 6 },
        ];
        for message in messages {
            let line = encode_broker(&message);
            assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
            let value: serde_json::Value = serde_json::from_str(&line).unwrap();
            assert_eq!(value["v"], 1);
            assert_eq!(decode_broker(&line).unwrap(), message);
        }
        let value: serde_json::Value =
            serde_json::from_str(&encode_broker(&BrokerMsg::SetInputEpoch { epoch: 4 })).unwrap();
        assert_eq!(value["op"], "set_input_epoch");
    }

    #[test]
    fn worker_messages_round_trip_with_chat_items() {
        let messages = vec![
            WorkerMsg::Hello {
                session_id: "ses-abcdefgh2345".into(),
                process_gen: "g".into(),
                pid: 7,
                start_time: 99,
                agent_pid: Some(8),
                agent_start_time: Some(101),
                offset: 3,
                input_epoch: 2,
                dropped: 1,
                exited: None,
                chat: true,
                build: "0.7.1+1".into(),
                model: Some("opus[1m]".into()),
                models: vec!["sonnet".into(), "opus[1m]".into()],
                sign_in: true,
                credentials: true,
                commands: false,
                shell: false,
            },
            WorkerMsg::SignIn { needed: false },
            WorkerMsg::CredentialRefresh { seq: 7 },
            WorkerMsg::InputEmptied {
                input_count: 5,
                all: false,
            },
            WorkerMsg::InputEmptied {
                input_count: 6,
                all: true,
            },
            WorkerMsg::Aside {
                seq: 4,
                step: AsideStep::Next,
            },
            WorkerMsg::Aside {
                seq: 4,
                step: AsideStep::Over {
                    draft: Some(Draft::SetAside),
                },
            },
            WorkerMsg::Aside {
                seq: 4,
                step: AsideStep::Over { draft: None },
            },
            WorkerMsg::PromptsHeld {
                why: Some(Held::Question),
                all: false,
                menu: false,
                aside: false,
                draft_aside: false,
            },
            WorkerMsg::PromptsHeld {
                why: Some(Held::Question),
                all: true,
                menu: false,
                aside: false,
                draft_aside: false,
            },
            WorkerMsg::PromptsHeld {
                why: None,
                all: false,
                menu: false,
                aside: false,
                draft_aside: false,
            },
            WorkerMsg::output(b"x", 9),
            WorkerMsg::Screen {
                restore: b64(b"\x1bc"),
                offset: 9,
                rows: 24,
                cols: 80,
            },
            WorkerMsg::Chat {
                events: vec![
                    AgentEvent::SessionStarted {
                        session_id: "s".into(),
                        log_path: "/tmp/l.jsonl".into(),
                        source: "startup".into(),
                        same_log: false,
                    },
                    AgentEvent::PromptSubmitted {
                        text: "hi".into(),
                        turn_id: Some("turn-1".into()),
                        at_ms: Some(17),
                    },
                    AgentEvent::TurnEnded { at_ms: None },
                ],
                log: vec![
                    LogItem::AssistantPart {
                        message_id: "m".into(),
                        part: Part::Text {
                            id: "p".into(),
                            markdown: "**ok**".into(),
                        },
                        turn_id: "t".into(),
                        created_at_ms: 1,
                        error: false,
                    },
                    LogItem::Backfill(Box::new(LogItem::TurnEnded {
                        turn_id: "t".into(),
                        outcome: Outcome::Done,
                        at_ms: 5,
                    })),
                ],
                input_count: 2,
                chat_v1: true,
                reason: None,
                unavailable: vec!["streaming".into(), "reasoning".into()],
                gap: 3,
            },
            WorkerMsg::Activity {
                state: Activity::Working,
            },
            WorkerMsg::Exited { status: "0".into() },
            WorkerMsg::WriteResult {
                seq: 1,
                ok: false,
                bytes_written: 0,
                dropped: true,
                no_effect: false,
                consumed: false,
                error: None,
            },
            WorkerMsg::Error { text: "e".into() },
            WorkerMsg::ApprovalRequest {
                request_id: "a1".into(),
                approval_id: Some("11111111-1111-4111-8111-111111111111".into()),
                waited_ms: 5,
                tool: "Bash".into(),
                summary: "ls".into(),
                always_rules: vec![AlwaysRule {
                    rule_id: "r0-ab".into(),
                    label: "Allow Bash(ls:*)".into(),
                    scope: "this session only".into(),
                }],
                questions: None,
                plan: None,
            },
            WorkerMsg::ApprovalClosed {
                request_id: "a1".into(),
                reason: ApprovalCloseReason::AnsweredTerminal,
            },
            WorkerMsg::ApprovalApplied {
                request_id: "a1".into(),
                outcome: ApplyOutcome::Unknown,
            },
            WorkerMsg::ApprovalBusy {
                request_id: "a1".into(),
                busy: Some(InTheWay::Stuck),
            },
            WorkerMsg::ApprovalAnswers {
                request_id: "a1".into(),
                answers: vec![QuestionAnswer {
                    options: vec![1],
                    text: None,
                }],
            },
            WorkerMsg::ApprovalTyped {
                request_id: "a1".into(),
                text: "Name it water.txt".into(),
                at_ms: 1_760_500_000_000,
            },
        ];
        for message in messages {
            let line = encode_worker(&message);
            assert_eq!(decode_worker(&line).unwrap(), message, "{line}");
        }
    }

    #[test]
    fn versions_and_bounds_are_checked() {
        assert!(decode_broker(r#"{"v":2,"op":"stop"}"#).is_err());
        assert!(decode_broker(r#"{"op":"stop"}"#).is_err());
        assert!(decode_broker(r#"{"v":1,"op":"nope"}"#).is_err());
        assert!(decode_broker(&encode_broker(&BrokerMsg::write(1, b"", 0))).is_err());
        assert!(
            decode_broker(&encode_broker(&BrokerMsg::write(
                1,
                &vec![b'x'; MAX_WRITE + 1],
                0
            )))
            .is_err()
        );
        assert!(
            decode_broker(&encode_broker(&BrokerMsg::write(
                1,
                &vec![b'x'; MAX_WRITE],
                0
            )))
            .is_ok()
        );
        let paste = |n| BrokerMsg::Paste {
            seq: 1,
            text: "a".repeat(n),
            input_epoch: 0,
            not_after: None,
            release_approvals: false,
            mid_turn: false,
            request_id: None,
            message: false,
            command: false,
        };
        assert!(decode_broker(&encode_broker(&paste(MAX_PASTE))).is_ok());
        assert!(decode_broker(&encode_broker(&paste(MAX_PASTE + 1))).is_err());
        let model = |name: &str| BrokerMsg::Model {
            seq: 1,
            model: name.into(),
            input_epoch: 0,
            not_after: None,
            command: None,
        };
        assert!(decode_broker(&encode_broker(&model("opus[1m]"))).is_ok());
        for bad in ["", "opus 4", "opus\r", "a/model b\x1b"] {
            assert!(
                decode_broker(&encode_broker(&model(bad))).is_err(),
                "{bad:?}"
            );
        }
        let many = (0..513).map(|i| (format!("K{i}"), "v".into())).collect();
        let start = BrokerMsg::Start {
            env: Some(LaunchEnv(many)),
            credential: None,
            mcp: Vec::new(),
        };
        assert!(decode_broker(&encode_broker(&start)).is_err());
        let long = format!(r#"{{"v":1,"op":"stop","x":"{}"}}"#, "a".repeat(MAX_LINE));
        assert!(decode_broker(&long).is_err());
        assert!(decode_worker(r#"{"v":2,"op":"exited","status":"0"}"#).is_err());
        let deny = |n| BrokerMsg::ApprovalDecision {
            request_id: "a".into(),
            decision: ApprovalDecision::Deny,
            rule_id: None,
            granted_under: None,
            message: Some("m".repeat(n)),
            answers: None,
        };
        assert!(decode_broker(&encode_broker(&deny(MAX_APPROVAL_MESSAGE_BYTES))).is_ok());
        assert!(decode_broker(&encode_broker(&deny(MAX_APPROVAL_MESSAGE_BYTES + 1))).is_err());
        let answer = |answers: Vec<QuestionAnswer>| BrokerMsg::ApprovalDecision {
            request_id: "a".into(),
            decision: ApprovalDecision::Answer,
            rule_id: None,
            granted_under: None,
            message: None,
            answers: Some(answers),
        };
        let words = |text: &str| QuestionAnswer {
            options: Vec::new(),
            text: Some(text.into()),
        };
        let taken = |m: &BrokerMsg| decode_broker(&encode_broker(m)).is_ok();
        assert!(taken(&answer(vec![words("green\ttea"); MAX_QUESTIONS])));
        assert!(!taken(&answer(vec![words("tea"); MAX_QUESTIONS + 1])));
        assert!(!taken(&answer(vec![words("\u{1b}[A")])));
    }

    #[test]
    fn broker_messages_never_print_secrets() {
        let start = BrokerMsg::Start {
            env: Some(LaunchEnv(vec![("API_KEY".into(), "sk-secret".into())])),
            credential: Some(WireCredential {
                kind: CredentialKind::AuthToken,
                upstream: "https://gateway.example.com/secret-path".into(),
                value: "sk-ant-hunter3".to_string().into(),
            }),
            mcp: vec![mcp_server()],
        };
        let paste = BrokerMsg::Paste {
            seq: 1,
            text: "my password is hunter2".into(),
            input_epoch: 0,
            not_after: None,
            release_approvals: false,
            mid_turn: false,
            request_id: None,
            message: false,
            command: false,
        };
        let deny = BrokerMsg::ApprovalDecision {
            request_id: "a1".into(),
            decision: ApprovalDecision::Deny,
            rule_id: None,
            granted_under: None,
            message: Some("hunter2".into()),
            answers: Some(vec![QuestionAnswer {
                options: Vec::new(),
                text: Some("hunter3".into()),
            }]),
        };
        let text = format!(
            "{start:?} {paste:?} {:?} {deny:?}",
            BrokerMsg::write(1, b"hunter2", 0)
        );
        for secret in [
            "sk-secret",
            "API_KEY",
            "hunter2",
            "aHVudGVyMg",
            "hunter3",
            "secret-path",
        ] {
            assert!(!text.contains(secret), "{text}");
        }
    }

    /// A session with no model writes no model field, and its spec and
    /// record files load.
    #[test]
    fn spec_and_record_files_without_model_fields_load() {
        let spec: WorkerSpec = serde_json::from_str(
            r#"{"session_id":"ses-abcdefgh2345","process_gen":"g","provider":"claude",
                "cwd":"/w","rows":24,"cols":80,"socket":"/s"}"#,
        )
        .unwrap();
        assert_eq!((spec.model, spec.models.len()), (None, 0));
        let record: WorkerRecord = serde_json::from_str(
            r#"{"session_id":"ses-abcdefgh2345","process_gen":"g","provider":"claude",
                "cwd":"/w","created_at_ms":1,"socket":"/s","worker_pid":2,"start_time":3,
                "agent_pid":4,"agent_start_time":5,"exited":null}"#,
        )
        .unwrap();
        assert_eq!(
            (&record.model, record.models.len(), record.sign_in),
            (&None, 0, false)
        );
        let bytes = serde_json::to_string(&record).unwrap();
        for key in ["model", "sign_in"] {
            assert!(!bytes.contains(key), "{bytes}");
        }
        let switched = WorkerRecord {
            model: Some("opus".into()),
            models: vec!["sonnet".into(), "opus".into()],
            sign_in: true,
            ..record
        };
        let back: WorkerRecord =
            serde_json::from_str(&serde_json::to_string(&switched).unwrap()).unwrap();
        assert_eq!(back, switched);
    }
}
