//! atem-session v1 wire types (§1–§7) and the strict decoder.
//!
//! `decode` runs in three layers:
//! 1. `canonical::parse_strict` — size bound before anything is allocated,
//!    UTF-8, duplicate keys at any depth, lone surrogates, unsafe integers;
//! 2. serde into the typed messages below — integers are `u64`, so a fraction,
//!    exponent, negative or string where an integer is required is refused, and
//!    every required field must be present (unknown fields are ignored);
//! 3. `validate` — the §1 representation rules (UUID v4, `session_id`, opaque
//!    ids, counter range, bounds) and per-op rules (`lease_epoch` presence,
//!    payload shape per kind).
//!
//! Every decode failure is `unsupported_version` (§7: out-of-range
//! representation); `DecodeError::id` carries the request id when it could be
//! read, so the host can still answer with `re`.
//!
//! terminal-v1 requests decode into `TerminalRequest` (terminal ids are
//! session ids); a terminal-v1 or chat-v1 request without its `binding`
//! doesn't decode.

use super::files::{ChatFile, FileState};
use super::questions::{self, Question, QuestionAnswer};
use crate::canonical::{self, MAX_SAFE_INTEGER, Numbers};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

pub const VERSION: u64 = 1;
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
pub const MAX_PROMPT_BYTES: usize = 32_768;
pub const MAX_REQUEST_IDS: usize = 64;
pub const MAX_DETAIL_BYTES: usize = 512;
pub const MAX_OPAQUE_ID_BYTES: usize = 128;
/// Approvals (r7): `tool` 1–128 bytes, `summary` ≤ 512 bytes, each offered
/// rule's `label`/`scope` 1–256 bytes, ≤ 8 rules, a deny `message` ≤ 2048
/// bytes. Those of questions and plans are in `questions`.
pub const MAX_APPROVAL_TOOL_BYTES: usize = 128;
pub const MAX_APPROVAL_SUMMARY_BYTES: usize = 512;
pub const MAX_RULE_TEXT_BYTES: usize = 256;
pub const MAX_ALWAYS_RULES: usize = 8;
pub const MAX_APPROVAL_MESSAGE_BYTES: usize = 2048;
/// Atem session rules (r7.2) a session holds at once.
pub const MAX_SESSION_RULES: usize = 32;
/// In-flight requests per attachment (enforced by the host; excess → `busy`).
pub const MAX_IN_FLIGHT: usize = 64;
/// The host-local principal that submits delegated tasks' prompts
/// (delegated host-work design I.4.2, session-v1 R9.14): a bare word like
/// `local`, so no principal a channel admits (`member:`, `service:`,
/// `browser:`) or a host sender (`host:`) can be it. It uses one internal
/// attachment and is never welcomed over a link.
pub const HOST_WORK_PRINCIPAL: &str = "host-work";

// ── Representation helpers (§1) ───────────────────────────────────────────

/// Lowercase canonical UUID v4 (`8-4-4-4-12`, version 4, RFC 4122 variant).
pub fn is_uuid_v4(s: &str) -> bool {
    is_uuid(s, b'4')
}

/// Lowercase canonical UUID v5: a reply's `result_id` is one.
pub fn is_uuid_v5(s: &str) -> bool {
    is_uuid(s, b'5')
}

fn is_uuid(s: &str, version: u8) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
        })
        && b[14] == version
        && matches!(b[19], b'8' | b'9' | b'a' | b'b')
}

/// `ses-` + exactly 12 chars of `[a-z2-7]`.
pub fn is_session_id(s: &str) -> bool {
    s.strip_prefix("ses-").is_some_and(|rest| {
        rest.len() == 12
            && rest
                .bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    })
}

/// 1–128 bytes of `[A-Za-z0-9._:-]`.
pub fn is_opaque_id(s: &str) -> bool {
    (1..=MAX_OPAQUE_ID_BYTES).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'-'))
}

/// SHA-256, lowercase hex, 64 chars.
pub fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

pub(super) fn check(ok: bool, what: &str) -> Result<(), String> {
    if ok {
        Ok(())
    } else {
        Err(format!("invalid {what}"))
    }
}

fn uuid(s: &str, what: &str) -> Result<(), String> {
    check(is_uuid_v4(s), what)
}

/// Counters and times: JSON integers 0 ≤ n ≤ 2^53−1 (§1).
fn safe(n: u64, what: &str) -> Result<(), String> {
    check(n <= MAX_SAFE_INTEGER, what)
}

/// Display text: bounded, and no control characters (C0, DEL, C1) except
/// the ones `allowed` (none for one-line text).
pub(super) fn text(
    s: &str,
    min: usize,
    max: usize,
    allowed: &[char],
    what: &str,
) -> Result<(), String> {
    let clean = s.chars().all(|c| !c.is_control() || allowed.contains(&c));
    check((min..=max).contains(&s.len()) && clean, what)
}

fn detail(d: &Option<String>) -> Result<(), String> {
    check(
        d.as_ref().is_none_or(|d| d.len() <= MAX_DETAIL_BYTES),
        "detail",
    )
}

// ── Codes and enums ───────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    UnsupportedVersion,
    Unauthorized,
    Forbidden,
    StaleTarget,
    UnknownSession,
    LeaseHeld,
    StaleLease,
    RequestIdReused,
    ReceiptLimit,
    SessionClosed,
    Busy,
    Paused,
    /// r8: a well-formed message of a known op whose fields break its rules.
    InvalidRequest,
    /// A file upload the host has no room for.
    NoSpace,
    /// An uploaded file's bytes aren't the file named; the host dropped them.
    DigestMismatch,
    /// A `submit` names files that aren't ready (`file_ids`); nothing was
    /// accepted.
    FilesNotReady,
    /// `file_get`: the host has no such file of a message (any more).
    FileGone,
    /// `file_get`: what stands there isn't the file that was sent.
    FileChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    View,
    /// Leases and every lease-scoped mutation, including approval answers.
    Control,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Running,
    Exited,
    Interrupted,
    RecoveryRequired,
    Closed,
    Removed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Activity {
    Ready,
    Working,
    Waiting,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseChangeReason {
    Granted,
    Takeover,
    LocalInput,
    Expired,
    Released,
    Revoked,
    ProcessEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptKind {
    Prompt,
    Interrupt,
    Stop,
    /// The answer to a pending approval (r7).
    Approval,
    /// Revokes one of the session's Atem session rules (r7.2).
    ApprovalRuleRevoke,
    /// Switches the session's model (`session.model`, designs/agent-auth.md
    /// §5): only to a host listing the feature.
    Model,
}

/// A `prompt` submit's `deliver` mode (session-v1 §6): how a prompt meets
/// a busy agent. A client sends `deliver: "X"` only to a host whose
/// welcome lists `chat.X`; without `deliver` the prompt is today's (refused
/// while the agent works).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deliver {
    /// `queue` (`chat.queue`): given to the agent at once when it can be,
    /// also while it works, else kept until it can (session-v1 §J).
    Queue,
}

impl Deliver {
    pub fn as_str(self) -> &'static str {
        match self {
            Deliver::Queue => "queue",
        }
    }

    /// The mode a `deliver` value names; `None` for any other, which a host
    /// refuses (`invalid_request`).
    pub fn parse(value: &str) -> Option<Deliver> {
        match value {
            "queue" => Some(Deliver::Queue),
            _ => None,
        }
    }

    /// The welcome feature that must be listed before a client sends it:
    /// `chat.<value>`.
    pub fn feature(self) -> &'static str {
        match self {
            Deliver::Queue => super::revision::CHAT_QUEUE,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecision {
    AllowOnce,
    /// Applies one of the rules the agent offered (`rule_id`).
    AllowAlways,
    Deny,
    /// Answers Claude's questions (`answers`).
    Answer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalCloseReason {
    /// The lease holder's answer was handed to the agent.
    AnsweredRemote,
    AnsweredTerminal,
    Interrupted,
    TimedOut,
    /// Atem gave the prompt back to the agent's own terminal prompt ("no
    /// decision"): local input to a Codex session (which hides its prompt
    /// while the hook waits), or a runtime restart.
    Released,
    ProcessEnded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptState {
    Accepted,
    Executing,
    Completed,
    Rejected,
    OutcomeUnknown,
}

// ── Target and binding (§2) ───────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub account_id: String,
    pub atem_device_id: String,
    pub host_trust_gen: u64,
    pub session_id: String,
    pub process_gen: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binding {
    pub target: Target,
    pub attachment_gen: String,
    /// Required for mutations, absent for reads.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub lease_epoch: Option<u64>,
}

/// Whether a binding belongs to a read (no `lease_epoch`), a mutation
/// (required), or a submission the lease doesn't govern (`lease_epoch`
/// optional and ignored: a rule revocation, r7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingUse {
    Read,
    Mutation,
    LeaseIgnored,
}

// ── Descriptors and receipts ──────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Controller {
    pub controller_session: String,
    pub lease_epoch: u64,
}

/// A session descriptor (§4). Every v1 field is required; `controller` is
/// `null` when no lease is held. `model`, `models` and `sign_in`
/// (designs/agent-auth.md §4, §5) and `last_message` (feature
/// `session.last_message`) are optional, omitted when absent (and `models`
/// when empty); no feature gates reading them, since readers ignore unknown
/// descriptor fields. A reader takes any value of them it doesn't know (an
/// unknown `sign_in`, a name that isn't a model name, a `last_message` the
/// writer wouldn't build, `null`) as absent and never refuses the
/// descriptor for it: a later host may give them more values. `group_id`
/// is optional too, and refused as the required fields are when it isn't a
/// UUID v4 (`null` included).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Descriptor {
    pub session_id: String,
    pub process_gen: String,
    pub provider: String,
    pub cwd_label: String,
    pub state: SessionState,
    pub activity: Activity,
    pub activity_since: u64,
    #[serde(deserialize_with = "nullable")]
    pub controller: Option<Controller>,
    pub capabilities: Vec<String>,
    pub created_at: u64,
    /// The model as Atem last set it.
    #[serde(
        default,
        deserialize_with = "known_model",
        skip_serializing_if = "Option::is_none"
    )]
    pub model: Option<String>,
    /// The models a controller may switch to (`model` submissions).
    #[serde(
        default,
        deserialize_with = "known_models",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub models: Vec<String>,
    /// `"needed"` once a `claude` session's output shows it is signed out.
    #[serde(
        default,
        deserialize_with = "known_sign_in",
        skip_serializing_if = "Option::is_none"
    )]
    pub sign_in: Option<String>,
    /// The session's newest message as this viewer's chat history shows it
    /// (`session.last_message`); absent while it shows none.
    #[serde(
        default,
        deserialize_with = "known_last_message",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_message: Option<LastMessage>,
    /// The id of the group the session belongs to (designs/groups.md
    /// §4); absent when it belongs to none.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub group_id: Option<String>,
}

/// The one `sign_in` value a descriptor carries.
pub const SIGN_IN_NEEDED: &str = "needed";

/// The most Unicode scalar values a `last_message` preview holds.
pub const MAX_PREVIEW_CHARS: usize = 160;

/// A descriptor's `last_message` (feature `session.last_message`): the
/// session's newest message among those the viewer's chat history shows
/// it (approval cards only to a viewer shown cards, a prompt's framing tags
/// masked for one without `control`), for a chat list's preview and unread
/// state. Built only through [`LastMessage::new`], which deserializing goes
/// through too: its fields are private, a reader leaves unknown fields out,
/// and one `new` would refuse doesn't deserialize (a descriptor reads it as
/// absent).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "LastMessageFields")]
pub struct LastMessage {
    message_id: String,
    role: MessageRole,
    at: u64,
    preview: String,
}

/// A `last_message`'s fields as read, before [`LastMessage::new`] judges
/// them.
#[derive(Deserialize)]
struct LastMessageFields {
    message_id: String,
    role: MessageRole,
    at: u64,
    preview: String,
}

impl TryFrom<LastMessageFields> for LastMessage {
    type Error = String;
    fn try_from(f: LastMessageFields) -> Result<Self, String> {
        LastMessage::new(f.message_id, f.role, f.at, f.preview)
    }
}

/// Who wrote a `last_message`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageRole {
    User,
    Assistant,
}

/// A `last_message` preview: 1–[`MAX_PREVIEW_CHARS`] Unicode scalar values
/// on one line, words one space apart (no other white space, none at
/// either end) and no control character (Cc).
pub fn is_preview(preview: &str) -> bool {
    (1..=MAX_PREVIEW_CHARS).contains(&preview.chars().count())
        && !preview.starts_with(' ')
        && !preview.ends_with(' ')
        && !preview.contains("  ")
        && preview
            .chars()
            .all(|c| !c.is_control() && (c == ' ' || !c.is_whitespace()))
}

impl LastMessage {
    /// A `last_message` as a host writes it, or why it can't be: a
    /// `message_id` that isn't an opaque id, an `at` past 2^53−1, a preview
    /// that isn't [`is_preview`].
    pub fn new(
        message_id: impl Into<String>,
        role: MessageRole,
        at: u64,
        preview: impl Into<String>,
    ) -> Result<Self, String> {
        let message = Self {
            message_id: message_id.into(),
            role,
            at,
            preview: preview.into(),
        };
        message.validate().map(|()| message)
    }

    /// The id chat-v1 history gives the message (an opaque id, §1): stable
    /// within one agent process, across history pages and reconnects; a
    /// new `process_gen` starts afresh, so unread state is keyed by
    /// `(session_id, process_gen, message_id)`.
    pub fn message_id(&self) -> &str {
        &self.message_id
    }

    /// `user` for any prompt (typed at the terminal or sent), else
    /// `assistant`.
    pub fn role(&self) -> MessageRole {
        self.role
    }

    /// When the message became final, in ms since the epoch: its time in
    /// chat history (`createdAt`).
    pub fn at(&self) -> u64 {
        self.at
    }

    /// Plain text on one line ([`is_preview`]).
    pub fn preview(&self) -> &str {
        &self.preview
    }

    fn validate(&self) -> Result<(), String> {
        check(is_opaque_id(&self.message_id), "last_message.message_id")?;
        safe(self.at, "last_message.at")?;
        check(is_preview(&self.preview), "last_message.preview")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub request_id: String,
    pub target: Target,
    pub kind: ReceiptKind,
    pub state: ReceiptState,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub detail: Option<String>,
    pub updated_at: u64,
    /// r8 §F: only on the reply that admits an acquiring Send, the sender's
    /// lease (never on `executing`/final receipts, duplicates or `receipts`).
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub lease: Option<ReceiptLease>,
    /// r8 §D (`receipt.result`): only on a `completed` `prompt` receipt.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub result: Option<ReceiptResult>,
    /// Provenance (session-v1 R9.14): on a receipt of the
    /// [`HOST_WORK_PRINCIPAL`]'s request only, the delegated task it
    /// attempts (a UUID v4)…
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub task_id: Option<String>,
    /// …and the sender that asked ([`is_delegated_sender`]). Both or
    /// neither, and only on a `prompt` receipt.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub sender: Option<String>,
}

/// A task's sender as a receipt names it (R9.14): a native member, a
/// service, a browser grant or a host, an id of 1–128 bytes of
/// `[A-Za-z0-9._:-]`. The host's own tasks are from `host:<its own id>`;
/// `local` and the host-work principal never are a sender here.
pub fn is_delegated_sender(sender: &str) -> bool {
    ["member:", "service:", "browser:", "host:"]
        .iter()
        .any(|prefix| sender.strip_prefix(prefix).is_some_and(is_opaque_id))
}

/// At most this many reply ids in a receipt's `result` (r8 §D).
pub const MAX_REPLY_MESSAGE_IDS: usize = 32;
/// A receipt with `result` stays within this (r8 §D).
pub const MAX_RESULT_RECEIPT_BYTES: usize = 6 * 1024;

/// How much of a selection the retained history holds (r8 §C).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    Complete,
    Partial,
    Unavailable,
}

/// A completed prompt's turn (r8 §D). `turn_id`, `user_message_id` and
/// `outcome` (equal to the receipt's `detail`) are journaled; the replies
/// are worked out from the retained history each time it is sent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptResult {
    pub turn_id: String,
    pub user_message_id: String,
    pub outcome: String,
    /// The turn's assistant messages, timeline order, at most 32.
    pub reply_message_ids: Vec<String>,
    /// More replies are retained than listed.
    pub more: bool,
    /// The turn's coverage in the retained history.
    pub replies: Coverage,
}

/// The lease an admitting Send's reply carries (r8 §F).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptLease {
    pub lease_epoch: u64,
    pub ms_left: u64,
}

/// One "always allow" rule the agent itself suggested, shown before the tap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlwaysRule {
    pub rule_id: String,
    pub label: String,
    pub scope: String,
}

/// `approval_request` (r7): an agent permission prompt any attachment with
/// `control` may answer (r8 §G: no lease needed), bound to one session and
/// process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub approval_id: String,
    pub session_id: String,
    pub process_gen: String,
    pub tool: String,
    /// Redacted: the command's first line or the file path, never full inputs.
    pub summary: String,
    pub created_at: u64,
    pub always_rules: Vec<AlwaysRule>,
    /// Claude's questions, 1 to 4. A card has these, a plan, or neither.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub questions: Option<Vec<Question>>,
    /// Claude's plan, in Markdown.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub plan: Option<String>,
}

/// The payload of a `kind:"approval"` submission. Exactly these fields:
/// `rule_id` iff `allow_always`, `message` only with `deny`, `answers` iff
/// `answer`. r7's `acquire` is removed in r8 (§A, §G) and refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalAnswer {
    pub approval_id: String,
    pub decision: ApprovalDecision,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub rule_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub message: Option<String>,
    /// One for each question, in the card's order.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub answers: Option<Vec<QuestionAnswer>>,
}

impl ApprovalAnswer {
    /// The validated answer in an approval payload. Whether it fits its card
    /// is [`ApprovalRequest::check`]'s.
    pub fn parse(payload: &Value) -> Result<Self, String> {
        if payload.get("acquire").is_some() {
            return Err(format!("approval: {REMOVED_IN_R8}"));
        }
        let a: Self =
            serde_json::from_value(payload.clone()).map_err(|e| format!("approval: {e}"))?;
        uuid(&a.approval_id, "approval_id")?;
        match (a.decision, &a.rule_id) {
            (ApprovalDecision::AllowAlways, Some(r)) => check(is_opaque_id(r), "rule_id")?,
            (ApprovalDecision::AllowAlways, None) => return Err("rule_id missing".into()),
            (_, Some(_)) => return Err("rule_id only with allow_always".into()),
            (_, None) => {}
        }
        match (a.decision, &a.message) {
            (ApprovalDecision::Deny, Some(m)) => {
                text(m, 0, MAX_APPROVAL_MESSAGE_BYTES, &['\n', '\t'], "message")?
            }
            (_, Some(_)) => return Err("message only with deny".into()),
            (_, None) => {}
        }
        match (a.decision, &a.answers) {
            (ApprovalDecision::Answer, Some(answers)) => {
                check(
                    (1..=questions::MAX_QUESTIONS).contains(&answers.len()),
                    "answers count",
                )?;
                if let Some(problem) = answers.iter().find_map(QuestionAnswer::problem_anywhere) {
                    return Err(problem.detail().into());
                }
            }
            (ApprovalDecision::Answer, None) => return Err("answers missing".into()),
            (_, Some(_)) => return Err("answers only with answer".into()),
            (_, None) => {}
        }
        Ok(a)
    }
}

/// The payload of a `kind:"approval_rule_revoke"` submission (r7.2):
/// exactly `{rule_id}`, an opaque id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleRevoke {
    pub rule_id: String,
}

impl RuleRevoke {
    pub fn parse(payload: &Value) -> Result<Self, String> {
        let r: Self = serde_json::from_value(payload.clone())
            .map_err(|e| format!("approval_rule_revoke: {e}"))?;
        check(is_opaque_id(&r.rule_id), "rule_id")?;
        Ok(r)
    }
}

/// The active Atem session rules of a session (r7.2): ≤ 32, unique ids,
/// one-line labels and scopes.
pub fn validate_session_rules(rules: &[AlwaysRule]) -> Result<(), String> {
    check(rules.len() <= MAX_SESSION_RULES, "rules count")?;
    validate_rules(rules)
}

fn validate_rules(rules: &[AlwaysRule]) -> Result<(), String> {
    for (i, r) in rules.iter().enumerate() {
        check(is_opaque_id(&r.rule_id), "rule_id")?;
        check(
            rules[..i].iter().all(|o| o.rule_id != r.rule_id),
            "duplicate rule_id",
        )?;
        text(&r.label, 1, MAX_RULE_TEXT_BYTES, &[], "rule label")?;
        text(&r.scope, 1, MAX_RULE_TEXT_BYTES, &[], "rule scope")?;
    }
    Ok(())
}

/// The bounds of what an approval shows (r7): one-line `tool` and
/// `summary`, ≤ 8 rules with unique ids and one-line labels and scopes.
pub fn validate_approval_info(
    tool: &str,
    summary: &str,
    always_rules: &[AlwaysRule],
) -> Result<(), String> {
    text(tool, 1, MAX_APPROVAL_TOOL_BYTES, &[], "tool")?;
    text(summary, 0, MAX_APPROVAL_SUMMARY_BYTES, &[], "summary")?;
    check(always_rules.len() <= MAX_ALWAYS_RULES, "always_rules count")?;
    validate_rules(always_rules)
}

impl ApprovalRequest {
    /// Every rule of a card, as an app's reader checks it: a host opens none
    /// that breaks one.
    pub fn validate(&self) -> Result<(), String> {
        uuid(&self.approval_id, "approval_id")?;
        check(is_session_id(&self.session_id), "session_id")?;
        uuid(&self.process_gen, "process_gen")?;
        safe(self.created_at, "created_at")?;
        validate_approval_info(&self.tool, &self.summary, &self.always_rules)?;
        let asks = self.questions.is_some() || self.plan.is_some();
        check(
            !asks || self.always_rules.is_empty(),
            "always_rules beside a question or a plan",
        )?;
        questions::validate(self.questions.as_deref(), self.plan.as_deref())
    }
}

// ── Ops (§3–§7) ───────────────────────────────────────────────────────────

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Op {
    List {},
    Sessions {
        runtime_gen: String,
        runtime_epoch: u64,
        seq: u64,
        sessions: Vec<Descriptor>,
    },
    SessionChanged {
        runtime_gen: String,
        runtime_epoch: u64,
        seq: u64,
        descriptor: Descriptor,
    },
    Acquire {
        binding: Binding,
        takeover: bool,
    },
    Renew {
        binding: Binding,
    },
    Release {
        binding: Binding,
    },
    Lease {
        binding: Binding,
        ms_left: u64,
    },
    LeaseReleased {},
    LeaseChanged {
        session_id: String,
        process_gen: String,
        #[serde(deserialize_with = "nullable")]
        controller: Option<Controller>,
        lease_epoch: u64,
        reason: LeaseChangeReason,
    },
    Submit {
        binding: Binding,
        request_id: String,
        kind: ReceiptKind,
        payload: Value,
        /// r8 §F admission parameters (not request identity): a `prompt`
        /// may acquire the lease with the submission, and with `takeover`
        /// take over exactly `expected_controller`'s lease. Their rules are
        /// the host's (`invalid_request`), after the binding check.
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        acquire: Option<bool>,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        takeover: Option<bool>,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        expected_controller: Option<Controller>,
        /// A `prompt`'s delivery mode (`Deliver`): `queue` with
        /// `chat.queue`. A JSON string (another type doesn't decode); the
        /// host refuses a value it doesn't know, or one beside another kind
        /// (`invalid_request`). An admission parameter like `acquire`,
        /// outside the digest and the immutable request.
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        deliver: Option<String>,
    },
    /// Starts a file's upload, or finds the one there is (`files`). The
    /// file's own rules are the host's (`invalid_request`).
    FileOpen {
        binding: Binding,
        file: ChatFile,
    },
    /// The file's next piece, in standard padded base64; `offset` is what
    /// the host has.
    FilePut {
        binding: Binding,
        file_id: String,
        offset: u64,
        data: String,
    },
    /// Removes a file no message named.
    FileDrop {
        binding: Binding,
        file_id: String,
    },
    /// The answer to each of the three.
    FileState(FileState),
    /// The piece of a message's file that starts at `offset`: an own
    /// device's, which has read the file's facts in the message.
    FileGet {
        binding: Binding,
        file_id: String,
        offset: u64,
    },
    /// Its answer, in standard padded base64.
    FileData {
        file_id: String,
        offset: u64,
        data: String,
    },
    Receipt(Receipt),
    ReceiptQuery {
        binding: Binding,
        request_ids: Vec<String>,
    },
    Receipts {
        receipts: Vec<Receipt>,
    },
    ApprovalRequest(ApprovalRequest),
    ApprovalClosed {
        approval_id: String,
        reason: ApprovalCloseReason,
    },
    /// The session's active Atem session rules (r7.2), whenever they change
    /// and after each `sessions` snapshot (when there are any).
    ApprovalRules {
        session_id: String,
        process_gen: String,
        rules: Vec<AlwaysRule>,
    },
    Error {
        code: ErrorCode,
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        detail: Option<String>,
        /// r8 §F: every `lease_held` names the current holder.
        #[serde(
            default,
            deserialize_with = "present",
            skip_serializing_if = "Option::is_none"
        )]
        controller: Option<Controller>,
        /// The files a `files_not_ready` is about.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        file_ids: Vec<String>,
    },
}

/// `{"type":"session","data":{"v":1,"op":…,"id":…,"re"?:…}}`.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionMessage {
    pub id: String,
    pub re: Option<String>,
    pub op: Op,
}

/// A message of another family (`terminal`, `agentChat`, …).
/// `data` is kept as received minus `binding`, which is parsed and validated
/// when present (§2: terminal-v1 and chat-v1 carry it as `data.binding`).
#[derive(Debug, Clone, PartialEq)]
pub struct FamilyMessage {
    pub family: String,
    /// `None` for messages without `data`.
    pub data: Option<Value>,
    pub binding: Option<Binding>,
    /// A terminal-v1 request, typed (`None` for every other message).
    pub request: Option<TerminalRequest>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Envelope {
    Session(SessionMessage),
    Family(FamilyMessage),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError {
    pub code: ErrorCode,
    /// The request's `id`, when it could be read (to answer with `re`).
    pub id: Option<String>,
    /// Internal reason, for logs only; never sent to a peer.
    pub reason: String,
}

/// terminal-v1 requests from a client (§2). Each carries `data.binding`
/// (read for subscribe/unsubscribe/ack, mutation for input/resize/stop).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum TerminalRequest {
    Subscribe {
        terminal_id: String,
        generation: String,
    },
    Unsubscribe {
        terminal_id: String,
        generation: String,
        stream_id: String,
    },
    Ack {
        terminal_id: String,
        generation: String,
        stream_id: String,
        offset: u64,
    },
    Input {
        terminal_id: String,
        generation: String,
        stream_id: String,
        sequence: u64,
        bytes: String,
    },
    Resize {
        terminal_id: String,
        generation: String,
        stream_id: String,
        rows: u16,
        cols: u16,
    },
    Stop {
        terminal_id: String,
        generation: String,
        stream_id: String,
    },
}

impl TerminalRequest {
    fn ids(&self) -> (&str, &str) {
        match self {
            TerminalRequest::Subscribe {
                terminal_id,
                generation,
            }
            | TerminalRequest::Unsubscribe {
                terminal_id,
                generation,
                ..
            }
            | TerminalRequest::Ack {
                terminal_id,
                generation,
                ..
            }
            | TerminalRequest::Input {
                terminal_id,
                generation,
                ..
            }
            | TerminalRequest::Resize {
                terminal_id,
                generation,
                ..
            }
            | TerminalRequest::Stop {
                terminal_id,
                generation,
                ..
            } => (terminal_id, generation),
        }
    }

    fn validate(&self) -> Result<(), String> {
        let (terminal_id, generation) = self.ids();
        check(is_session_id(terminal_id), "terminal_id")?;
        uuid(generation, "generation")?;
        if let TerminalRequest::Input { bytes, .. } = self {
            use base64::{Engine, engine::general_purpose::STANDARD};
            check(STANDARD.decode(bytes).is_ok(), "bytes")?;
        }
        Ok(())
    }
}

impl Target {
    fn validate(&self) -> Result<(), String> {
        check(is_opaque_id(&self.account_id), "account_id")?;
        check(is_opaque_id(&self.atem_device_id), "atem_device_id")?;
        safe(self.host_trust_gen, "host_trust_gen")?;
        check(is_session_id(&self.session_id), "session_id")?;
        uuid(&self.process_gen, "process_gen")
    }
}

impl Binding {
    fn validate_shape(&self) -> Result<(), String> {
        self.target.validate()?;
        uuid(&self.attachment_gen, "attachment_gen")?;
        self.lease_epoch.map_or(Ok(()), |e| safe(e, "lease_epoch"))
    }

    /// Representation rules plus §2: `lease_epoch` is required for mutations
    /// and absent for reads; a submission the lease doesn't govern may carry
    /// one or not (r7.3), and it is never checked.
    pub fn validate(&self, use_: BindingUse) -> Result<(), String> {
        self.validate_shape()?;
        match (use_, self.lease_epoch) {
            (BindingUse::Read, Some(_)) => Err("lease_epoch on a read".into()),
            (BindingUse::Mutation, None) => Err("lease_epoch missing on a mutation".into()),
            _ => Ok(()),
        }
    }

    /// terminal-v1 `terminal_id` / chat-v1 `agentId` must equal
    /// `target.session_id`, and the family's `generation` (when it has one)
    /// `target.process_gen`; a disagreement is `stale_target` (§2).
    pub fn check_family_ids(
        &self,
        session_id: &str,
        generation: Option<&str>,
    ) -> Result<(), ErrorCode> {
        let gen_ok = generation.is_none_or(|g| g == self.target.process_gen);
        if session_id == self.target.session_id && gen_ok {
            Ok(())
        } else {
            Err(ErrorCode::StaleTarget)
        }
    }
}

impl Controller {
    fn validate(&self) -> Result<(), String> {
        uuid(&self.controller_session, "controller_session")?;
        safe(self.lease_epoch, "controller.lease_epoch")
    }
}

impl Descriptor {
    fn validate(&self) -> Result<(), String> {
        use super::agent_options::{is_model_name, models_valid};
        check(is_session_id(&self.session_id), "session_id")?;
        uuid(&self.process_gen, "process_gen")?;
        if let Some(id) = &self.group_id {
            uuid(id, "group_id")?;
        }
        safe(self.activity_since, "activity_since")?;
        safe(self.created_at, "created_at")?;
        check(self.model.as_deref().is_none_or(is_model_name), "model")?;
        check(models_valid(&self.models), "models")?;
        check(
            self.sign_in.as_deref().is_none_or(|s| s == SIGN_IN_NEEDED),
            "sign_in",
        )?;
        self.last_message
            .as_ref()
            .map_or(Ok(()), LastMessage::validate)?;
        self.controller
            .as_ref()
            .map_or(Ok(()), Controller::validate)
    }

    /// One descriptor as a `sessions` or `session_changed` message carries
    /// it, read as the decoder reads one there: strict JSON (no duplicate
    /// key, integer literals within ±(2^53−1)), every v1 field, the optional
    /// ones read leniently.
    pub fn read(json: &[u8]) -> Result<Descriptor, String> {
        let value = canonical::parse_strict(json, MAX_MESSAGE_BYTES, Numbers::AllowFractions)
            .map_err(|e| format!("{e:?}"))?;
        let descriptor: Descriptor = serde_json::from_value(value).map_err(|e| e.to_string())?;
        descriptor.validate()?;
        Ok(descriptor)
    }
}

impl Receipt {
    fn validate(&self) -> Result<(), String> {
        uuid(&self.request_id, "request_id")?;
        self.target.validate()?;
        detail(&self.detail)?;
        match (&self.task_id, &self.sender) {
            (None, None) => {}
            (Some(task_id), Some(sender)) => {
                check(
                    self.kind == ReceiptKind::Prompt,
                    "provenance on a receipt other than a prompt",
                )?;
                check(is_uuid_v4(task_id), "task_id")?;
                check(is_delegated_sender(sender), "sender")?;
            }
            _ => return Err("invalid provenance: task_id and sender go together".into()),
        }
        if let Some(l) = &self.lease {
            safe(l.lease_epoch, "lease.lease_epoch")?;
            safe(l.ms_left, "lease.ms_left")?;
        }
        if let Some(r) = &self.result {
            check(
                self.kind == ReceiptKind::Prompt && self.state == ReceiptState::Completed,
                "result on a receipt other than a completed prompt",
            )?;
            check(is_opaque_id(&r.turn_id), "result.turn_id")?;
            check(is_opaque_id(&r.user_message_id), "result.user_message_id")?;
            check(
                matches!(r.outcome.as_str(), "done" | "interrupted")
                    && self.detail.as_deref() == Some(r.outcome.as_str()),
                "result.outcome",
            )?;
            check(
                r.reply_message_ids.len() <= MAX_REPLY_MESSAGE_IDS,
                "result.reply_message_ids count",
            )?;
            check(
                r.reply_message_ids.iter().all(|id| is_opaque_id(id)),
                "result.reply_message_ids",
            )?;
        }
        safe(self.updated_at, "updated_at")
    }
}

/// A submission's binding is a mutation's (`lease_epoch` required), except
/// a rule revocation, which needs only `control` (r7.3: `lease_epoch`
/// optional and ignored).
pub fn submit_binding_use(kind: ReceiptKind) -> BindingUse {
    match kind {
        // r7.3 revoke and r8 §G answer: `control` only, the lease plays no
        // part (`lease_epoch` optional and ignored).
        ReceiptKind::ApprovalRuleRevoke | ReceiptKind::Approval => BindingUse::LeaseIgnored,
        _ => BindingUse::Mutation,
    }
}

/// The reason (logs only) a form r8 removed was refused (§A).
pub const REMOVED_IN_R8: &str = "removed in r8";
/// The reason (logs only) an op of a feature this host doesn't advertise
/// was refused (§A).
pub const FEATURE_NOT_ADVERTISED: &str = "feature not advertised";

/// Submission fields §F adds (`chat.send_acquire`). Beside an approval
/// answer they are r7's removed `acquire` (§G), refused at decoding. On a
/// session-v1 submit of any other kind, and on a chat-v1 `text` or rule
/// revoke submit, they decode (each with its type), and the host applies
/// §F's field rules (`invalid_request`).
pub const SEND_ACQUIRE_FIELDS: &[&str] = &["acquire", "takeover", "expected_controller"];

/// The types of §F's fields beside a chat-v1 submit: `acquire`/`takeover`
/// booleans, `expected_controller` a descriptor `controller`. Their rules
/// (which may appear together) are the host's (`invalid_request`).
fn check_send_fields(m: &Map<String, Value>) -> Result<(), String> {
    for name in ["acquire", "takeover"] {
        if m.get(name).is_some_and(|v| !v.is_boolean()) {
            return Err(format!("invalid {name}"));
        }
    }
    if let Some(v) = m.get("expected_controller") {
        let c: Controller =
            serde_json::from_value(v.clone()).map_err(|e| format!("expected_controller: {e}"))?;
        c.validate()?;
    }
    Ok(())
}

/// The chat-v1 `submit` field carrying a rule revocation (r7.2), named
/// like its session-v1 kind.
pub const RULE_REVOKE_FIELD: &str = "approval_rule_revoke";

/// The files of a prompt: a member of its payload, and of a chat-v1
/// `submit`.
pub const FILES_FIELD: &str = "files";

/// The signed statement of a `!` command, `{"statement", "signature"}`
/// (session-v1 R9.19): a member of its prompt's payload, and so of its digest.
pub const COMMAND_FIELD: &str = "command";

/// `files` as a prompt carries it: a list of strings.
pub fn file_ids(files: &Value) -> Option<Vec<String>> {
    let ids = files.as_array()?.iter();
    ids.map(|id| id.as_str().map(str::to_string)).collect()
}

/// v1 payload shapes (§6): `prompt` is exactly `{"text": string}` (≤ 32 768
/// bytes), with `files`, the ids of uploaded files, or `command`, two strings
/// (their rules are the host's: [`super::files::check_file_ids`],
/// [`super::commands::read_chat_command`]), `interrupt`/`stop` exactly `{}`,
/// `approval` an `ApprovalAnswer` (r7), `approval_rule_revoke` exactly `{"rule_id"}` (r7.2), `model`
/// exactly `{"model"}`, a model name (`session.model`). The canonical form
/// is ≤ 64 KiB.
fn validate_payload(kind: ReceiptKind, payload: &Value) -> Result<(), String> {
    let canonical = canonical::jcs(payload).map_err(|e| format!("payload: {e:?}"))?;
    check(canonical.len() <= MAX_PAYLOAD_BYTES, "payload size")?;
    let obj = payload.as_object();
    match kind {
        ReceiptKind::Prompt => {
            let files = obj.and_then(|o| o.get(FILES_FIELD));
            check(
                files.is_none_or(|f| file_ids(f).is_some()),
                "prompt files (must be strings)",
            )?;
            let command = obj.and_then(|o| o.get(COMMAND_FIELD));
            let signed = |c: &Value| {
                let c = c.as_object().filter(|c| c.len() == 2);
                let text = |key| c.and_then(|c| c.get(key)).is_some_and(Value::is_string);
                text("statement") && text("signature")
            };
            check(
                command.is_none_or(signed),
                "prompt command (must be {\"statement\", \"signature\"})",
            )?;
            let fields = 1 + usize::from(files.is_some()) + usize::from(command.is_some());
            match obj.and_then(|o| o.get("text")) {
                Some(Value::String(t)) if obj.is_some_and(|o| o.len() == fields) => {
                    check(t.len() <= MAX_PROMPT_BYTES, "prompt text size")
                }
                _ => Err(
                    "prompt payload must be {\"text\": string, \"files\"?, \"command\"?}".into(),
                ),
            }
        }
        ReceiptKind::Interrupt | ReceiptKind::Stop => {
            check(obj.is_some_and(|o| o.is_empty()), "payload (must be {})")
        }
        ReceiptKind::Approval => ApprovalAnswer::parse(payload).map(|_| ()),
        ReceiptKind::ApprovalRuleRevoke => RuleRevoke::parse(payload).map(|_| ()),
        ReceiptKind::Model => match obj.and_then(|o| o.get("model")) {
            Some(Value::String(m)) if obj.is_some_and(|o| o.len() == 1) => {
                check(super::agent_options::is_model_name(m), "model name")
            }
            _ => Err("model payload must be {\"model\": string}".into()),
        },
    }
}

impl Op {
    fn validate(&self) -> Result<(), String> {
        use BindingUse::{Mutation, Read};
        match self {
            Op::List {} | Op::LeaseReleased {} => Ok(()),
            Op::Sessions {
                runtime_gen,
                runtime_epoch,
                seq,
                sessions,
            } => {
                uuid(runtime_gen, "runtime_gen")?;
                safe(*runtime_epoch, "runtime_epoch")?;
                safe(*seq, "seq")?;
                sessions.iter().try_for_each(Descriptor::validate)
            }
            Op::SessionChanged {
                runtime_gen,
                runtime_epoch,
                seq,
                descriptor,
            } => {
                uuid(runtime_gen, "runtime_gen")?;
                safe(*runtime_epoch, "runtime_epoch")?;
                safe(*seq, "seq")?;
                descriptor.validate()
            }
            Op::Acquire { binding, .. } => binding.validate(Read),
            Op::Renew { binding } | Op::Release { binding } => binding.validate(Mutation),
            Op::Lease { binding, ms_left } => {
                binding.validate(Mutation)?;
                safe(*ms_left, "ms_left")
            }
            Op::LeaseChanged {
                session_id,
                process_gen,
                controller,
                lease_epoch,
                ..
            } => {
                check(is_session_id(session_id), "session_id")?;
                uuid(process_gen, "process_gen")?;
                safe(*lease_epoch, "lease_epoch")?;
                controller.as_ref().map_or(Ok(()), Controller::validate)
            }
            Op::Submit {
                binding,
                request_id,
                kind,
                payload,
                acquire,
                takeover,
                expected_controller,
                ..
            } => {
                // With §F's admission parameters the binding's `lease_epoch`
                // is the host's to judge (`acquire` excludes it).
                let use_ =
                    if acquire.is_some() || takeover.is_some() || expected_controller.is_some() {
                        BindingUse::LeaseIgnored
                    } else {
                        submit_binding_use(*kind)
                    };
                binding.validate(use_)?;
                uuid(request_id, "request_id")?;
                expected_controller
                    .as_ref()
                    .map_or(Ok(()), Controller::validate)?;
                validate_payload(*kind, payload)
            }
            Op::FileOpen { binding, .. }
            | Op::FilePut { binding, .. }
            | Op::FileDrop { binding, .. }
            | Op::FileGet { binding, .. } => binding.validate(Read),
            Op::FileState(state) => {
                uuid(&state.file_id, "file_id")?;
                safe(state.received, "received")
            }
            Op::FileData {
                file_id, offset, ..
            } => {
                uuid(file_id, "file_id")?;
                safe(*offset, "offset")
            }
            Op::Receipt(r) => r.validate(),
            Op::ReceiptQuery {
                binding,
                request_ids,
            } => {
                binding.validate(Read)?;
                check(request_ids.len() <= MAX_REQUEST_IDS, "request_ids count")?;
                request_ids.iter().try_for_each(|r| uuid(r, "request_id"))
            }
            Op::Receipts { receipts } => {
                // r8 §D: as many as a `receipt_query` may name.
                check(receipts.len() <= MAX_REQUEST_IDS, "receipts count")?;
                receipts.iter().try_for_each(Receipt::validate)
            }
            Op::ApprovalRequest(r) => r.validate(),
            Op::ApprovalClosed { approval_id, .. } => uuid(approval_id, "approval_id"),
            Op::ApprovalRules {
                session_id,
                process_gen,
                rules,
            } => {
                check(is_session_id(session_id), "session_id")?;
                uuid(process_gen, "process_gen")?;
                validate_session_rules(rules)
            }
            Op::Error {
                detail: d,
                controller,
                ..
            } => {
                controller.as_ref().map_or(Ok(()), Controller::validate)?;
                detail(d)
            }
        }
    }
}

impl FamilyMessage {
    fn field(&self, name: &str) -> Option<&str> {
        self.data.as_ref()?.get(name)?.as_str()
    }

    /// Applies `Binding::check_family_ids` with this family's own id fields
    /// (terminal-v1 `terminal_id`/`generation`, chat-v1 `agentId`/`generation`).
    /// Messages without a binding (host messages, other families) have
    /// nothing to compare.
    pub fn check_binding_ids(&self) -> Result<(), ErrorCode> {
        let Some(b) = &self.binding else {
            return Ok(());
        };
        let id_field = match self.family.as_str() {
            "terminal" => "terminal_id",
            "agentChat" => "agentId",
            _ => return Ok(()),
        };
        let id = self.field(id_field).ok_or(ErrorCode::StaleTarget)?;
        b.check_family_ids(id, self.field("generation"))
    }
}

fn fail(id: Option<String>, reason: impl Into<String>) -> DecodeError {
    DecodeError {
        code: ErrorCode::UnsupportedVersion,
        id,
        reason: reason.into(),
    }
}

/// Strictly decodes one wire message (see the module docs).
pub fn decode(bytes: &[u8]) -> Result<Envelope, DecodeError> {
    // `parse_strict` checks the size bound before allocating anything.
    let root = canonical::parse_strict(bytes, MAX_MESSAGE_BYTES, Numbers::AllowFractions)
        .map_err(|e| fail(None, format!("{e:?}")))?;
    let Value::Object(mut root) = root else {
        return Err(fail(None, "message is not an object"));
    };
    let family = match root.remove("type") {
        Some(Value::String(t)) => t,
        _ => return Err(fail(None, "missing type")),
    };
    let data = root.remove("data");
    if family == "session" {
        match data {
            Some(Value::Object(d)) => decode_session(d).map(Envelope::Session),
            _ => Err(fail(None, "session data must be an object")),
        }
    } else {
        decode_family(family, data).map(Envelope::Family)
    }
}

fn decode_session(data: Map<String, Value>) -> Result<SessionMessage, DecodeError> {
    let id = match data.get("id") {
        Some(Value::String(s)) if is_uuid_v4(s) => Some(s.clone()),
        _ => None,
    };
    if data.get("v").and_then(Value::as_u64) != Some(VERSION) {
        return Err(fail(id, "unsupported v"));
    }
    let Some(id) = id else {
        return Err(fail(None, "missing or invalid id"));
    };
    let re = match data.get("re") {
        None => None,
        Some(Value::String(s)) if is_uuid_v4(s) => Some(s.clone()),
        Some(_) => return Err(fail(Some(id), "invalid re")),
    };
    if data.get("op").and_then(Value::as_str) == Some("submit")
        && data.get("kind").and_then(Value::as_str) == Some("approval")
        && SEND_ACQUIRE_FIELDS.iter().any(|f| data.contains_key(*f))
    {
        return Err(fail(Some(id), REMOVED_IN_R8));
    }
    let op: Op = serde_json::from_value(Value::Object(data))
        .map_err(|e| fail(Some(id.clone()), e.to_string()))?;
    op.validate().map_err(|e| fail(Some(id.clone()), e))?;
    Ok(SessionMessage { id, re, op })
}

fn decode_family(family: String, mut data: Option<Value>) -> Result<FamilyMessage, DecodeError> {
    let binding = match data.as_mut() {
        Some(Value::Object(m)) => m
            .remove("binding")
            .map(serde_json::from_value::<Binding>)
            .transpose()
            .map_err(|e| fail(None, format!("binding: {e}")))?,
        _ => None,
    };
    let request = match family.as_str() {
        "terminal" => check_terminal(data.as_ref(), binding.as_ref())?,
        "agentChat" => {
            check_chat(data.as_ref(), binding.as_ref())?;
            None
        }
        _ if binding.is_some() => {
            return Err(fail(None, format!("{family} cannot carry a binding")));
        }
        _ => None,
    };
    Ok(FamilyMessage {
        family,
        data,
        binding,
        request,
    })
}

fn family_head(data: Option<&Value>) -> Result<(&Map<String, Value>, &str), DecodeError> {
    let Some(Value::Object(m)) = data else {
        return Err(fail(None, "data must be an object"));
    };
    if m.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(fail(None, "unsupported v"));
    }
    match m.get("op") {
        Some(Value::String(op)) => Ok((m, op)),
        _ => Err(fail(None, "missing op")),
    }
}

/// The binding a terminal-v1/chat-v1 request must carry, fitting how the op
/// uses it.
fn require_binding(binding: Option<&Binding>, use_: BindingUse) -> Result<(), DecodeError> {
    let b = binding.ok_or_else(|| fail(None, "missing binding"))?;
    b.validate(use_)
        .map_err(|e| fail(None, format!("binding: {e}")))
}

/// terminal-v1. Requests decode into `TerminalRequest` with their binding;
/// host messages must decode as `terminal::Envelope` and carry none.
fn check_terminal(
    data: Option<&Value>,
    binding: Option<&Binding>,
) -> Result<Option<TerminalRequest>, DecodeError> {
    let (m, op) = family_head(data)?;
    let use_ = match op {
        "subscribe" | "unsubscribe" | "ack" => BindingUse::Read,
        "input" | "resize" | "stop" => BindingUse::Mutation,
        _ => {
            if binding.is_some() {
                return Err(fail(None, format!("terminal {op} cannot carry a binding")));
            }
            serde_json::from_value::<crate::session::terminal::Envelope>(Value::Object(m.clone()))
                .map_err(|e| fail(None, format!("terminal: {e}")))?;
            return Ok(None);
        }
    };
    require_binding(binding, use_)?;
    let req: TerminalRequest = serde_json::from_value(Value::Object(m.clone()))
        .map_err(|e| fail(None, format!("terminal: {e}")))?;
    req.validate()
        .map_err(|e| fail(None, format!("terminal: {e}")))?;
    Ok(Some(req))
}

/// chat-v1: requests (`open`, `close`, `submit`) carry their binding and must
/// pass `chat::wire::parse_inbound`; `agentId` is a session id and a submit's
/// `requestId` is the §6 `request_id` (UUID v4). `history`, `cancel` and
/// `send_anyway` carry theirs too. Host messages carry none.
fn check_chat(data: Option<&Value>, binding: Option<&Binding>) -> Result<(), DecodeError> {
    let (m, op) = family_head(data)?;
    let env: crate::session::chat::ChatEnvelope = serde_json::from_value(Value::Object(m.clone()))
        .map_err(|e| fail(None, format!("agentChat: {e}")))?;
    let use_ = match op {
        // `close` names only its conversation (the r8 fixtures close
        // without a binding); with one, it is checked as a read.
        "close" if binding.is_none() => {
            let bad = |e: String| fail(None, format!("agentChat: {e}"));
            crate::session::chat::parse_inbound(&env).map_err(bad)?;
            return check(is_session_id(&env.agent_id), "agentId").map_err(bad);
        }
        "open" | "close" => BindingUse::Read,
        // r8 history pages (`chat.history`, `chat.lookup`) are reads; the
        // runtime checks their selector and fields (§B: `invalid_request`
        // in the conversation, not a decoding error).
        "history" => BindingUse::Read,
        // The waiting message `requestId` is taken back (§J, `chat.queue`):
        // no lease.
        "cancel" => BindingUse::Read,
        // The messages that wait go in spite of the text typed at the
        // terminal (§J "Send Anyway"): no lease.
        "send_anyway" => BindingUse::Read,
        "submit" if SEND_ACQUIRE_FIELDS.iter().any(|f| m.contains_key(*f)) => {
            if m.contains_key("approval") {
                return Err(fail(None, format!("agentChat: {REMOVED_IN_R8}")));
            }
            check_send_fields(m).map_err(|e| fail(None, format!("agentChat: {e}")))?;
            // §F: the host judges `lease_epoch` (`acquire` excludes it).
            BindingUse::LeaseIgnored
        }
        // A rule revocation (r7.3) and an approval answer (r8 §G) need no
        // lease: `lease_epoch` optional and ignored.
        "submit" if m.contains_key(RULE_REVOKE_FIELD) => {
            submit_binding_use(ReceiptKind::ApprovalRuleRevoke)
        }
        "submit" if m.contains_key("approval") => submit_binding_use(ReceiptKind::Approval),
        "submit" => BindingUse::Mutation,
        _ if binding.is_some() => {
            return Err(fail(None, format!("agentChat {op} cannot carry a binding")));
        }
        _ => return Ok(()),
    };
    require_binding(binding, use_)?;
    let bad = |e: String| fail(None, format!("agentChat: {e}"));
    if op == "history" {
        return check(is_session_id(&env.agent_id), "agentId").map_err(bad);
    }
    if op == "cancel" {
        check(is_session_id(&env.agent_id), "agentId").map_err(bad)?;
        let request_id = env.body.get("requestId").and_then(Value::as_str);
        return uuid(request_id.unwrap_or_default(), "requestId").map_err(bad);
    }
    if op == "send_anyway" {
        // It names the session and nothing else.
        const FIELDS: [&str; 5] = ["v", "op", "conversationId", "agentId", "binding"];
        check(
            m.keys().all(|k| FIELDS.contains(&k.as_str())),
            "send_anyway",
        )
        .map_err(bad)?;
        return check(is_session_id(&env.agent_id), "agentId").map_err(bad);
    }
    crate::session::chat::parse_inbound(&env).map_err(bad)?;
    check(is_session_id(&env.agent_id), "agentId").map_err(bad)?;
    if op == "submit" {
        let field = |name| {
            env.body
                .get(name)
                .and_then(Value::as_str)
                .unwrap_or_default()
        };
        uuid(field("requestId"), "requestId").map_err(bad)?;
        uuid(field("generation"), "generation").map_err(bad)?;
        if let Some(answer) = env.body.get("approval") {
            ApprovalAnswer::parse(answer).map_err(bad)?;
        }
        if let Some(revoke) = env.body.get(RULE_REVOKE_FIELD) {
            RuleRevoke::parse(revoke).map_err(bad)?;
        }
    }
    Ok(())
}

/// The wire JSON of `env`.
pub fn to_value(env: &Envelope) -> Value {
    match env {
        Envelope::Session(msg) => {
            let Value::Object(mut data) =
                serde_json::to_value(&msg.op).expect("session op serializes")
            else {
                unreachable!("an op serializes to an object")
            };
            data.insert("v".into(), Value::from(VERSION));
            data.insert("id".into(), Value::String(msg.id.clone()));
            if let Some(re) = &msg.re {
                data.insert("re".into(), Value::String(re.clone()));
            }
            serde_json::json!({"type": "session", "data": data})
        }
        Envelope::Family(f) => {
            let mut root = Map::new();
            root.insert("type".into(), Value::String(f.family.clone()));
            let mut data = f.data.clone();
            if let (Some(Value::Object(m)), Some(b)) = (data.as_mut(), &f.binding) {
                m.insert(
                    "binding".into(),
                    serde_json::to_value(b).expect("binding serializes"),
                );
            }
            if let Some(d) = data {
                root.insert("data".into(), d);
            }
            Value::Object(root)
        }
    }
}

pub fn encode(env: &Envelope) -> Vec<u8> {
    serde_json::to_vec(&to_value(env)).expect("wire value serializes")
}

// ── serde helpers ─────────────────────────────────────────────────────────

/// Optional field: absent → `None`; present must be a value (`null` refused).
pub(super) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// A descriptor's optional `model`: a model name, else absent.
fn known_model<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(model) if super::agent_options::is_model_name(&model) => Some(model),
        _ => None,
    })
}

/// A descriptor's optional `models`: 0–32 distinct model names, else none.
fn known_models<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let models: Option<Vec<String>> = match Value::deserialize(d)? {
        Value::Array(items) => items
            .into_iter()
            .map(|item| match item {
                Value::String(model) => Some(model),
                _ => None,
            })
            .collect(),
        _ => None,
    };
    Ok(models
        .filter(|models| super::agent_options::models_valid(models))
        .unwrap_or_default())
}

/// A descriptor's optional `sign_in`: `"needed"`, else absent.
fn known_sign_in<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    Ok(match Value::deserialize(d)? {
        Value::String(value) if value == SIGN_IN_NEEDED => Some(value),
        _ => None,
    })
}

/// A descriptor's optional `last_message`: one [`LastMessage::new`] would
/// build (its unknown fields left out), else absent.
fn known_last_message<'de, D: Deserializer<'de>>(d: D) -> Result<Option<LastMessage>, D::Error> {
    Ok(serde_json::from_value::<LastMessage>(Value::deserialize(d)?).ok())
}

/// Required field that may be `null` (no `default`, so absence is an error).
fn nullable<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// chat-v1's `cancel` (`chat.queue`, session-v1 §J): with its session's
    /// binding and no lease, naming the message by its `request_id`.
    #[test]
    fn a_chat_cancel_names_its_session_and_the_message() {
        let cancel = json!({"type": "agentChat", "data": {"v": 1, "op": "cancel",
            "conversationId": "c1", "agentId": "ses-abcdefgh2345",
            "requestId": "44444444-4444-4444-8444-000000000001",
            "binding": {"target": {"account_id": "acct-1", "atem_device_id": "host-a",
                "host_trust_gen": 1, "session_id": "ses-abcdefgh2345",
                "process_gen": "22222222-2222-4222-8222-222222222222"},
                "attachment_gen": "33333333-3333-4333-8333-333333333333"}}});
        let read = decode(cancel.to_string().as_bytes()).unwrap();
        assert_eq!(to_value(&read), cancel);
        for (field, broken) in [
            ("/data/binding", Value::Null),
            ("/data/binding/lease_epoch", json!(7)),
            ("/data/requestId", json!("r1")),
            ("/data/requestId", Value::Null),
            ("/data/agentId", json!("s1")),
        ] {
            let mut message = cancel.clone();
            let (parent, name) = field.rsplit_once('/').unwrap();
            let parent = message.pointer_mut(parent).unwrap();
            if broken.is_null() {
                parent.as_object_mut().unwrap().remove(name);
            } else {
                parent[name] = broken;
            }
            decode(message.to_string().as_bytes()).expect_err(field);
        }
    }

    /// chat-v1's `send_anyway` (`chat.queue`, session-v1 §J): its session's
    /// binding without a lease, and no other field.
    #[test]
    fn a_chat_send_anyway_names_its_session_and_nothing_else() {
        let send = json!({"type": "agentChat", "data": {"v": 1, "op": "send_anyway",
            "conversationId": "c1", "agentId": "ses-abcdefgh2345",
            "binding": {"target": {"account_id": "acct-1", "atem_device_id": "host-a",
                "host_trust_gen": 1, "session_id": "ses-abcdefgh2345",
                "process_gen": "22222222-2222-4222-8222-222222222222"},
                "attachment_gen": "33333333-3333-4333-8333-333333333333"}}});
        let read = decode(send.to_string().as_bytes()).unwrap();
        assert_eq!(to_value(&read), send);
        for (field, broken) in [
            ("/data/binding/lease_epoch", json!(7)),
            ("/data/agentId", json!("s1")),
            (
                "/data/requestId",
                json!("44444444-4444-4444-8444-000000000001"),
            ),
            ("/data/text", json!("x")),
            ("/data/acquire", json!(true)),
        ] {
            let mut message = send.clone();
            let (parent, name) = field.rsplit_once('/').unwrap();
            message.pointer_mut(parent).unwrap()[name] = broken;
            decode(message.to_string().as_bytes()).expect_err(field);
        }
        let mut message = send.clone();
        message["data"].as_object_mut().unwrap().remove("binding");
        decode(message.to_string().as_bytes()).expect_err("no binding");
    }

    fn descriptor(extra: Value) -> Value {
        let mut value = json!({
            "session_id": "ses-abcdefgh2345",
            "process_gen": "11111111-1111-4111-8111-111111111111",
            "provider": "claude",
            "cwd_label": "work",
            "state": "running",
            "activity": "ready",
            "activity_since": 1,
            "controller": null,
            "capabilities": [],
            "created_at": 1
        });
        value
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        value
    }

    /// `model`, `models` and `sign_in` (designs/agent-auth.md §4, §5): read
    /// as sent when known; any value a reader doesn't know reads as absent,
    /// and the descriptor is never refused for it.
    #[test]
    fn a_descriptor_reads_unknown_optional_values_as_absent() {
        let read = |extra: Value| -> Descriptor {
            let d: Descriptor = serde_json::from_value(descriptor(extra)).unwrap();
            d.validate().unwrap();
            d
        };
        let known = read(
            json!({"model": "opus[1m]", "models": ["sonnet", "opus[1m]"],
            "sign_in": "needed"}),
        );
        assert_eq!(known.model.as_deref(), Some("opus[1m]"));
        assert_eq!(known.models, ["sonnet", "opus[1m]"]);
        assert_eq!(known.sign_in.as_deref(), Some(SIGN_IN_NEEDED));
        let none = read(json!({}));
        assert_eq!(
            (none.model, none.models.len(), none.sign_in),
            (None, 0, None)
        );
        for extra in [
            json!({"sign_in": "maybe"}),
            json!({"sign_in": null}),
            json!({"sign_in": true}),
            json!({"model": "a b"}),
            json!({"model": null}),
            json!({"model": 4}),
            json!({"models": ["a", "a"]}),
            json!({"models": ["a", 1]}),
            json!({"models": "opus"}),
            json!({"models": null}),
            json!({"models": (0..33).map(|i| format!("m{i}")).collect::<Vec<_>>()}),
        ] {
            let d = read(extra.clone());
            assert_eq!(
                (&d.model, d.models.len(), &d.sign_in),
                (&None, 0, &None),
                "{extra}"
            );
        }
        // What a host writes stays what it wrote.
        assert_eq!(
            serde_json::to_value(&known).unwrap(),
            descriptor(
                json!({"model": "opus[1m]", "models": ["sonnet", "opus[1m]"],
                "sign_in": "needed"})
            )
        );
    }

    /// `last_message` (`session.last_message`): read as sent when the
    /// writer would build it (its unknown fields left out); anything else,
    /// `null` included, reads as absent, and the descriptor is never refused
    /// for it.
    #[test]
    fn a_descriptor_reads_a_last_message_only_as_the_writer_builds_it() {
        let read = |last: Value| -> Option<LastMessage> {
            let raw = descriptor(json!({ "last_message": last }));
            let d = Descriptor::read(raw.to_string().as_bytes()).unwrap();
            d.last_message
        };
        let good = json!({"message_id": "u-1", "role": "user", "at": 1_765_584_000_000u64,
                          "preview": "Run the relay tests again"});
        let message = read(good.clone()).unwrap();
        assert_eq!(
            message,
            LastMessage::new(
                "u-1",
                MessageRole::User,
                1_765_584_000_000,
                "Run the relay tests again"
            )
            .unwrap()
        );
        let mut later = good.clone();
        later["turn_id"] = json!("t-1");
        assert_eq!(read(later), Some(message.clone()), "an unknown field");
        let mut assistant = good.clone();
        assistant["role"] = json!("assistant");
        assert_eq!(read(assistant).unwrap().role(), MessageRole::Assistant);
        let at_160: String = "é".repeat(MAX_PREVIEW_CHARS);
        let mut long = good.clone();
        long["preview"] = json!(at_160);
        assert!(read(long).is_some(), "160 scalars, 320 bytes");
        let with = |field: &str, value: Value| {
            let mut v = good.clone();
            v[field] = value;
            v
        };
        let without = |field: &str| {
            let mut v = good.clone();
            v.as_object_mut().unwrap().remove(field);
            v
        };
        for (what, last) in [
            ("null", Value::Null),
            ("a string", json!("Run the relay tests again")),
            ("an array", json!([good.clone()])),
            ("no message_id", without("message_id")),
            ("no role", without("role")),
            ("no at", without("at")),
            ("no preview", without("preview")),
            ("an empty id", with("message_id", json!(""))),
            ("an id with a space", with("message_id", json!("u 1"))),
            (
                "an id of 129 bytes",
                with("message_id", json!("a".repeat(129))),
            ),
            ("role system", with("role", json!("system"))),
            ("role User", with("role", json!("User"))),
            ("a negative at", with("at", json!(-1))),
            ("a fraction at", with("at", json!(1.5))),
            ("a string at", with("at", json!("1765584000000"))),
            ("an empty preview", with("preview", json!(""))),
            ("161 scalars", with("preview", json!("a".repeat(161)))),
            ("a newline", with("preview", json!("Run\nthe tests"))),
            ("a tab", with("preview", json!("Run\tthe tests"))),
            (
                "a line separator",
                with("preview", json!("Run\u{2028}the tests")),
            ),
            (
                "a no-break space",
                with("preview", json!("Run\u{a0}the tests")),
            ),
            ("a bell", with("preview", json!("Run\u{7}the tests"))),
            ("a leading space", with("preview", json!(" Run"))),
            ("a trailing space", with("preview", json!("Run "))),
            ("two spaces", with("preview", json!("Run  the tests"))),
            ("a preview of a number", with("preview", json!(4))),
        ] {
            assert_eq!(read(last), None, "{what}");
        }
        // What a host writes stays what it wrote; absent, it writes none.
        let d = Descriptor::read(
            descriptor(json!({"last_message": good}))
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(
            serde_json::to_value(&d).unwrap(),
            descriptor(json!({"last_message": good}))
        );
        let none = Descriptor::read(descriptor(json!({})).to_string().as_bytes()).unwrap();
        assert!(none.last_message.is_none());
        assert!(
            serde_json::to_value(&none)
                .unwrap()
                .get("last_message")
                .is_none()
        );
    }

    /// The writer builds no malformed `last_message`.
    #[test]
    fn the_writer_refuses_a_malformed_last_message() {
        use MessageRole::User;
        assert!(LastMessage::new("approval-1", MessageRole::Assistant, 0, "Bash: echo hi").is_ok());
        assert!(LastMessage::new("u-1", User, MAX_SAFE_INTEGER, "x").is_ok());
        let emoji = "👨‍👩‍👧".repeat(32);
        assert_eq!(emoji.chars().count(), 160);
        assert!(
            LastMessage::new("u-1", User, 1, emoji.clone()).is_ok(),
            "ZWJ is no space"
        );
        for (id, at, preview) in [
            ("", 1, "x"),
            ("u/1", 1, "x"),
            ("u-1", MAX_SAFE_INTEGER + 1, "x"),
            ("u-1", 1, ""),
            ("u-1", 1, " x"),
            ("u-1", 1, "a\u{2029}b"),
            ("u-1", 1, "a\u{85}b"),
            ("u-1", 1, "a\u{1b}[0mb"),
        ] {
            assert!(
                LastMessage::new(id, User, at, preview).is_err(),
                "{id:?} {at} {preview:?}"
            );
        }
        let mut too_long = emoji;
        too_long.push('x');
        assert!(LastMessage::new("u-1", User, 1, too_long).is_err());
        // Deserializing goes through `new` too: no malformed one is built
        // from its fields.
        let read = |v: Value| serde_json::from_value::<LastMessage>(v);
        let good = json!({"message_id": "u-1", "role": "user", "at": 1, "preview": "x"});
        assert_eq!(
            read(good).unwrap(),
            LastMessage::new("u-1", User, 1, "x").unwrap()
        );
        for bad in [
            json!({"message_id": "u 1", "role": "user", "at": 1, "preview": "x"}),
            json!({"message_id": "u-1", "role": "user", "at": 1, "preview": "a\nb"}),
            json!({"message_id": "u-1", "role": "user", "at": MAX_SAFE_INTEGER + 1, "preview": "x"}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    /// A descriptor reads as a whole only with every v1 field, whatever its
    /// optional ones hold.
    #[test]
    fn a_descriptor_reads_strictly_but_its_optional_fields_leniently() {
        let mut missing = descriptor(json!({"last_message": null, "model": null}));
        missing.as_object_mut().unwrap().remove("created_at");
        assert!(Descriptor::read(missing.to_string().as_bytes()).is_err());
        let bad = descriptor(json!({"process_gen": "not a uuid"}));
        assert!(Descriptor::read(bad.to_string().as_bytes()).is_err());
        let twice = descriptor(json!({})).to_string().replacen(
            "\"created_at\":1",
            "\"created_at\":1,\"created_at\":2",
            1,
        );
        assert!(
            Descriptor::read(twice.as_bytes()).is_err(),
            "a duplicate key"
        );
    }
}
