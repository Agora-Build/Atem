//! The host authority for atem-session v1 (contract r8, the inner protocol
//! of r9's channels): attachments, welcomed only as r9 channels are
//! (`welcome_r9`, R9.8), the session
//! registry with a per-attachment `seq` (§4), control leases with
//! input-epoch fencing (§5), submissions with durable receipts (§6) and
//! errors without disclosure (§7).
//!
//! `SessionHost` is pure: it never touches sockets, PTYs, processes or files.
//! Time is the injected monotonic clock (`advance`, and the `now` passed with
//! every message and write check, so expiry never waits for a timer tick);
//! every input returns the
//! `Effect`s the runtime must perform, in order. Durability goes through the
//! `Journal`: a receipt state is reported only after its record is durable.
//!
//! Every remote mutation is a session-v1 request (or a bound
//! terminal-v1/chat-v1 request) carrying `binding` and the current lease,
//! after `welcome` (§0); a message that doesn't decode is answered
//! `unsupported_version` and changes nothing.
//!
//! The PTY write boundary is the runtime's: right before writing a queued
//! remote chunk it calls `admit_write(session, input_epoch, now)`; transfer,
//! expiry, release, revoke, local input and the holder's attachment going
//! away bump the epoch first, so bytes queued under an older lease are
//! dropped, never written.
//!
//! Refused terminal-v1 requests are answered with terminal-v1 `error`, and a
//! chat-v1 `submit` hears about its request through chat-v1 ops
//! (`Effect::Chat`); a message that doesn't decode gets a session `error`
//! without `re`.
//!
//! Approvals (r7): the runtime opens an agent permission prompt with
//! `open_approval_at`, whoever holds the lease (delivery is independent of
//! control): subscribed attachments with `control` get `approval_request`
//! (again after every `list`) and `Effect::PushApproval` asks the relay to
//! push it to the account's devices. Any attachment with `control` answers
//! with a `kind:"approval"` submission (r8 §G): the lease is neither needed
//! nor checked, taken or moved, r7's `acquire` on an answer is refused, and
//! the first admitted answer wins (later ones are `stale_target`). Once the
//! answer is `executing` the approval closes
//! (`answered_remote`) and `Effect::Approval` hands the decision to the
//! agent, whose report (`approval_applied`, `close_approval`,
//! `dispatch_report`) finishes the receipt. Every close also resolves the
//! push (`Effect::PushResolved`). The process ending closes a pending
//! approval and tells the runtime to answer "no decision"
//! (`Effect::ApprovalReleased`); the terminal can always answer instead
//! (`close_approval(answered_terminal)`), and lease changes never close one.
//!
//! Principals and the control fence (r8 §H): every attachment speaks for
//! the principal its channel authenticated (`Attach::principal`: the one r9
//! admission named, or the host's own internal ones; the fixture harness
//! gives each client its own). Per principal the journal keeps whether it
//! holds `control` and a `control_gen` that only rises; accepted work
//! records its submitter's principal and generation and runs only while that
//! principal holds `control` at that generation. A connect that takes
//! `control` away writes the fence first (`Record::Control`), then fences
//! the principal's attachments with `control`, revokes its leases and
//! rejects its queued work (`control revoked`); if a write of that step
//! fails it does the same in memory and the journal halts.
//!
//! Persistence (r8 §I): a request is accepted only once its `accepted`
//! record is durable. Any failed journal write halts the journal: every
//! session request but `hello` is `busy` (`journal halted; restart Atem`),
//! nothing is welcomed (`welcome_r9` is `busy`), nothing queued is
//! dispatched and no remote byte passes `admit_write`, until the runtime
//! restarts (`restart_at`, or a new process over the reopened journal). A
//! failed admission write is put on the refusal list before its `busy`
//! (`acceptance not recorded`); if even that fails the link is closed
//! without a reply. An orderly stop with a healthy journal writes the
//! clean-close record (`close_cleanly`). At start (`recover`) recovered
//! queued work is resolved in the appendix's order:
//! refused (the detail its refusal-list entry records: `acceptance not
//! confirmed`, or `withdrawn by the host`), no clean close or lost control
//! history (`authorization history unknown`: a queued request whose
//! principal `principals` doesn't name at its `control_gen`), trust changed, an older `control_gen` (`control
//! revoked`), else it waits for its principal to be welcomed with `control`
//! and is `control not confirmed` 60 s after the start.
//!
//! Chat Send (r8 §F, `chat.send_acquire`): a session-v1 `prompt` submit or
//! a chat-v1 `text` submit may carry `acquire` (with `takeover` and
//! `expected_controller`) and acquire the lease in the same step as its
//! durable acceptance; the admitting reply carries the sender's lease.
//!
//! Registry scope (§4, §R9.6): an r9 attachment's authority
//! (`scope_attachment`, from its channel's admission) says which sessions
//! it may see; with the group each session belongs to, as the runtime
//! tells it (`registry_rescope`; designs/groups.md §4), it decides every
//! `session_changed` the host makes (`sees_session`,
//! `Authority::session_in_scope`): one out of an attachment's scope is
//! never sent to it, so it spends no `seq` of that attachment's. r9's own
//! filter reads the same group (`session_group`), so a session a
//! snapshot lists is never one whose changes are held back. A session that
//! leaves an attachment's scope leaves its list at once: the attachment is
//! sent an unsolicited `sessions` snapshot (no `re`) at its next `seq`,
//! which leaves the session out (agreed with Astation, #120 7689564172).
//! The runtime forgets a session's group (`forget_group`) once its
//! removal went out.
//!
//! Atem session rules (r7.2): the runtime reports a session's active rules
//! (`set_approval_rules`; the worker owns them); attachments with `control`
//! get `approval_rules` on every change and after each `sessions` snapshot.
//! Any attachment with `control` revokes one with a
//! `kind:"approval_rule_revoke"` submission (r7.3: with or without the
//! lease, which it never needs, checks, takes or moves; an active rule of
//! that exact process only, else `stale_target`), dispatched to the runtime
//! like other work.
//!
//! Delegated host work (session-v1 R9.14): the host-local `host-work`
//! principal has one internal attachment, connected and welcomed by the
//! runtime (`welcome_r9`) with `view` and
//! `control`. It is no remote principal and is never fenced: its `control_gen`
//! stays 1 through device-list fences, freezes and faults. It submits only
//! through `submit_host_work`, whose provenance (`task_id`, `sender`) is
//! recorded with `accepted` and carried by the request's receipts; no other
//! receipt has one. It renews and releases its own leases (`renew`,
//! `release`). Its requests become `executing` only after host-work's start
//! check (`StartCheck`, `set_start_check`; none installed: never), asked in
//! that same step; refused, they are `rejected` (`withdrawn by the host`)
//! before any effect. Host-work may withdraw its own request (`withdraw`): an
//! `accepted` one is rejected so, one not in the journal goes on the refusal
//! list with that detail (a late submit gets that receipt, the restart records
//! it; with the list full, a submit of it is `busy` in this run), an
//! `executing` one is reported started, and an id recorded under another
//! submitter is left alone. A `request_id` recorded under another submitter,
//! where either is the `host-work` principal, is `request_id_reused` even with
//! every immutable value equal (R9.14 items 3, 4, 7). Host-work interrupts its
//! executing attempt's turn with the host's own authority (`host_interrupt`,
//! item 5): the turn check first, then the input epoch and the revocation of
//! another controller's lease (`revoked`), then the write; receipt-less, like
//! local input. While the intent stays pending only the revocation repeats
//! (`host_interrupt_revoke_lease`). The chat's half of the turn check is the
//! runtime's, passed in as the request whose turn the chat shows running.

use super::canonical::{self, MAX_SAFE_INTEGER};
use super::chat_command::{self, Door};
pub use super::journal::Provenance;
use super::journal::{self, ControlState, Journal, JournalError, Record, Refusal, Stored, TurnIds};
use super::revision::{FEATURES, RECEIPT_RESULT};
use super::wire::{
    self, Activity, AlwaysRule, ApprovalAnswer, ApprovalCloseReason, ApprovalRequest, Binding,
    Controller, Coverage, DecodeError, Descriptor, Envelope, ErrorCode, FamilyMessage,
    LeaseChangeReason, MAX_IN_FLIGHT, MAX_PROMPT_BYTES, Op, Permission, Receipt, ReceiptKind,
    ReceiptLease, ReceiptResult, ReceiptState, RuleRevoke, SessionMessage, SessionState, Target,
    TerminalRequest,
};
use crate::chat::codex;
use crate::chat::history::valid_page_id;
use atem_client::principal::{Authority, ScopeView};
use atem_client::session::files::{ChatFile, check_file_ids};
use atem_client::session::questions::{AnswerProblem, Question};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};

/// The prefix of a browser grant's principal (r9 §R9.6): one per grant,
/// pruned from the control states once it can no longer matter.
pub const BROWSER_PRINCIPAL: &str = "browser:";

/// A lease lasts this long from its grant or renewal (§5).
pub const LEASE_MS: u64 = 15_000;
/// Removed sessions answer `unknown_session` for this long (§4).
pub const TOMBSTONE_MS: u64 = 10 * 60 * 1000;
/// Receipts outlive their session's close by this long (§6).
pub const RECEIPT_RETENTION_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// An interrupt or stop that shows no effect within this is `outcome_unknown`.
pub const OBSERVE_MS: u64 = 10_000;
/// Lease epochs are reserved durably in blocks, so an epoch is never issued
/// twice across restarts without an fsync per grant.
pub const LEASE_EPOCH_BLOCK: u64 = 64;
/// Default per-session receipt bound (`receipt_limit` beyond it).
pub const DEFAULT_MAX_RECEIPTS: usize = 4096;
/// Pending approvals per session; `open_approval_at` refuses beyond it.
pub const MAX_PENDING_APPROVALS: usize = 16;
/// A handed-off answer the agent hasn't confirmed by then is
/// `outcome_unknown`. Its hook takes an answer within seconds and the worker
/// says what became of it: only an answer whose worker never says is left.
pub const APPROVAL_HANDOFF_MS: u64 = 630_000;
/// Recovered queued work whose principal isn't welcomed with `control` by
/// then (after the host's start) is `control not confirmed` (r8 §H).
pub const CONFIRM_MS: u64 = 60_000;

pub const DETAIL_APPROVAL_CLOSED: &str = "the approval closed before the answer was handed over";
pub const DETAIL_APPROVAL_CROSSED: &str = "the terminal answered too; which answer won is unknown";
pub const DETAIL_APPROVAL_UNCONFIRMED: &str = "the agent did not confirm the decision";
pub const DETAIL_DECISION_NOT_DELIVERED: &str = "could not hand the decision to the agent";
/// An answer to a question of Codex's (`busy`, or `rejected` when it was accepted
/// before): the worker would have to type it.
pub const DETAIL_ANSWERED_THERE: &str = "somebody is answering in the terminal";
/// The same, when keys typed for an answer weren't taken or stand there in part.
pub const DETAIL_ANSWER_STUCK: &str = "an answer is stuck in the terminal; finish it there";
pub const DETAIL_RULE_NOT_REVOKED: &str = "could not revoke the rule";
pub const DETAIL_TRUST_CHANGED: &str = "host trust changed";
pub const DETAIL_SESSION_CLOSED: &str = "session closed";
pub const DETAIL_CONTROL_REVOKED: &str = "control revoked";
pub const DETAIL_CONTROL_NOT_CONFIRMED: &str = "control not confirmed";
pub const DETAIL_HISTORY_UNKNOWN: &str = "authorization history unknown";
pub const DETAIL_ACCEPTANCE_NOT_CONFIRMED: &str = "acceptance not confirmed";
/// `busy` for a failed admission write, a definitive refusal (r8 §I.2).
pub const DETAIL_ACCEPTANCE_NOT_RECORDED: &str = "acceptance not recorded";
/// `busy` for every request after a failed journal write (r8 §I).
pub const DETAIL_JOURNAL_HALTED: &str = "journal halted; restart Atem";
/// `busy` for an acquiring Send to a session without chat-v1 (r8 §F).
pub const DETAIL_NO_CHAT: &str = "chat is not available for this agent";
pub const DETAIL_NO_TERMINAL_WRITE: &str = "could not write to the terminal";
pub const DETAIL_WRITE_INTERRUPTED: &str = "write interrupted";
pub const DETAIL_AGENT_EXITED: &str = "agent exited";
pub const DETAIL_NO_INTERRUPT: &str = "no interrupt observed";
pub const DETAIL_INTERRUPT_NOT_SENT: &str = "could not send the interrupt";
pub const DETAIL_STOP_FAILED: &str = "stop failed";
pub const DETAIL_STILL_RUNNING: &str = "process still running";
pub const DETAIL_UNRECONCILED: &str = "outcome could not be established";
pub const DETAIL_REPAIR: &str = "host counters exhausted; pair again";
/// A completed `prompt` receipt's `detail`: its turn's outcome (chat-v1
/// `complete.outcome`), kept in the journal as one of these two words.
pub const DETAIL_TURN_DONE: &str = "done";
/// A chat message (`chat.queue`, §J) given while the agent worked: its
/// receipt is `completed` once the write is reported, with no `result`
/// (no turn of its own is known).
pub const DETAIL_DELIVERED_WHILE_BUSY: &str = "delivered while busy";
/// The refusals (`busy`) of what is never kept ([`WaitReason::refusal`]): a
/// command, a `model` switch, a prompt without `deliver`, an answer to a question
/// Codex doesn't wait for.
pub const DETAIL_TASK_RUNNING: &str = "a task is running; send when it ends";
pub const DETAIL_APPROVAL_WAITING: &str = "an approval is waiting; answer it, then send";
/// Somebody typed in the terminal and didn't send it.
pub const DETAIL_UNSENT_INPUT: &str = "the terminal has unsent input; finish or clear it there";
pub const DETAIL_QUESTION_ON_SCREEN: &str =
    "the agent is asking a question in the terminal; answer it there, then send";
/// `busy` for a prompt without `deliver`, or a command, while chat messages
/// wait: none passes them (§J).
pub const DETAIL_MESSAGES_WAIT: &str = "other messages wait";
/// `busy` for one more chat message than [`MAX_MESSAGES_WAITING`].
pub const DETAIL_TOO_MANY_WAIT: &str = "20 messages wait already";
/// A waiting chat message that somebody took back (`rejected`).
pub const DETAIL_CANCELLED: &str = "cancelled";
/// One whose session ended while it waited (`rejected`).
pub const DETAIL_SESSION_ENDED: &str = "the session ended; not sent";
/// The chat messages a session keeps, at most (§J).
pub const MAX_MESSAGES_WAITING: usize = 20;
pub const DETAIL_TURN_INTERRUPTED: &str = "interrupted";
/// A command of the agent's own (designs/agent-chat-api.md §3.7) that was
/// typed: `completed`, with no `result`.
pub const DETAIL_SENT_AS_COMMAND: &str = "sent as a command";
/// A `!` command that came another way than through its door
/// (`super::chat_command`).
const DETAIL_NOT_FROM_THE_CHAT: &str = "shell commands (!) are not available here";
/// One that was accepted and not typed when Atem stopped (`rejected`).
pub const DETAIL_COMMAND_NOT_TYPED: &str = "Atem restarted before the command was typed";
/// One that the agent left in its input (`rejected`).
pub const DETAIL_COMMAND_NOT_TAKEN: &str = "the agent didn't take the command";
/// A `!` command that Claude Code wouldn't run at its Enter (`rejected`).
pub const DETAIL_ENDS_IN_BACKSLASH: &str = "Claude Code reads a \\ at the end as a new line";
/// `busy` for a `!` command while the agent works, as the chat says it.
pub const DETAIL_AGENT_BUSY: &str = "the agent is busy; wait for the current turn to finish";
/// One the agent refused (`rejected`), nothing of it left in its input.
pub const DETAIL_UNKNOWN_COMMAND: &str = "the agent doesn't know this command";
/// A prompt, command or `model` switch refused (`busy`, or `rejected` when
/// it was accepted before) while a command's menu takes the agent's
/// keys. The apps recognize it by these words.
pub const DETAIL_MENU_OPEN: &str = "a menu is open in the agent; close it, then send";
/// An `interrupt` while a menu is open, or just after it closed: nothing
/// else was stopped.
pub const DETAIL_MENU_CLOSED: &str = "the menu is closed";
/// It didn't close the menu (`rejected`).
pub const DETAIL_MENU_NOT_CLOSED: &str = "the menu didn't close; use the terminal";
/// A `host-work` request its start check refused, or host-work withdrew
/// (session-v1 R9.14 items 3, 4): `rejected` before any effect.
pub const DETAIL_WITHDRAWN_BY_HOST: &str = "withdrawn by the host";
/// A recovered `accepted` request of the `host-work` principal (R9.14
/// item 6): never confirmed, `rejected` at the start before anything is
/// dispatched, whether or not the previous run ended cleanly.
pub const DETAIL_WITHDRAWN_AT_RECOVERY: &str = "withdrawn at recovery";
/// `busy` for a submit of a request host-work withdrew while the refusal
/// list was full (R9.14 item 4): never admitted.
pub const DETAIL_REFUSAL_LIST_FULL: &str = journal::REFUSAL_LIST_FULL;
/// Requests held closed in memory once the refusal list is full
/// (`Withdrawal::ListFull`), at most; one more halts the journal instead
/// (`Withdrawal::Halted`), so memory stays bounded too.
pub const MAX_UNLISTED: usize = 4096;

// ── Inputs and outputs ────────────────────────────────────────────────────

/// The host's own context (§2), fixed per runtime start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostContext {
    pub account_id: String,
    pub atem_device_id: String,
    pub host_trust_gen: u64,
    pub runtime_gen: String,
    pub runtime_epoch: u64,
}

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub max_receipts_per_session: usize,
    /// Wall clock = this + the monotonic clock (display times only).
    pub wall_offset_ms: u64,
    /// Completed prompt receipts carry `result` (r8 §D). On by default
    /// once `receipt.result` is advertised; until then only tests turn it
    /// on (a host never sends what it doesn't advertise).
    pub receipt_result: bool,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            max_receipts_per_session: DEFAULT_MAX_RECEIPTS,
            wall_offset_ms: 0,
            receipt_result: FEATURES.contains(&RECEIPT_RESULT),
        }
    }
}

/// An authenticated connection, as the transport established it: identity,
/// kind and permissions never come from message fields.
#[derive(Debug, Clone)]
pub struct Attach {
    /// The authenticated client device; a new attachment fences its previous one.
    pub client: String,
    /// The authenticated principal the link speaks for (r8 §H): set from
    /// the link's authentication, never from message fields or the relay.
    /// An opaque id (`wire::is_opaque_id`). Today the runtime's one
    /// principal is the paired, verified Astation; with account trust each
    /// device with a grant is its own.
    pub principal: String,
    pub attachment_gen: String,
    pub permissions: Vec<Permission>,
    /// Remaining authorization of the authenticated link.
    pub authorization_ms: u64,
}

/// An agent session the runtime registers.
#[derive(Debug, Clone)]
pub struct SessionSpec {
    pub session_id: String,
    pub process_gen: String,
    pub provider: String,
    pub cwd_label: String,
    /// Offers chat-v1 (else terminal-v1 only).
    pub chat: bool,
    pub rows: u16,
    pub cols: u16,
    /// The descriptor's optional `model`, `models` and `sign_in`
    /// (designs/agent-auth.md §4, §5): the model as Atem last set it, the
    /// names a `model` submission may switch to, and whether the agent said
    /// it is signed out. `model` and `sign_in` follow `set_model_state`.
    pub model: Option<String>,
    pub models: Vec<String>,
    pub sign_in: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// Typed on the host's own terminal; never fenced.
    Local,
    /// From the lease holder; written only if `admit_write` still admits `input_epoch`
    /// still holds at the write boundary.
    Remote {
        input_epoch: u64,
        attachment: String,
        stream_id: String,
        sequence: u64,
    },
}

/// `file_open`, `file_put`, `file_drop` or `file_get`, as sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileRequest {
    Open(ChatFile),
    Put {
        file_id: String,
        offset: u64,
        data: String,
    },
    Drop {
        file_id: String,
    },
    Get {
        file_id: String,
        offset: u64,
    },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Effect {
    Send {
        attachment: String,
        message: Envelope,
    },
    /// The attachment is fenced: close its transport.
    Close {
        attachment: String,
    },
    PtyWrite {
        session_id: String,
        bytes: Vec<u8>,
        origin: Origin,
    },
    Resize {
        session_id: String,
        rows: u16,
        cols: u16,
    },
    Stop {
        session_id: String,
    },
    /// Start/stop streaming terminal frames to a subscribed attachment.
    StreamOpened {
        attachment: String,
        session_id: String,
        stream_id: String,
    },
    StreamClosed {
        attachment: String,
        session_id: String,
        stream_id: String,
    },
    /// An authorized request the runtime serves itself (terminal-v1 `ack`,
    /// chat-v1 `open`/`close`); its binding was checked.
    Forward {
        attachment: String,
        session_id: String,
        message: FamilyMessage,
    },
    /// An authorized request about a prompt's file: the runtime keeps the
    /// files (`runtime/chat_files.rs`) and answers with `file_answer`.
    File {
        attachment: String,
        /// The message to answer.
        re: String,
        session_id: String,
        principal: String,
        request: FileRequest,
    },
    /// An accepted prompt names these files of the session: they are kept
    /// for as long as a message's files are.
    FilesNamed {
        session_id: String,
        file_ids: Vec<String>,
    },
    /// A chat message was taken and waits from now on ([`SessionHost::kept`]).
    Waiting {
        session_id: String,
        request_id: String,
    },
    /// It waits no more.
    WaitingGone {
        session_id: String,
        request_id: String,
        outcome: Gone,
    },
    /// Perform the request (`executing` is already durable). Report back with
    /// `dispatch_report`.
    Dispatch {
        request_id: String,
        target: Target,
        kind: ReceiptKind,
        payload: Value,
    },
    /// After a restart: establish what an `executing` request did. Report
    /// back with `dispatch_report` (`Unknown` when it can't be established).
    Reconcile {
        request_id: String,
        target: Target,
        kind: ReceiptKind,
        /// The turn a `host-work` prompt started, as journaled at the
        /// chat's acceptance (R9.14 items 5, 6): reconciled with the
        /// adopted worker's chat. `None` for every other request.
        turn: Option<TurnIds>,
    },
    /// Hand the lease holder's answer to the agent's waiting permission
    /// prompt (`executing` is already durable). Report back with
    /// `approval_applied` (or `close_approval`, or `dispatch_report` with
    /// `FailedNoEffect` when the decision could not be delivered).
    Approval {
        request_id: String,
        session_id: String,
        answer: ApprovalAnswer,
    },
    /// The host closed a pending approval (process ended, another
    /// identity): answer
    /// the agent's waiting prompt with "no decision" so its own prompt asks.
    ApprovalReleased {
        session_id: String,
        approval_id: String,
    },
    /// A new pending approval: ask the relay to push it to the account's
    /// devices with `control` (best effort; never blocks the approval).
    PushApproval {
        request: ApprovalRequest,
    },
    /// The approval is no longer pending (answered, closed, released): the
    /// relay replaces its notification.
    PushResolved {
        approval_id: String,
        reason: ApprovalCloseReason,
    },
    /// Write the interrupt key to the session on the host's own authority
    /// (session-v1 R9.14 item 5; `host_interrupt`): the input epoch already
    /// moved. It is no submission and has no receipt; the runtime reports
    /// what became of the write to host-work.
    HostInterrupt {
        session_id: String,
        request_id: String,
    },
    /// A chat-v1 reply to the conversation that submitted (or was refused).
    /// The runtime's chat stream renders it with its own `generation` and
    /// `sequence` head.
    Chat {
        attachment: String,
        conversation_id: String,
        session_id: String,
        reply: ChatReply,
    },
}

/// chat-v1 results of a chat `submit`, mapped from its receipt (§6: chat-v1
/// `accepted`/`complete` follow the receipt's `accepted`/`completed`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatReply {
    /// `lease` only on the reply that admitted an acquiring Send (r8 §F).
    Accepted {
        request_id: String,
        lease: Option<ReceiptLease>,
    },
    /// The turn ended (`outcome: "done"`, or `"interrupted"` when
    /// `interrupted`); `turn_id` is the provider's turn.
    Complete {
        request_id: String,
        turn_id: Option<String>,
        interrupted: bool,
    },
    /// `code` is a §7 error code for refusals, or `rejected` /
    /// `outcome_unknown` for a final receipt; `text` its bounded detail.
    Error {
        request_id: Option<String>,
        code: String,
        text: String,
        /// `false` for a request that never enters the conversation's
        /// sequenced stream (§A: an op of an unadvertised feature), so an open conversation's sequence is not
        /// advanced by it.
        sequenced: bool,
        /// The holder a `lease_held` names (r8 §F).
        controller: Option<Controller>,
        /// A history request's `page_id` (r8 §B).
        page_id: Option<String>,
        /// The files a `files_not_ready` names.
        file_ids: Vec<String>,
    },
}

/// What the runtime observed for a dispatched (or reconciled) request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchReport {
    /// The kind's completion (§6 table) was observed; for a prompt,
    /// `turn_id` is the provider's turn that ended and `user_message_id`
    /// the prompt's user message in the chat history (r8 §D: both are
    /// journaled with the outcome, ids only).
    Completed {
        detail: Option<String>,
        turn_id: Option<String>,
        user_message_id: Option<String>,
    },
    /// Failed with proof that nothing reached the agent (e.g. the PTY
    /// reservation failed, the signal could not be delivered).
    FailedNoEffect,
    /// Refused before anything reached the agent, for a reason the
    /// submitter should see (a prompt while the agent is busy, or before
    /// Codex's first prompt): rejected with this detail.
    Refused { detail: String },
    /// Failed after a possible partial effect (e.g. the writer errored).
    FailedAfterPossibleEffect,
    /// Reconciliation could not establish the outcome.
    Unknown,
    /// Reconciliation found the agent process the request ran in gone:
    /// `outcome_unknown`, `agent exited` (R9.14 item 6).
    AgentExited,
}

/// What the chat of the session a host-work prompt ran in shows at a start
/// (session-v1 R9.14 items 5, 6): the adopted worker's chat as the
/// runtime's bridge has it, or the fixtures' fake runtime's
/// (`adopted_chat`). Read by `reconcile_turn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdoptedChat<'a> {
    /// A live agent process of the prompt's `process_gen`: its worker was
    /// adopted, and its agent hasn't exited.
    pub live: bool,
    /// The adopted worker's chat arrived (a worker with a chat adapter
    /// sends it on connecting; one without sends none, and nothing is
    /// waited for).
    pub arrived: bool,
    /// It has turn state (chat-v1; false: no chat, or it was withdrawn).
    pub chat: bool,
    pub current_turn: Option<&'a str>,
    pub last_completed: Option<&'a str>,
    /// How `last_completed` ended, when known.
    pub last_outcome: Option<crate::chat::adapter::Outcome>,
}

/// How a host-work prompt `executing` at a start is reconciled
/// (`reconcile_turn`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reconciled {
    /// The adopted worker's chat hasn't arrived: decided later, at the
    /// latest `RECONCILE_MS` after the start's recovery.
    Wait,
    /// The turn it started still runs: it stays `executing`, and the
    /// runtime rebinds the chat's current turn to it.
    Running,
    /// Settled with this report.
    Report(DispatchReport),
}

/// A host-work prompt's reconciliation waits this long at most for its
/// adopted worker's chat after the start's recovery (as §H's confirmation
/// window, `CONFIRM_MS`); then it is `outcome_unknown`, `outcome could not
/// be established` (Task 16a's review, M1). The chat comes right after the
/// worker's `hello`, so only a worker that breaks that rule ever reaches it.
pub const RECONCILE_MS: u64 = CONFIRM_MS;

/// The one decision table of the reconciliation of host-work's prompt
/// `executing` at a start, which started `turn` (R9.14 items 5, 6),
/// from `chat` (the runtime's bridge and the fixtures' fake runtime both
/// read it). `expired`: `RECONCILE_MS` passed since the start's recovery.
/// - its process gone → `outcome_unknown`, `agent exited`;
/// - its chat not arrived → wait (past the bound: `outcome_unknown`);
/// - no turn state → `outcome_unknown`: nothing can be established;
/// - its turn ended → `completed` with that outcome and the turn's ids, or
///   `outcome_unknown` when the outcome isn't known;
/// - its turn still current → it runs (stays `executing`, rebound);
/// - another turn current, or none → `outcome_unknown`: it ended, how is
///   unknown.
pub fn reconcile_turn(turn: &TurnIds, chat: &AdoptedChat<'_>, expired: bool) -> Reconciled {
    let unknown = Reconciled::Report(DispatchReport::Unknown);
    if !chat.live {
        return Reconciled::Report(DispatchReport::AgentExited);
    }
    if !chat.arrived {
        return if expired { unknown } else { Reconciled::Wait };
    }
    if !chat.chat {
        return unknown;
    }
    let id = turn.turn_id.as_str();
    if chat.last_completed == Some(id) {
        let detail = match chat.last_outcome {
            Some(crate::chat::adapter::Outcome::Done) => DETAIL_TURN_DONE,
            Some(crate::chat::adapter::Outcome::Interrupted) => DETAIL_TURN_INTERRUPTED,
            None => return unknown,
        };
        return Reconciled::Report(DispatchReport::Completed {
            detail: Some(detail.to_string()),
            turn_id: Some(id.to_string()),
            user_message_id: Some(turn.user_message_id.clone()),
        });
    }
    if chat.current_turn == Some(id) {
        return Reconciled::Running;
    }
    unknown
}

/// What the runtime knows of an agent permission prompt (r7). The runtime
/// redacts before opening: `summary` is the command's first line or the
/// file path (never full inputs such as file contents) and rule labels are
/// stripped of secrets the same way; the host only checks the bounds.
/// `always_rules` are the agent's own suggestions, offered as they are;
/// `questions` or `plan` is what the agent asks (§6a "Questions and plans").
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalInfo {
    /// Its id, when the worker keeps the prompt over a restart of the runtime
    /// (it is the same approval afterwards); none: the host makes one.
    pub approval_id: Option<String>,
    pub tool: String,
    pub summary: String,
    pub always_rules: Vec<AlwaysRule>,
    pub questions: Option<Vec<Question>>,
    pub plan: Option<String>,
}

/// Host-work's start check (session-v1 R9.14 item 3; design I.4.3,
/// conditions 2, 2a, 3, 4 and 5): asked once for each request of the
/// `host-work` principal, in the step that would make it `executing`,
/// after §H's dispatch check and before the `executing` record and any
/// effect. It reads the runtime's committed state as it is at that moment
/// (Decision 16: the views update when what they show commits), so
/// anything committed before the step, in the same call chain too, is seen.
/// `Send`, as the session host is.
pub trait StartCheck: Send {
    fn check(&self, req: &StartRequest<'_>) -> StartVerdict;
}

/// The request a start check is asked about.
#[derive(Debug, Clone, Copy)]
pub struct StartRequest<'a> {
    /// The attempt's id (host-work-v1 §11.6).
    pub request_id: &'a str,
    pub session_id: &'a str,
    pub process_gen: &'a str,
    /// The task and sender it attempts (R9.14 item 2).
    pub provenance: &'a Provenance,
}

/// A start check's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartVerdict {
    /// The step goes on as §6 says: `executing`, then the dispatch.
    Go,
    /// `rejected` (`withdrawn by the host`), before any effect.
    Withdraw,
}

/// Tests: a check that always gives this verdict.
#[cfg(test)]
impl StartCheck for StartVerdict {
    fn check(&self, _req: &StartRequest<'_>) -> StartVerdict {
        *self
    }
}

/// The immutable values (§6) of a `host-work` request host-work withdraws
/// (R9.14 item 4), beside its `request_id`: what goes on the refusal list
/// when the request isn't in the journal yet. The kind is `prompt`, the
/// only one the principal submits. `provenance` is the attempt's
/// (admission metadata, R9.14 item 2, kept with the entry so the receipt
/// a late submit or the restart gives carries it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Immutable {
    pub target: Target,
    pub payload_digest: String,
    pub provenance: Provenance,
}

/// What a withdrawal found (R9.14 item 4; design I.5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Withdrawal {
    /// It was `accepted` and is now `rejected` (`withdrawn by the host`),
    /// durably; or it was `rejected` already. No side effect.
    Rejected,
    /// It wasn't in the journal: it is on the refusal list, so it never
    /// runs (a late submit gets the `rejected` receipt, a restart records
    /// it). No side effect.
    Listed,
    /// The id is recorded under another submitter (R9.14 item 7): that
    /// request isn't host-work's, and nothing is written or changed. The
    /// attempt's own submit is `request_id_reused`, so it never runs: never
    /// admitted, and not counted as an attempt (host-work-v1 §11.6).
    Reused,
    /// It wasn't in the journal, and the refusal list is full: nothing
    /// written, and the journal doesn't halt. A submit of it in this run is
    /// refused `busy` (`refusal list full`), so it never runs here; after a
    /// restart it is simply absent (never admitted, design I.6.4). No side
    /// effect. (Past `MAX_UNLISTED` such requests in a run: `Halted`.)
    ListFull,
    /// It is `executing` or past it: the task is running (or ran).
    Started,
    /// A write the withdrawal needed failed: the journal halted, and
    /// nothing becomes `executing` until the restart, which settles it.
    Halted,
}

/// What an interrupt with host authority did (session-v1 R9.14 item 5;
/// design I.5.7): `host_interrupt`, and `host_interrupt_revoke_lease` on
/// the later passes of a pending intent. Only `Written` and `Revoked`
/// changed anything.
#[derive(Debug, Clone, PartialEq)]
pub enum HostInterrupt {
    /// The turn check passed: the input epoch moved, a lease another
    /// controller held was revoked (`lease_changed{reason: "revoked"}`),
    /// and the write (`Effect::HostInterrupt`) is the last effect.
    Written(Vec<Effect>),
    /// `host_interrupt_revoke_lease`'s: the turn check passed and a lease
    /// another controller held was revoked (its end moved the input
    /// epoch); nothing written. Empty when nobody else held it.
    Revoked(Vec<Effect>),
    /// The session's current turn isn't the attempt's: the chat shows no
    /// turn running (no turn state, its prompt not taken yet, the turn
    /// ended) or another one; or a request of another submitter, another
    /// session's, or one whose session no longer runs its process. Nothing
    /// done.
    NotCurrentTurn,
    /// The attempt isn't executing: queued (`accepted`), settled, or not in
    /// the journal (never admitted, or settled and evicted). Nothing done:
    /// one not yet started is host-work's to withdraw (I.5.7). After a
    /// broker restart it doesn't mean the turn ended: an attempt the start's
    /// reconciliation settled `outcome_unknown` may still be running (no
    /// turn state proved it current; `recover`).
    NotExecuting,
    /// The journal halted (r8 §I): nothing done; the restart settles the
    /// attempt.
    Halted,
}

impl Withdrawal {
    /// Its name in the drive hook's results and the fixtures
    /// (`host_work_withdraw`).
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fn as_str(self) -> &'static str {
        match self {
            Withdrawal::Rejected => "rejected",
            Withdrawal::Listed => "listed",
            Withdrawal::Reused => "reused",
            Withdrawal::ListFull => "list_full",
            Withdrawal::Started => "started",
            Withdrawal::Halted => "halted",
        }
    }
}

impl HostInterrupt {
    /// Its name in the drive hook's results and the fixtures
    /// (`host_work_interrupt`).
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fn as_str(&self) -> &'static str {
        match self {
            HostInterrupt::Written(_) => "written",
            HostInterrupt::Revoked(_) => "revoked",
            HostInterrupt::NotCurrentTurn => "not_current_turn",
            HostInterrupt::NotExecuting => "not_executing",
            HostInterrupt::Halted => "halted",
        }
    }
}

// ── State ─────────────────────────────────────────────────────────────────

#[derive(Debug, Clone)]
struct Approval {
    request: ApprovalRequest,
    /// Opening order (catch-up after `list` goes in this order).
    order: u64,
    /// The remote answer handed to the agent, awaiting its report.
    handed_off: Option<String>,
    /// Monotonic time by which the agent must confirm a handed-off answer.
    handoff_deadline: Option<u64>,
    /// What is in the way of an answer ([`DETAIL_ANSWERED_THERE`],
    /// [`DETAIL_ANSWER_STUCK`]).
    busy: Option<&'static str>,
}

#[derive(Debug, Clone)]
struct Lease {
    attachment: String,
    /// The holder attachment's principal (its leases are revoked with its
    /// `control`, live attachment or gone).
    principal: String,
    controller_session: String,
    deadline: u64,
}

/// A principal's control state in this run (r8 §H): the durable state, and
/// whether an attachment of it was welcomed with `control` in this run.
#[derive(Debug, Clone, Copy)]
struct PrincipalState {
    control: bool,
    control_gen: u64,
    confirmed: bool,
    /// r9: the newest membership entry whose fence raised `control_gen`.
    fence_seq: u64,
}

/// What §F's admission planned for the lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeasePlan {
    /// Held live by the submitting attachment: no change.
    Own,
    Grant,
    Takeover,
    /// Held by host work: a chat message is taken without it (§J).
    Without,
}

/// The §F admission parameters of a submit.
#[derive(Debug, Clone, Default)]
pub struct SendParams {
    pub acquire: Option<bool>,
    pub takeover: Option<bool>,
    pub expected_controller: Option<Controller>,
    /// A prompt's `deliver` mode as sent (`queue`, `chat.queue`; not one of
    /// §F's: it never moves the lease).
    pub deliver: Option<String>,
}

impl SendParams {
    fn any(&self) -> bool {
        self.acquire.is_some() || self.takeover.is_some() || self.expected_controller.is_some()
    }
}

/// How a refused request is answered beyond its code.
#[derive(Debug, Default)]
struct Refused {
    detail: Option<&'static str>,
    controller: Option<Controller>,
    /// The files a `files_not_ready` names.
    file_ids: Vec<String>,
    /// No reply: the link is closed (r8 §I.4).
    close: bool,
}

/// Whether accepted work may be dispatched now (r8 §H dispatch check).
enum Gate {
    Go,
    /// Its principal isn't confirmed in this run yet (recovered work).
    Wait,
    Revoked,
}

#[derive(Debug, Clone)]
struct Session {
    spec: SessionSpec,
    state: SessionState,
    activity: Activity,
    activity_since: u64,
    created_at: u64,
    exit_status: Option<String>,
    lease: Option<Lease>,
    lease_epoch: u64,
    epochs_reserved: u64,
    input_epoch: u64,
    /// Accepted prompts waiting for the executing one (one paste at a time).
    queued: VecDeque<String>,
    /// The chat messages that wait, in order: the `accepted` receipts marked
    /// `queue`, and the one being written.
    kept: Vec<Kept>,
    /// Why they do, as the runtime last said (`set_wait_reason`).
    reason: Option<WaitReason>,
}

#[derive(Debug, Clone)]
struct Attachment {
    client: String,
    principal: String,
    controller_session: Option<String>,
    permissions: Vec<Permission>,
    authorization_deadline: u64,
    /// Registry messages sent in this epoch, once subscribed by `list`.
    registry_seq: Option<u64>,
    /// session_id → terminal-v1 stream id.
    streams: HashMap<String, String>,
    /// An r9 attachment's authority, as its channel's admission resolved
    /// it (§R9.6): its scope says which sessions it may see. None: every
    /// session (the runtime's own attachments, the fixtures' clients).
    scope: Option<Authority>,
}

impl Attachment {
    fn can(&self, p: Permission) -> bool {
        self.permissions.contains(&p)
    }
    /// The user's own device, no service and no browser grant.
    fn is_own_device(&self) -> bool {
        self.scope.as_ref().is_none_or(|a| a.scope.is_none())
    }
    /// It may send commands of the agent's own: a service or a browser grant
    /// only with all of `principal::COMMAND_OPS`; `control` is checked as for any
    /// prompt.
    fn may_command(&self) -> bool {
        let scope = self.scope.as_ref().and_then(|a| a.scope.as_ref());
        scope.is_none_or(ScopeView::may_command)
    }
    fn welcomed(&self) -> bool {
        self.controller_session.is_some()
    }
}

#[derive(Debug, Clone)]
struct Entry {
    stored: Stored,
    /// The live attachment that submitted it (gets its state changes).
    submitted_by: Option<String>,
    /// Interrupt/stop: no effect observed by then → `outcome_unknown`.
    observe_deadline: Option<u64>,
    /// Submitted through chat-v1 in this conversation: replies use chat ops.
    chat: Option<String>,
    /// The provider turn a completed prompt ended (chat `complete`).
    turn_id: Option<String>,
    /// A chat message or a command of the agent's own: it is never queued
    /// behind the executing prompt.
    at_once: bool,
    /// It was `executing` when the last run ended: `recover` settles it.
    last_run: bool,
    /// A chat message whose text is being written (`written`).
    on_its_way: bool,
    /// A `!` command: it is over when its turn ends, not when it was typed.
    shell: bool,
}

pub type IdSource = Box<dyn FnMut() -> String + Send>;

/// Why the agent takes no chat message now (§J), as `status.waiting` names
/// it. The runtime alone tells it (`runtime::host_bridge::wait_reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitReason {
    /// It runs a task.
    Task,
    /// Unsent text is in its terminal's input.
    Typing,
    Approval,
    /// Its running turn asks something else on its screen.
    Question,
    /// It asks something while it reads ready: any prompt's Enter answers it.
    ReadyQuestion,
    /// A menu is open in it.
    Menu,
    /// It isn't ready for another reason, such as starting.
    Agent,
}

impl WaitReason {
    pub fn as_str(self) -> &'static str {
        match self {
            WaitReason::Task => "task",
            WaitReason::Typing => "typing",
            WaitReason::Approval => "approval",
            WaitReason::Question | WaitReason::ReadyQuestion => "question",
            WaitReason::Menu => "menu",
            WaitReason::Agent => "agent",
        }
    }

    /// The refusal (`busy`) of what is never kept: a command (`command`), else
    /// a prompt without `deliver` or a `model` switch. None where its dispatch
    /// says why itself.
    fn refusal(self, command: bool) -> Option<&'static str> {
        match self {
            WaitReason::Menu => Some(DETAIL_MENU_OPEN),
            WaitReason::ReadyQuestion => Some(DETAIL_QUESTION_ON_SCREEN),
            WaitReason::Question if command => Some(DETAIL_QUESTION_ON_SCREEN),
            WaitReason::Task if command => Some(DETAIL_TASK_RUNNING),
            WaitReason::Approval if command => Some(DETAIL_APPROVAL_WAITING),
            _ => None,
        }
    }

    /// The same for an answer that goes in as a message. A task that runs is not
    /// in its way: it asked.
    fn refuses_an_answer(self) -> Option<&'static str> {
        match self {
            WaitReason::Typing => Some(DETAIL_UNSENT_INPUT),
            WaitReason::Task => None,
            other => other.refusal(true),
        }
    }
}

/// A chat message that waits (§J), as its sender sent it: it stays here until
/// its text is written, though its receipt is `executing` by then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    pub request_id: String,
    pub text: String,
    pub file_ids: Vec<String>,
    /// When the host took it (Unix ms).
    pub at: u64,
}

impl Kept {
    fn of(s: &Stored) -> Self {
        let payload = s.payload.as_ref().unwrap_or(&Value::Null);
        Self {
            request_id: s.request_id.clone(),
            text: payload["text"].as_str().unwrap_or_default().to_string(),
            file_ids: payload_files(payload),
            at: s.updated_at,
        }
    }
}

/// How a chat message stopped waiting (`waiting_gone`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// Its text was written to the agent.
    Given,
    Cancelled,
    /// Any other end; its receipt says why.
    NotSent,
}

impl Gone {
    pub fn as_str(self) -> &'static str {
        match self {
            Gone::Given => "given",
            Gone::Cancelled => "cancelled",
            Gone::NotSent => "not_sent",
        }
    }
}

/// What [`SessionHost::cancel`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cancel {
    /// `cancel_result`'s outcome.
    Now(&'static str),
    /// It is being written: [`SessionHost::cancel_outcome`] says, after that.
    AfterTheWrite,
    /// It is another's.
    Forbidden,
}

/// UUID v4 ids for host messages, controller sessions and streams.
pub fn random_ids() -> IdSource {
    Box::new(|| uuid::Uuid::new_v4().to_string())
}

pub struct SessionHost<J: Journal> {
    ctx: HostContext,
    config: HostConfig,
    journal: J,
    ids: IdSource,
    now: u64,
    /// Own counters exhausted: stop admitting (§1).
    halted: bool,
    sessions: BTreeMap<String, Session>,
    /// Removed session ids → removal time.
    tombstones: HashMap<String, u64>,
    /// session_id → when it closed or was removed (receipt retention).
    ended: HashMap<String, u64>,
    attachments: BTreeMap<String, Attachment>,
    receipts: BTreeMap<String, Entry>,
    /// session_id → its request ids (the receipts index, kept with
    /// `receipts`): per-session scans don't walk every receipt.
    by_session: HashMap<String, BTreeSet<String>>,
    lease_floors: HashMap<String, u64>,
    /// approval_id → open approvals (pending, or handed off and awaiting the
    /// agent's report). Not persisted: a restart releases them.
    approvals: BTreeMap<String, Approval>,
    approvals_opened: u64,
    /// session_id → (process_gen, its active Atem session rules), as the
    /// runtime reported them (r7.2). Not persisted: the workers report
    /// them again.
    rules: BTreeMap<String, (String, Vec<AlwaysRule>)>,
    /// session_id → the id of the group it belongs to, as the runtime
    /// told it (`registry_rescope`; designs/groups.md §4): what a
    /// `groups` scope is compared with (§7), here and by r9's filter. No
    /// entry: it belongs to none, so it is in no such scope. Kept past a
    /// removal until the runtime forgets it (`forget_group`), so the
    /// removal reaches whoever saw the session.
    session_groups: HashMap<String, String>,
    /// session_id → file_id → the principal that uploaded it: the files its
    /// prompts may name, as the runtime tells them (`file_ready`).
    files: HashMap<String, HashMap<String, String>>,
    /// Admission order of the next new request.
    next_order: u64,
    /// principal → its control state (r8 §H).
    principals: BTreeMap<String, PrincipalState>,
    /// Principals the runtime still names outside this journal (launches
    /// waiting for their workspace or sign-in): their control states are
    /// never forgotten (`prune_principals`), so a fence stays visible to
    /// them.
    kept: HashSet<String>,
    /// A journal write failed in this run (r8 §I): no more writes, no
    /// welcome, no dispatch, no remote byte, until the restart.
    journal_halted: bool,
    /// The previous run ended with a clean close naming its epoch.
    previous_clean: bool,
    /// The start's resolution of recovered work ran (`recover`).
    resolved: bool,
    /// Why remote sessions are disabled: the start's resolution couldn't be
    /// persisted (r8 §H, §I.3).
    start_error: Option<String>,
    /// When this run started (monotonic ms): the 60 s confirmation window.
    started_at: u64,
    /// Recovered accepted work waiting for its principal's confirmation.
    waiting: BTreeSet<String>,
    /// The own devices that the pinned device list gives `control` now
    /// (`set_members`); none while it can't be read.
    members: Option<HashSet<String>>,
    /// A remote principal → its authority, as its newest attachment was
    /// admitted: what it may still have done while it is away
    /// (`control_gate`). Kept while it is known here (`remote_principals`).
    rights: HashMap<String, Authority>,
    /// The sessions whose group can't be told yet (`group_untold`).
    untold: HashSet<String>,
    /// How the request being refused is answered beyond its code.
    refused: Refused,
    out: Vec<Effect>,
    /// The provenance of the `host-work` submit being admitted
    /// (`submit_host_work`, session-v1 R9.14 item 2), recorded with its
    /// `accepted`; `None` for every other request.
    admitting: Option<Provenance>,
    /// The door of the `!` command being admitted (`receive_command`).
    door: Option<Door>,
    /// Host-work's start check (R9.14 item 3); none: every `host-work`
    /// request is withdrawn at its start (fail closed).
    start_check: Option<Box<dyn StartCheck>>,
    /// The refusal list as this run wrote it for withdrawals of requests
    /// not in the journal (R9.14 item 4), by request id: a submit consults
    /// it before the dedup. (A failed admission write's entry needs no
    /// consulting: the journal halted, so every later submit is `busy`.)
    listed: HashMap<String, Refusal>,
    /// Requests host-work withdrew before they were journaled while the
    /// refusal list was full (`Withdrawal::ListFull`): a submit of one in
    /// this run is `busy`, never admitted.
    unlisted: HashSet<String>,
    /// Fixtures (`hold_dispatch`; debug builds only, the real runtime's
    /// fixture hook): accepted work stays queued.
    #[cfg(any(test, debug_assertions))]
    dispatch_held: bool,
}

type Checked<T = ()> = Result<T, ErrorCode>;

impl<J: Journal> SessionHost<J> {
    /// A host over `journal`, reloading what it holds (apply the crash rules
    /// with `recover` once the surviving sessions are registered). The
    /// previous run's clean-close record is discarded (as after a run that
    /// didn't end cleanly); a runtime start uses `open`.
    #[cfg(test)]
    pub fn new(
        ctx: HostContext,
        config: HostConfig,
        journal: J,
        ids: IdSource,
    ) -> Result<Self, JournalError> {
        Self::open(ctx, config, journal, ids, None)
    }

    /// A host over `journal` at a runtime start. `previous_epoch` is the
    /// runtime epoch of the previous run (read before this run's epoch was
    /// taken): that run ended cleanly only when the journal's clean-close
    /// record names it. The record is removed either way.
    pub fn open(
        ctx: HostContext,
        config: HostConfig,
        mut journal: J,
        ids: IdSource,
        previous_epoch: Option<u64>,
    ) -> Result<Self, JournalError> {
        let found = journal.take_clean_close();
        let previous_clean = found.is_some() && found == previous_epoch;
        let mut host = Self {
            ctx,
            config,
            journal,
            ids,
            now: 0,
            halted: false,
            sessions: BTreeMap::new(),
            tombstones: HashMap::new(),
            ended: HashMap::new(),
            attachments: BTreeMap::new(),
            receipts: BTreeMap::new(),
            by_session: HashMap::new(),
            lease_floors: HashMap::new(),
            approvals: BTreeMap::new(),
            approvals_opened: 0,
            rules: BTreeMap::new(),
            session_groups: HashMap::new(),
            files: HashMap::new(),
            next_order: 0,
            principals: BTreeMap::new(),
            kept: HashSet::new(),
            journal_halted: false,
            previous_clean,
            resolved: false,
            start_error: None,
            started_at: 0,
            waiting: BTreeSet::new(),
            members: None,
            rights: HashMap::new(),
            untold: HashSet::new(),
            refused: Refused::default(),
            out: Vec::new(),
            admitting: None,
            door: None,
            start_check: None,
            listed: HashMap::new(),
            unlisted: HashSet::new(),
            #[cfg(any(test, debug_assertions))]
            dispatch_held: false,
        };
        host.reload()?;
        Ok(host)
    }

    /// The journal halted after a failed write (r8 §I): until the restart.
    pub fn journal_halted(&self) -> bool {
        self.journal_halted
    }

    /// Whether the previous run ended with a clean close naming its epoch.
    #[cfg(test)]
    pub fn previous_run_clean(&self) -> bool {
        self.previous_clean
    }

    /// Why remote sessions are disabled since the start, if they are: the
    /// resolution of recovered work couldn't be persisted.
    pub fn start_error(&self) -> Option<&str> {
        self.start_error.as_deref()
    }

    /// At an orderly stop, after admission stopped: writes the clean-close
    /// record naming this run's epoch, only if the journal is healthy (no
    /// failed write in this run, the start's resolution persisted). True
    /// when it was written.
    ///
    /// A run stopped before its recovery (a stop while its workers are
    /// adopted) resolves its start first (r8 §I): what an unclean run left
    /// queued is rejected as the start rules say before this run vouches,
    /// so the next start never judges it as after a clean close, and work a
    /// clean run left waiting keeps waiting. Its effects go nowhere: no
    /// principal can be confirmed before the resolution (a connect runs
    /// it first).
    pub fn close_cleanly(&mut self) -> bool {
        self.resolve_once();
        if self.journal_halted || self.start_error.is_some() {
            return false;
        }
        self.journal
            .write_clean_close(self.ctx.runtime_epoch)
            .is_ok()
    }

    /// Appends `record`; any failure halts the journal (r8 §I).
    fn append(&mut self, record: Record) -> bool {
        if self.journal_halted {
            return false;
        }
        if let Record::Control { principal, .. } = &record {
            self.prune_principals(principal);
        }
        if self.journal.append(record).is_ok() {
            return true;
        }
        self.halt_journal();
        false
    }

    /// A journal write failed: nothing more is written, welcomed or
    /// dispatched in this run. Every session's input epoch moves on, so
    /// remote bytes already queued are dropped at the write boundary (which
    /// also checks the halt).
    fn halt_journal(&mut self) {
        if self.journal_halted {
            return;
        }
        self.journal_halted = true;
        for s in self.sessions.values_mut() {
            s.input_epoch += 1;
        }
    }

    /// r9 (§R9.6): each browser grant is its own principal
    /// (`browser:<grant_id>`), so their control states would grow the
    /// `principals` file without bound. Before each control write, the
    /// browser principals that can no longer matter are forgotten (in
    /// memory and in what the journal writes next, this write): no live
    /// attachment, no lease, no request `accepted` or `executing`. A
    /// `control_gen` exists to order such work against a fence (§H); with
    /// none left, nothing is ever compared with it. A browser is never
    /// admitted on the strength of a control state: a revoked grant is
    /// refused from the revoked-grants journal, an issuer without
    /// `control` at admission, an expired grant by its expiry. If the same
    /// grant connects again it starts a new control state, which no earlier
    /// work can use. Members and Astation principals are bounded by the
    /// device list and the pairing and are kept, and so is every principal
    /// the runtime keeps (`keep_principals`): a launch that waits compares
    /// its sender's control generation with the one it was accepted under.
    fn prune_principals(&mut self, writing: &str) {
        if !self
            .principals
            .keys()
            .any(|p| p.starts_with(BROWSER_PRINCIPAL) && p != writing)
        {
            return;
        }
        let mut live: HashSet<&str> = self
            .attachments
            .values()
            .map(|a| a.principal.as_str())
            .collect();
        live.extend(
            self.sessions
                .values()
                .filter_map(|s| s.lease.as_ref().map(|l| l.principal.as_str())),
        );
        live.extend(
            self.receipts
                .values()
                .filter(|e| !journal::is_final(e.stored.state))
                .map(|e| e.stored.principal.as_str()),
        );
        live.extend(self.kept.iter().map(String::as_str));
        let gone: Vec<String> = self
            .principals
            .keys()
            .filter(|p| {
                p.starts_with(BROWSER_PRINCIPAL)
                    && p.as_str() != writing
                    && !live.contains(p.as_str())
            })
            .cloned()
            .collect();
        if gone.is_empty() {
            return;
        }
        for p in &gone {
            self.principals.remove(p);
        }
        self.journal.forget_principals(&gone);
    }

    /// The principal's control state (a principal the journal doesn't
    /// know holds no `control` yet, at generation 1).
    fn principal(&self, principal: &str) -> PrincipalState {
        self.principals
            .get(principal)
            .copied()
            .unwrap_or(PrincipalState {
                control: false,
                control_gen: 1,
                confirmed: false,
                fence_seq: 0,
            })
    }

    pub fn context(&self) -> &HostContext {
        &self.ctx
    }

    pub fn binding_for_work(&self, attachment: &str, target: &Target) -> Option<(Binding, String)> {
        let a = self.attachments.get(attachment)?;
        let session = self.sessions.get(&target.session_id)?;
        if !self.same_host(target)
            || session.spec.process_gen != target.process_gen
            || !a.can(Permission::Control)
        {
            return None;
        }
        Some((
            Binding {
                target: target.clone(),
                attachment_gen: attachment.to_owned(),
                lease_epoch: session.lease.as_ref().map(|_| session.lease_epoch),
            },
            a.controller_session.clone()?,
        ))
    }

    #[cfg(test)]
    pub fn journal(&self) -> &J {
        &self.journal
    }

    #[cfg(test)]
    pub fn journal_mut(&mut self) -> &mut J {
        &mut self.journal
    }

    /// The durable lease-epoch floor of `session_id` (0 when none was reserved).
    pub fn lease_floor(&self, session_id: &str) -> u64 {
        self.lease_floors.get(session_id).copied().unwrap_or(0)
    }

    #[cfg(test)]
    pub fn now(&self) -> u64 {
        self.now
    }

    fn take(&mut self) -> Vec<Effect> {
        std::mem::take(&mut self.out)
    }

    /// The session host's wall clock (ms): an offset plus its monotonic
    /// clock (r8 receipts and descriptors, `welcome.server_time`).
    #[cfg(test)]
    pub fn wall_ms(&self) -> u64 {
        self.wall()
    }

    /// Sets the wall clock's offset (`wall - monotonic`). The runtime
    /// recomputes it from the host clock every pass: the monotonic clock
    /// stands still while the machine sleeps, so an offset fixed at the
    /// start would leave every displayed time behind by the time slept.
    pub fn set_wall_offset(&mut self, offset_ms: u64) {
        self.config.wall_offset_ms = offset_ms;
    }

    fn wall(&self) -> u64 {
        self.config
            .wall_offset_ms
            .saturating_add(self.now)
            .min(MAX_SAFE_INTEGER)
    }

    fn new_id(&mut self) -> String {
        (self.ids)()
    }

    // ── Runtime inputs ──

    /// Registers a new agent session. An id is never reused: not while live
    /// or tombstoned, not while receipts name it, and not once lease epochs
    /// were reserved for it.
    pub fn add_session(&mut self, spec: SessionSpec) -> Result<Vec<Effect>, String> {
        let sid = &spec.session_id;
        let known = self.lease_floors.contains_key(sid) || self.by_session.contains_key(sid);
        if known {
            return Err("session_id already used".into());
        }
        self.register(spec)
    }

    /// Re-registers a worker that survived a host restart (before
    /// `recover`): its receipts and lease floor carry over.
    pub fn restore_session(&mut self, spec: SessionSpec) -> Result<Vec<Effect>, String> {
        self.register(spec)
    }

    fn register(&mut self, spec: SessionSpec) -> Result<Vec<Effect>, String> {
        if !wire::is_session_id(&spec.session_id) || !wire::is_uuid_v4(&spec.process_gen) {
            return Err("invalid session_id or process_gen".into());
        }
        let sid = &spec.session_id;
        if self.sessions.contains_key(sid) || self.tombstones.contains_key(sid) {
            return Err("session_id already used".into());
        }
        let floor = self
            .lease_floors
            .get(&spec.session_id)
            .copied()
            .unwrap_or(0);
        let sid = spec.session_id.clone();
        let wall = self.wall();
        // What waited when the last run ended waits on.
        let kept = self.kept_receipts(&sid);
        self.sessions.insert(
            sid.clone(),
            Session {
                spec,
                state: SessionState::Running,
                activity: Activity::Unknown,
                activity_since: wall,
                created_at: wall,
                exit_status: None,
                lease: None,
                lease_epoch: floor,
                epochs_reserved: floor,
                input_epoch: 0,
                queued: VecDeque::new(),
                kept,
                reason: None,
            },
        );
        self.registry_changed(&sid);
        Ok(self.take())
    }

    /// A new authenticated attachment. Any earlier attachment of the same
    /// client is fenced first (closed; anything still arriving on it is
    /// refused). It holds no lease, and nothing it sends is a request until
    /// `welcome_r9` welcomed it.
    ///
    /// The link's permissions are what its principal holds now (r8 §H): a
    /// principal that loses `control` is fenced first (`revoke_control`),
    /// one that regains it keeps its raised `control_gen`.
    pub fn connect(&mut self, a: Attach) -> Result<Vec<Effect>, String> {
        if !wire::is_uuid_v4(&a.attachment_gen) || self.attachments.contains_key(&a.attachment_gen)
        {
            return Err("attachment_gen must be a new UUID v4".into());
        }
        if !wire::is_opaque_id(&a.principal) {
            return Err("principal must be an opaque id".into());
        }
        let has_control = a.permissions.contains(&Permission::Control);
        if is_host_work(&a.principal) && !has_control {
            // R9.14 item 1: it never loses `control`.
            return Err("the host-work principal holds control".into());
        }
        self.resolve_once();
        self.principal_control(&a.principal, has_control);
        let old: Vec<String> = self
            .attachments
            .iter()
            .filter(|(_, x)| x.client == a.client)
            .map(|(id, _)| id.clone())
            .collect();
        for id in old {
            self.drop_attachment(&id);
            self.out.push(Effect::Close { attachment: id });
        }
        let deadline = self
            .now
            .saturating_add(a.authorization_ms)
            .min(MAX_SAFE_INTEGER);
        self.attachments.insert(
            a.attachment_gen,
            Attachment {
                client: a.client,
                principal: a.principal,
                controller_session: None,
                permissions: a.permissions,
                authorization_deadline: deadline,
                registry_seq: None,
                streams: HashMap::new(),
                scope: None,
            },
        );
        Ok(self.take())
    }

    /// The r9 attachment `att`'s authority, as its channel's admission
    /// resolved it (§R9.6): from now on, only the sessions its scope covers
    /// are announced to it (`sees_session`). Set before it is welcomed.
    pub fn scope_attachment(&mut self, att: &str, authority: Authority) {
        if let Some(a) = self.attachments.get_mut(att) {
            let principal = a.principal.clone();
            a.scope = Some(authority.clone());
            let known: HashSet<String> = self.remote_principals().into_iter().collect();
            self.rights.retain(|p, _| known.contains(p));
            self.rights.insert(principal, authority);
        }
    }

    /// The browser grants one of `issuers` gave that the host still knows,
    /// connected or not (§R9.6 "issuer fenced").
    pub fn issued_by(&self, issuers: &HashSet<&str>) -> Vec<String> {
        let mut known = self.remote_principals();
        known.retain(|p| {
            let issuer = self.rights.get(p).and_then(|a| a.issuer.as_deref());
            issuer.is_some_and(|i| issuers.contains(i))
        });
        known
    }

    /// Whether attachment `att` may see session `sid`: an r9 attachment by
    /// its scope (`Authority::session_in_scope`, on this host, with the
    /// group the session belongs to as the runtime last told it), the
    /// runtime's own every session. False for an attachment it doesn't
    /// have.
    pub fn sees_session(&self, att: &str, sid: &str) -> bool {
        let Some(a) = self.attachments.get(att) else {
            return false;
        };
        a.scope.as_ref().is_none_or(|authority| {
            authority.session_in_scope(&self.ctx.atem_device_id, sid, self.session_group(sid))
        })
    }

    /// The id of the group session `sid` belongs to, as the runtime last
    /// told it (`registry_rescope`); `None` for one that belongs to none
    /// (in no `groups` scope). What r9's filter compares a scope with too.
    pub fn session_group(&self, sid: &str) -> Option<&str> {
        self.session_groups.get(sid).map(String::as_str)
    }

    /// Whether the group of session `sid` can't be told yet (its record or a
    /// group's document isn't read): a message that waits there isn't out of
    /// its sender's scope meanwhile.
    pub fn group_untold(&mut self, sid: &str, untold: bool) {
        if untold {
            self.untold.insert(sid.to_string());
        } else {
            self.untold.remove(sid);
        }
    }

    /// Forgets session `sid`'s group: once its removal went out (the
    /// runtime's pass, after the removal's effects), or for a session the
    /// host never registered. One with receipts keeps it as long as them.
    pub fn forget_group(&mut self, sid: &str) {
        self.untold.remove(sid);
        // Its senders may still ask what became of their requests, by the
        // scope they had it in (`receipt_query`).
        if !self.by_session.contains_key(sid) {
            self.session_groups.remove(sid);
        }
    }

    /// The principal's link authenticated with (`has`) or without `control`.
    fn principal_control(&mut self, principal: &str, has: bool) {
        let st = self.principal(principal);
        if st.control && !has {
            self.revoke_control(principal);
        } else if !st.control && has {
            // A grant keeps the raised generation (a failed write halts the
            // journal: then nothing of it is welcomed or dispatched anyway).
            self.append(Record::Control {
                principal: principal.to_string(),
                control: true,
                control_gen: st.control_gen,
                fence_seq: st.fence_seq,
            });
            self.principals.insert(
                principal.to_string(),
                PrincipalState {
                    control: true,
                    ..st
                },
            );
        }
    }

    /// r8 §H: `principal` lost `control`. In one step: the fence (its raised
    /// `control_gen`) is written durably; its live attachments with
    /// `control` are fenced and every lease held by one of its attachments
    /// (live or gone) is revoked; each of its accepted requests not yet
    /// executing is rejected (`control revoked`), persisted. If a write of
    /// the step fails, the rest happens in memory (the rejections reported
    /// to any live submitter, never persisted) and the journal halts; the
    /// restart rejects the same requests (no clean close). Executing work
    /// isn't cancelled.
    fn revoke_control(&mut self, principal: &str) {
        self.fence(principal, true, 0, false);
    }

    /// The §H fence of `principal`: when `raise`, its raised `control_gen`
    /// (naming membership entry `fence_seq`, 0 for none) is written durably
    /// (in memory only once the journal halted); its live attachments are
    /// fenced (all of them with `all_attachments`, else those with
    /// `control`), every lease held by one of its attachments (live or
    /// gone) is revoked, and each of its accepted requests not yet executing
    /// is rejected (`control revoked`), in memory when a write fails.
    ///
    /// The `host-work` principal is never fenced (session-v1 R9.14 item 1):
    /// its `control_gen` stays 1, and a frozen, faulted or held device list
    /// or a halted journal stops tasks through the start check.
    fn fence(&mut self, principal: &str, raise: bool, fence_seq: u64, all_attachments: bool) {
        if is_host_work(principal) {
            return;
        }
        let st = self.principal(principal);
        let mut durable = true;
        if raise {
            let raised = st.control_gen.saturating_add(1).min(MAX_SAFE_INTEGER);
            let fence_seq = fence_seq.max(st.fence_seq);
            durable = self.append(Record::Control {
                principal: principal.to_string(),
                control: false,
                control_gen: raised,
                fence_seq,
            });
            self.principals.insert(
                principal.to_string(),
                PrincipalState {
                    control: false,
                    control_gen: raised,
                    confirmed: false,
                    fence_seq,
                },
            );
        } else if let Some(p) = self.principals.get_mut(principal) {
            p.control = false;
            p.confirmed = false;
        }
        let fenced: Vec<String> = self
            .attachments
            .iter()
            .filter(|(_, a)| {
                a.principal == principal && (all_attachments || a.can(Permission::Control))
            })
            .map(|(id, _)| id.clone())
            .collect();
        for id in fenced {
            self.drop_attachment(&id);
            self.out.push(Effect::Close { attachment: id });
        }
        let held: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.lease.as_ref().is_some_and(|l| l.principal == principal))
            .map(|(id, _)| id.clone())
            .collect();
        for sid in held {
            self.end_lease(&sid, LeaseChangeReason::Revoked, None);
        }
        let mut queued: Vec<(u64, String)> = self
            .receipts
            .values()
            .filter(|e| e.stored.state == ReceiptState::Accepted && e.stored.principal == principal)
            .map(|e| (e.stored.order, e.stored.request_id.clone()))
            .collect();
        queued.sort();
        for (_, rid) in queued {
            self.waiting.remove(&rid);
            durable = durable
                && self.transition(&rid, ReceiptState::Rejected, Some(DETAIL_CONTROL_REVOKED));
            if !durable {
                self.reject_in_memory(&rid, DETAIL_CONTROL_REVOKED);
            }
        }
    }

    // ── r9 membership fences (§R9.3, §R9.4) ──

    /// The newest membership entry that fenced `principal` (0: none).
    #[cfg(test)]
    pub fn fence_seq(&self, principal: &str) -> u64 {
        self.principal(principal).fence_seq
    }

    /// The durable `control_gen` of `principal` (1 for one never seen).
    pub fn control_gen(&self, principal: &str) -> u64 {
        self.principal(principal).control_gen
    }

    /// Whether `principal`'s durable control state still grants `control`
    /// (welcomed with it, and no fence since).
    pub fn grants_control(&self, principal: &str) -> bool {
        self.principal(principal).control
    }

    /// The principals the runtime names outside this journal, in
    /// place of the previous set: their control states are kept.
    pub fn keep_principals(&mut self, principals: HashSet<String>) {
        self.kept = principals;
    }

    /// One more principal the runtime names (`keep_principals`).
    pub fn keep_principal(&mut self, principal: &str) {
        self.kept.insert(principal.to_string());
    }

    /// r9 §R9.3 step 4: membership entry `seq` (a removal, `set_roles`,
    /// `remove_host` of this host, an expiry shortening; 0 for a freeze,
    /// which names no entry, and for a service a control record revoked,
    /// delegated host-work design I.5.5 step 2) fences `principal` through §H: the
    /// `control_revoked` fence (its raised `control_gen`, naming `seq`) is
    /// written, every attachment of the principal is fenced (view ones too),
    /// its leases revoked and its accepted work not yet executing rejected
    /// (`control revoked`). Idempotent per entry: a principal already fenced
    /// by `seq` (or a later entry) isn't raised again, its live attachments
    /// are still fenced. Before the start's resolution (`recover`) only the
    /// fence is written: recovered work is then resolved by §H's start rules
    /// (no clean close → `authorization history unknown`, an older
    /// `control_gen` → `control revoked`). A failed write follows §H "A
    /// failed revocation write" (in memory, the journal halts).
    ///
    /// The `host-work` principal is no remote principal and is never fenced
    /// (session-v1 R9.14 item 1): nothing happens.
    pub fn fence_principal(&mut self, principal: &str, seq: u64) -> Vec<Effect> {
        if is_host_work(principal) {
            return self.take();
        }
        let raise = seq == 0 || self.principal(principal).fence_seq < seq;
        if !self.resolved {
            if raise {
                let st = self.principal(principal);
                let raised = st.control_gen.saturating_add(1).min(MAX_SAFE_INTEGER);
                let fence_seq = seq.max(st.fence_seq);
                self.append(Record::Control {
                    principal: principal.to_string(),
                    control: false,
                    control_gen: raised,
                    fence_seq,
                });
                self.principals.insert(
                    principal.to_string(),
                    PrincipalState {
                        control: false,
                        control_gen: raised,
                        confirmed: false,
                        fence_seq,
                    },
                );
            }
            return self.take();
        }
        self.fence(principal, raise, seq, true);
        self.take()
    }

    /// Every principal the host knows to be remote: attachments, lease
    /// holders, accepted work and principals holding `control` (§R9.3
    /// "every remote principal"). Never the host-local `host-work`
    /// principal (session-v1 R9.14 item 1).
    pub fn remote_principals(&self) -> Vec<String> {
        let mut all: BTreeSet<String> = self
            .attachments
            .values()
            .map(|a| a.principal.clone())
            .collect();
        for s in self.sessions.values() {
            if let Some(lease) = &s.lease {
                all.insert(lease.principal.clone());
            }
        }
        for e in self.receipts.values() {
            if e.stored.state == ReceiptState::Accepted {
                all.insert(e.stored.principal.clone());
            }
        }
        for (p, st) in &self.principals {
            if st.control {
                all.insert(p.clone());
            }
        }
        all.remove(wire::HOST_WORK_PRINCIPAL);
        all.into_iter().collect()
    }

    /// r9 §R9.3 "A failed write": a device-list write failed, so the durable
    /// state is uncertain. In the same step, in memory: each of
    /// `principals` (every remote principal when `None`: Atem can't tell
    /// which) has its attachments fenced, its leases revoked (the input
    /// epoch rises, so queued raw bytes are dropped at the write boundary)
    /// and its accepted work not yet executing rejected (`control
    /// revoked`); then the journal halts (§I) until the restart, which
    /// replays the carriage record and the fences. The `host-work`
    /// principal, named or not, is never fenced (R9.14 item 1): the halt
    /// stops its tasks through the start check.
    pub fn membership_fault(&mut self, principals: Option<&[String]>) -> Vec<Effect> {
        self.resolve_once();
        self.halt_journal();
        let list = match principals {
            Some(list) => list.to_vec(),
            None => self.remote_principals(),
        };
        for p in list {
            self.fence(&p, true, 0, true);
        }
        self.take()
    }

    /// A rejection the journal couldn't take (it halted): the request is
    /// `rejected` in memory and its live submitter is told; the restart
    /// rejects it durably (r8 §H, "A failed revocation write").
    fn reject_in_memory(&mut self, rid: &str, detail: &str) {
        let wall = self.wall();
        let Some(e) = self.receipts.get_mut(rid) else {
            return;
        };
        if e.stored.state != ReceiptState::Accepted {
            return;
        }
        e.stored.state = ReceiptState::Rejected;
        e.stored.detail = Some(detail.to_string());
        e.stored.payload = None;
        e.stored.updated_at = wall;
        let reply = match e.chat.clone() {
            Some(conversation_id) => Reply::Chat { conversation_id },
            None => Reply::Session(None),
        };
        let sid = e.stored.target.session_id.clone();
        if let Some(att) = e.submitted_by.clone() {
            self.report_state(&att, reply, rid);
        }
        self.let_go(&sid, rid, Gone::NotSent);
    }

    /// The transport closed. A held lease is not released: it expires.
    pub fn disconnect(&mut self, attachment: &str) -> Vec<Effect> {
        self.drop_attachment(attachment);
        self.take()
    }

    /// Fences or forgets an attachment. A lease it holds is not released (it
    /// expires), but its queued remote bytes are dropped at the write boundary.
    fn drop_attachment(&mut self, id: &str) {
        for s in self.sessions.values_mut() {
            if s.lease.as_ref().is_some_and(|l| l.attachment == id) {
                s.input_epoch += 1;
            }
        }
        if let Some(a) = self.attachments.remove(id) {
            for (session_id, stream_id) in a.streams {
                self.out.push(Effect::StreamClosed {
                    attachment: id.to_string(),
                    session_id,
                    stream_id,
                });
            }
        }
        for e in self.receipts.values_mut() {
            if e.submitted_by.as_deref() == Some(id) {
                e.submitted_by = None;
            }
        }
    }

    /// The monotonic clock moved to `now`: leases expire (`now >= deadline`),
    /// observation windows close, pending durable writes are retried and
    /// tombstones/receipts past retention are dropped.
    pub fn advance(&mut self, now: u64) -> Vec<Effect> {
        self.tick(now);
        self.take()
    }

    fn tick(&mut self, now: u64) {
        self.now = self.now.max(now);
        let now = self.now;
        let expired: Vec<String> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.lease.as_ref().is_some_and(|l| now >= l.deadline))
            .map(|(id, _)| id.clone())
            .collect();
        for sid in expired {
            self.end_lease(&sid, LeaseChangeReason::Expired, None);
        }
        if !self.waiting.is_empty() && now >= self.started_at.saturating_add(CONFIRM_MS) {
            // r8 §H: recovered work whose principal wasn't confirmed in time.
            for rid in std::mem::take(&mut self.waiting) {
                self.finish(
                    &rid,
                    ReceiptState::Rejected,
                    Some(DETAIL_CONTROL_NOT_CONFIRMED),
                );
            }
        }
        let unobserved: Vec<(String, ReceiptKind)> = self
            .receipts
            .values()
            .filter(|e| e.stored.state == ReceiptState::Executing)
            .filter(|e| e.observe_deadline.is_some_and(|d| now >= d))
            .map(|e| (e.stored.request_id.clone(), e.stored.kind))
            .collect();
        let unconfirmed: Vec<(String, String)> = self
            .approvals
            .iter()
            .filter(|(_, a)| a.handoff_deadline.is_some_and(|d| now >= d))
            .filter_map(|(id, a)| Some((id.clone(), a.handed_off.clone()?)))
            .collect();
        for (approval_id, rid) in unconfirmed {
            self.approvals.remove(&approval_id);
            self.finish(
                &rid,
                ReceiptState::OutcomeUnknown,
                Some(DETAIL_APPROVAL_UNCONFIRMED),
            );
        }
        for (rid, kind) in unobserved {
            let detail = match kind {
                ReceiptKind::Stop => DETAIL_STILL_RUNNING,
                _ => DETAIL_NO_INTERRUPT,
            };
            self.finish(&rid, ReceiptState::OutcomeUnknown, Some(detail));
        }
        for sid in self.sessions_keeping() {
            self.give_kept(&sid);
        }
        self.tombstones
            .retain(|_, t| now < t.saturating_add(TOMBSTONE_MS));
        let past: Vec<String> = self
            .ended
            .iter()
            .filter(|(_, t)| now >= t.saturating_add(RECEIPT_RETENTION_MS))
            .map(|(sid, _)| sid.clone())
            .collect();
        for sid in past {
            self.evict_receipts(&sid);
        }
    }

    fn evict_receipts(&mut self, sid: &str) {
        for rid in self.receipt_ids(sid) {
            let record = Record::Evicted {
                request_id: rid.clone(),
            };
            if !self.append(record) {
                return; // the journal halted
            }
            self.receipts.remove(&rid);
            self.unindex(sid, &rid);
        }
        self.ended.remove(sid);
        self.session_groups.remove(sid);
    }

    fn index(&mut self, sid: &str, rid: &str) {
        self.by_session
            .entry(sid.to_string())
            .or_default()
            .insert(rid.to_string());
    }

    fn unindex(&mut self, sid: &str, rid: &str) {
        if let Some(ids) = self.by_session.get_mut(sid) {
            ids.remove(rid);
            if ids.is_empty() {
                self.by_session.remove(sid);
            }
        }
    }

    /// `sid`'s request ids, in request-id order (as `receipts` iterates).
    fn receipt_ids(&self, sid: &str) -> Vec<String> {
        self.by_session
            .get(sid)
            .map(|ids| ids.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// `sid`'s receipts, in request-id order.
    fn receipts_of<'a>(&'a self, sid: &str) -> impl Iterator<Item = &'a Entry> + 'a {
        self.by_session
            .get(sid)
            .into_iter()
            .flatten()
            .filter_map(|rid| self.receipts.get(rid))
    }

    /// Local terminal input on the host: it bumps the input epoch and revokes
    /// any remote lease before the bytes are written (§5 local input wins).
    pub fn local_input(&mut self, session_id: &str, bytes: Vec<u8>) -> Vec<Effect> {
        let Some(s) = self.sessions.get_mut(session_id) else {
            return Vec::new();
        };
        s.input_epoch += 1;
        self.end_lease(session_id, LeaseChangeReason::LocalInput, None);
        self.out.push(Effect::PtyWrite {
            session_id: session_id.to_string(),
            bytes,
            origin: Origin::Local,
        });
        self.take()
    }

    /// Interrupts the turn of host-work's attempt `request_id` on
    /// `session_id` with the host's own authority (session-v1 R9.14 item 5,
    /// design I.5.7), as local input does (§5) and in this order: the whole
    /// turn check (`host_interrupt_blocked`; refused, nothing is done),
    /// then the input epoch and the revocation of a lease another
    /// controller holds (`revoked`, never `local_input`: attachments see a
    /// revocation; the host-work principal's own lease stays), then the
    /// write (`Effect::HostInterrupt`, last). No submission: no receipt,
    /// nothing journaled, nothing on the refusal list; the attempt's own
    /// prompt receipt completes with its turn (`interrupted`, §6).
    ///
    /// `running` is the chat's half of the check, which only the runtime
    /// knows: the request whose turn the session's chat shows running under
    /// today's Esc rule (chat, `working` or `waiting`), `None` without one.
    /// It takes no `now`: a lease past its deadline that no `advance` ended
    /// yet is ended `revoked`, not `expired` (for at most one pass), so
    /// callers run it after the pass's `advance`.
    pub fn host_interrupt(
        &mut self,
        session_id: &str,
        request_id: &str,
        running: Option<&str>,
    ) -> HostInterrupt {
        if let Some(blocked) = self.host_interrupt_blocked(session_id, request_id, running) {
            return blocked;
        }
        if let Some(s) = self.sessions.get_mut(session_id) {
            s.input_epoch += 1;
        }
        self.revoke_other_lease(session_id);
        self.out.push(Effect::HostInterrupt {
            session_id: session_id.to_string(),
            request_id: request_id.to_string(),
        });
        HostInterrupt::Written(self.take())
    }

    /// Item 5's later passes while an intent is pending, once its interrupt
    /// was delivered: the same turn check (`running` as `host_interrupt`
    /// takes it), then only the revocation of a lease another controller
    /// holds (so a takeover during the turn can't defeat the owner's
    /// choice); nothing written. `Revoked`, empty when nobody else holds
    /// the lease.
    pub fn host_interrupt_revoke_lease(
        &mut self,
        session_id: &str,
        request_id: &str,
        running: Option<&str>,
    ) -> HostInterrupt {
        if let Some(blocked) = self.host_interrupt_blocked(session_id, request_id, running) {
            return blocked;
        }
        self.revoke_other_lease(session_id);
        HostInterrupt::Revoked(self.take())
    }

    /// Item 5's turn check: why `host_interrupt` (or
    /// `host_interrupt_revoke_lease`) would do nothing now, if it would. A
    /// halted journal first; then the attempt must be the `host-work`
    /// principal's prompt on that session, `executing` in its running
    /// process (the receipt is `executing` from the paste on, so this alone
    /// doesn't make its turn the current one); then the chat must show its
    /// turn running (`running`).
    fn host_interrupt_blocked(
        &self,
        session_id: &str,
        request_id: &str,
        running: Option<&str>,
    ) -> Option<HostInterrupt> {
        if self.journal_halted {
            return Some(HostInterrupt::Halted);
        }
        let Some(e) = self.receipts.get(request_id) else {
            return Some(HostInterrupt::NotExecuting);
        };
        let s = &e.stored;
        if !is_host_work(&s.principal)
            || s.kind != ReceiptKind::Prompt
            || s.target.session_id != session_id
        {
            return Some(HostInterrupt::NotCurrentTurn);
        }
        if s.state != ReceiptState::Executing {
            return Some(HostInterrupt::NotExecuting);
        }
        let runs = self.sessions.get(session_id).is_some_and(|x| {
            x.state == SessionState::Running && x.spec.process_gen == s.target.process_gen
        });
        (!runs || running != Some(request_id)).then_some(HostInterrupt::NotCurrentTurn)
    }

    /// Ends a lease of `session_id` held by anyone but the `host-work`
    /// principal, reason `revoked` (its end moves the input epoch first, so
    /// the holder's queued bytes are dropped at the write boundary).
    fn revoke_other_lease(&mut self, session_id: &str) {
        let other = self
            .sessions
            .get(session_id)
            .and_then(|s| s.lease.as_ref())
            .is_some_and(|l| !is_host_work(&l.principal));
        if other {
            self.end_lease(session_id, LeaseChangeReason::Revoked, None);
        }
    }

    /// Called by the PTY writer right before writing a queued remote chunk,
    /// with the monotonic time of the write: the chunk's input epoch must
    /// still be current and its lease unexpired (`now >= deadline` is
    /// expired, whether or not `advance` ran).
    /// Nothing passes after a journal halt (r8 §H).
    pub fn admit_write(&self, session_id: &str, input_epoch: u64, now: u64) -> bool {
        !self.journal_halted
            && self.sessions.get(session_id).is_some_and(|s| {
                s.input_epoch == input_epoch && s.lease.as_ref().is_some_and(|l| now < l.deadline)
            })
    }

    /// The outcome of a `Dispatch` or `Reconcile`.
    pub fn dispatch_report(&mut self, request_id: &str, report: DispatchReport) -> Vec<Effect> {
        let Some(e) = self.receipts.get(request_id) else {
            return Vec::new();
        };
        if e.stored.state != ReceiptState::Executing {
            return Vec::new();
        }
        let kind = e.stored.kind;
        let mut result = None;
        let (state, detail) = match report {
            DispatchReport::Completed {
                detail,
                turn_id,
                user_message_id,
            } => {
                let detail = detail.map(|d| bounded_detail(&d));
                // r8 §D: a prompt's turn, journaled with its outcome.
                let outcome = matches!(
                    detail.as_deref(),
                    Some(DETAIL_TURN_DONE | DETAIL_TURN_INTERRUPTED)
                );
                result = match (&turn_id, user_message_id) {
                    (Some(t), Some(u))
                        if kind == ReceiptKind::Prompt
                            && outcome
                            && wire::is_opaque_id(t)
                            && wire::is_opaque_id(&u) =>
                    {
                        Some(TurnIds {
                            turn_id: t.clone(),
                            user_message_id: u,
                        })
                    }
                    _ => None,
                };
                if let Some(e) = self.receipts.get_mut(request_id) {
                    e.turn_id = turn_id;
                }
                (ReceiptState::Completed, detail)
            }
            DispatchReport::FailedNoEffect => (
                ReceiptState::Rejected,
                Some(
                    match kind {
                        // A `model` switch types its keys as a prompt pastes.
                        ReceiptKind::Prompt | ReceiptKind::Model => DETAIL_NO_TERMINAL_WRITE,
                        ReceiptKind::Approval => DETAIL_DECISION_NOT_DELIVERED,
                        ReceiptKind::ApprovalRuleRevoke => DETAIL_RULE_NOT_REVOKED,
                        ReceiptKind::Interrupt => DETAIL_INTERRUPT_NOT_SENT,
                        ReceiptKind::Stop => DETAIL_STOP_FAILED,
                    }
                    .to_string(),
                ),
            ),
            DispatchReport::Refused { detail } => {
                (ReceiptState::Rejected, Some(bounded_detail(&detail)))
            }
            DispatchReport::FailedAfterPossibleEffect => (
                ReceiptState::OutcomeUnknown,
                Some(
                    match kind {
                        ReceiptKind::Prompt | ReceiptKind::Model => DETAIL_WRITE_INTERRUPTED,
                        ReceiptKind::Approval => DETAIL_APPROVAL_UNCONFIRMED,
                        ReceiptKind::ApprovalRuleRevoke => DETAIL_UNRECONCILED,
                        ReceiptKind::Interrupt => DETAIL_NO_INTERRUPT,
                        ReceiptKind::Stop => DETAIL_STILL_RUNNING,
                    }
                    .to_string(),
                ),
            ),
            DispatchReport::Unknown => (
                ReceiptState::OutcomeUnknown,
                Some(DETAIL_UNRECONCILED.to_string()),
            ),
            DispatchReport::AgentExited => (
                ReceiptState::OutcomeUnknown,
                Some(DETAIL_AGENT_EXITED.to_string()),
            ),
        };
        let no_effect = state == ReceiptState::Rejected;
        self.transition_with(request_id, state, detail.as_deref(), result);
        if kind == ReceiptKind::Approval {
            let ids: Vec<String> = self
                .approvals
                .iter()
                .filter(|(_, a)| a.handed_off.as_deref() == Some(request_id))
                .map(|(id, _)| id.clone())
                .collect();
            for approval_id in ids {
                let a = self.approvals.remove(&approval_id).unwrap();
                if no_effect {
                    // The decision never reached the prompt: stop its wait.
                    self.out.push(Effect::ApprovalReleased {
                        session_id: a.request.session_id,
                        approval_id,
                    });
                }
            }
        }
        self.take()
    }

    /// The agent process ended: its lease ends, a `stop` completes, other
    /// executing work is `outcome_unknown` ("agent exited") and accepted work
    /// is rejected.
    pub fn process_exited(&mut self, session_id: &str, exit_status: Option<String>) -> Vec<Effect> {
        self.process_ended(session_id, SessionState::Exited, exit_status)
    }

    /// The agent process can no longer be reached: its worker went away
    /// without an exit (`Interrupted`) or can't be trusted
    /// (`RecoveryRequired`). As `process_exited`, with that state.
    pub fn process_lost(
        &mut self,
        session_id: &str,
        state: SessionState,
        status: Option<String>,
    ) -> Vec<Effect> {
        match state {
            SessionState::Interrupted | SessionState::RecoveryRequired => {
                self.process_ended(session_id, state, status)
            }
            _ => Vec::new(),
        }
    }

    fn process_ended(
        &mut self,
        session_id: &str,
        state: SessionState,
        exit_status: Option<String>,
    ) -> Vec<Effect> {
        let wall = self.wall();
        let Some(s) = self.sessions.get_mut(session_id) else {
            return Vec::new();
        };
        if s.state != SessionState::Running {
            return Vec::new();
        }
        s.state = state;
        s.activity = Activity::Unknown;
        s.exit_status = exit_status;
        s.activity_since = wall;
        self.close_pending(session_id, ApprovalCloseReason::ProcessEnded);
        self.clear_rules(session_id);
        self.end_lease(session_id, LeaseChangeReason::ProcessEnded, None);
        self.process_gone(session_id);
        self.registry_changed(session_id);
        self.take()
    }

    /// The session's agent process is gone: a `stop` completes, other
    /// executing work is `outcome_unknown` ("agent exited"), accepted work is
    /// rejected.
    fn process_gone(&mut self, session_id: &str) {
        let process_gen = self.sessions[session_id].spec.process_gen.clone();
        let work: Vec<(String, ReceiptState, ReceiptKind)> = self
            .receipts_of(session_id)
            .filter(|e| e.stored.target.process_gen == process_gen)
            .map(|e| (e.stored.request_id.clone(), e.stored.state, e.stored.kind))
            .collect();
        for (rid, state, kind) in work {
            match (state, kind) {
                (ReceiptState::Executing, ReceiptKind::Stop) => {
                    self.finish(&rid, ReceiptState::Completed, None)
                }
                (ReceiptState::Executing, _) => self.finish(
                    &rid,
                    ReceiptState::OutcomeUnknown,
                    Some(DETAIL_AGENT_EXITED),
                ),
                (ReceiptState::Accepted, _) => self.finish_closed(&rid),
                _ => {}
            }
        }
        self.forget_finished_approvals();
    }

    /// The session no longer accepts submissions; its receipts are kept for
    /// `RECEIPT_RETENTION_MS`. With `process_gone` its executing work is
    /// finished as after `process_exited`; otherwise it may still complete.
    #[cfg(test)]
    pub fn close_session(&mut self, session_id: &str, process_gone: bool) -> Vec<Effect> {
        let Some(s) = self.sessions.get_mut(session_id) else {
            return Vec::new();
        };
        s.state = SessionState::Closed;
        self.ended.entry(session_id.to_string()).or_insert(self.now);
        self.close_pending(session_id, ApprovalCloseReason::ProcessEnded);
        self.clear_rules(session_id);
        self.end_lease(session_id, LeaseChangeReason::Revoked, None);
        self.reject_closed(session_id);
        if process_gone {
            self.process_gone(session_id);
        }
        self.registry_changed(session_id);
        self.take()
    }

    /// The provider's activity changed (from agent-native events; `Unknown`
    /// when it can't be detected). `since` is wall-clock ms.
    pub fn set_activity(
        &mut self,
        session_id: &str,
        activity: Activity,
        since: u64,
    ) -> Result<Vec<Effect>, String> {
        let s = self
            .sessions
            .get_mut(session_id)
            .filter(|s| s.state == SessionState::Running)
            .ok_or("no running session")?;
        s.activity = activity;
        s.activity_since = since.min(MAX_SAFE_INTEGER);
        self.registry_changed(session_id);
        Ok(self.take())
    }

    /// The session's model as Atem last set it, and whether its agent said
    /// it is signed out (designs/agent-auth.md §4, §5): a change goes to
    /// every subscribed viewer (`session_changed`).
    pub fn set_model_state(
        &mut self,
        session_id: &str,
        model: Option<String>,
        sign_in: bool,
    ) -> Vec<Effect> {
        let Some(s) = self.sessions.get_mut(session_id) else {
            return Vec::new();
        };
        if s.spec.model == model && s.spec.sign_in == sign_in {
            return Vec::new();
        }
        s.spec.model = model;
        s.spec.sign_in = sign_in;
        self.registry_changed(session_id);
        self.take()
    }

    /// The agent process was replaced (restart/resume): a new `process_gen`.
    /// Leases end, the old process's executing work is `outcome_unknown`
    /// ("agent exited") and its accepted work rejected; terminal streams of
    /// the old process close.
    #[cfg(test)]
    pub fn replace_process(
        &mut self,
        session_id: &str,
        process_gen: &str,
    ) -> Result<Vec<Effect>, String> {
        let s = self.sessions.get(session_id).ok_or("unknown session")?;
        if s.state == SessionState::Closed {
            // Closed is final: its receipts are on their retention clock.
            return Err("session is closed".into());
        }
        if !wire::is_uuid_v4(process_gen) || s.spec.process_gen == process_gen {
            return Err("process_gen must be a new UUID v4".into());
        }
        let used = self
            .receipts_of(session_id)
            .any(|e| e.stored.target.process_gen == process_gen);
        if used {
            return Err("process_gen already used".into());
        }
        self.close_pending(session_id, ApprovalCloseReason::ProcessEnded);
        self.clear_rules(session_id);
        self.end_lease(session_id, LeaseChangeReason::ProcessEnded, None);
        self.reject_closed(session_id);
        self.process_gone(session_id);
        let wall = self.wall();
        let s = self.sessions.get_mut(session_id).unwrap();
        s.spec.process_gen = process_gen.to_string();
        // A restarted agent says anew whether it is signed out.
        s.spec.sign_in = false;
        s.state = SessionState::Running;
        s.exit_status = None;
        s.activity = Activity::Unknown;
        s.activity_since = wall;
        s.input_epoch += 1;
        s.queued.clear();
        self.close_streams(session_id);
        self.registry_changed(session_id);
        Ok(self.take())
    }

    /// Removes the session: subscribers get its last descriptor with
    /// `state:"removed"`; late requests get `unknown_session`.
    pub fn remove_session(&mut self, session_id: &str) -> Vec<Effect> {
        if !self.sessions.contains_key(session_id) {
            return Vec::new();
        }
        self.close_pending(session_id, ApprovalCloseReason::ProcessEnded);
        self.clear_rules(session_id);
        self.end_lease(session_id, LeaseChangeReason::Revoked, None);
        self.reject_closed(session_id);
        self.process_gone(session_id);
        self.sessions.get_mut(session_id).unwrap().state = SessionState::Removed;
        self.registry_changed(session_id);
        self.sessions.remove(session_id);
        self.tombstones.insert(session_id.to_string(), self.now);
        self.ended.entry(session_id.to_string()).or_insert(self.now);
        self.close_streams(session_id);
        self.take()
    }

    /// Ends every terminal stream on the session.
    fn close_streams(&mut self, session_id: &str) {
        for (att, a) in self.attachments.iter_mut() {
            if let Some(stream_id) = a.streams.remove(session_id) {
                self.out.push(Effect::StreamClosed {
                    attachment: att.clone(),
                    session_id: session_id.to_string(),
                    stream_id,
                });
            }
        }
    }

    /// The host trust generation moved on (unpair/rebind): every lease is
    /// revoked and work not yet dispatched is rejected ("host trust changed").
    pub fn change_trust_gen(&mut self, host_trust_gen: u64) -> Result<Vec<Effect>, String> {
        if host_trust_gen <= self.ctx.host_trust_gen || host_trust_gen > MAX_SAFE_INTEGER {
            return Err("host_trust_gen must increase".into());
        }
        self.ctx.host_trust_gen = host_trust_gen;
        // Session rules were granted under the old trust: the runtime has
        // the workers drop them; viewers see the lists empty.
        let ruled: Vec<String> = self.rules.keys().cloned().collect();
        for sid in ruled {
            self.clear_rules(&sid);
        }
        let ids: Vec<String> = self.sessions.keys().cloned().collect();
        for sid in &ids {
            self.end_lease(sid, LeaseChangeReason::Revoked, None);
        }
        for rid in self.accepted(|t| t.host_trust_gen != host_trust_gen) {
            self.finish(&rid, ReceiptState::Rejected, Some(DETAIL_TRUST_CHANGED));
        }
        Ok(self.take())
    }

    fn accepted(&self, which: impl Fn(&Target) -> bool) -> Vec<String> {
        self.receipts
            .values()
            .filter(|e| e.stored.state == ReceiptState::Accepted && which(&e.stored.target))
            .map(|e| e.stored.request_id.clone())
            .collect()
    }

    /// The accepted request `rid`, whose session accepts none any more.
    fn finish_closed(&mut self, rid: &str) {
        let detail = match self.receipts.get(rid) {
            Some(e) if e.stored.queue => DETAIL_SESSION_ENDED,
            _ => DETAIL_SESSION_CLOSED,
        };
        self.finish(rid, ReceiptState::Rejected, Some(detail));
    }

    fn reject_closed(&mut self, session_id: &str) {
        for rid in self.accepted(|t| t.session_id == session_id) {
            self.finish_closed(&rid);
        }
    }

    /// An orderly broker restart (new `runtime_gen`, higher `runtime_epoch`)
    /// at the host's current time: as `restart_at` with `orderly`.
    pub fn restart(
        &mut self,
        runtime_gen: &str,
        runtime_epoch: u64,
    ) -> Result<Vec<Effect>, String> {
        let now = self.now;
        self.restart_at(runtime_gen, runtime_epoch, now, true)
    }

    /// A broker restart at monotonic `now` (new `runtime_gen`, higher
    /// `runtime_epoch`): an `orderly` one first writes the clean-close
    /// record if the journal is healthy (r8 §H), a crash doesn't. Then the
    /// journal is reopened, every attachment and lease is gone, receipts and
    /// principals are reloaded, the 60 s confirmation window starts at
    /// `now`, and the start's rules are applied (`recover`). Sessions
    /// (workers) stay. Timers don't fire.
    pub fn restart_at(
        &mut self,
        runtime_gen: &str,
        runtime_epoch: u64,
        now: u64,
        orderly: bool,
    ) -> Result<Vec<Effect>, String> {
        if !wire::is_uuid_v4(runtime_gen) || runtime_gen == self.ctx.runtime_gen {
            return Err("runtime_gen must be a new UUID v4".into());
        }
        if runtime_epoch <= self.ctx.runtime_epoch || runtime_epoch > MAX_SAFE_INTEGER {
            return Err("runtime_epoch must increase".into());
        }
        let previous_epoch = self.ctx.runtime_epoch;
        if orderly {
            self.close_cleanly();
        }
        // Read the journal before changing anything else. A failed restart
        // leaves the host as it was, halted: the journal couldn't be
        // reopened (a rollback still pending, a reload that failed) and
        // must not take writes until a real process restart.
        let replayed = self
            .journal
            .reopen()
            .and_then(|()| self.journal.load())
            .and_then(journal::replay);
        let replayed = match replayed {
            Ok(r) => r,
            Err(e) => {
                self.halt_journal();
                return Err(e.0);
            }
        };
        let found = self.journal.take_clean_close();
        self.previous_clean = found.is_some() && found == Some(previous_epoch);
        self.now = self.now.max(now);
        self.started_at = self.now;
        self.journal_halted = false;
        self.start_error = None;
        self.resolved = false;
        self.waiting.clear();
        self.ctx.runtime_gen = runtime_gen.to_string();
        self.ctx.runtime_epoch = runtime_epoch;
        self.attachments.clear();
        self.out.clear();
        // They were asked under the old identity: the waiting prompts get "no
        // decision". (After a restart of the runtime itself this host is a new
        // one, and the worker reports what still waits.)
        for (approval_id, a) in std::mem::take(&mut self.approvals) {
            if a.handed_off.is_none() {
                self.out.push(Effect::PushResolved {
                    approval_id: approval_id.clone(),
                    reason: ApprovalCloseReason::Released,
                });
                self.out.push(Effect::ApprovalReleased {
                    session_id: a.request.session_id,
                    approval_id,
                });
            }
        }
        // The workers report their rules to the new broker.
        self.rules.clear();
        self.install(replayed);
        let mut kept: HashMap<String, Vec<Kept>> = (self.sessions.keys())
            .map(|sid| (sid.clone(), self.kept_receipts(sid)))
            .collect();
        for (sid, s) in self.sessions.iter_mut() {
            s.kept = kept.remove(sid).unwrap_or_default();
            let floor = self.lease_floors.get(sid).copied().unwrap_or(0);
            s.lease = None;
            s.lease_epoch = floor;
            s.epochs_reserved = floor;
            s.input_epoch += 1;
            s.queued.clear();
        }
        let mut fx = self.take();
        fx.extend(self.recover());
        Ok(fx)
    }

    /// The host's identity changed (a pairing verified under another
    /// account or device while the runtime runs): as `restart` (new
    /// `runtime_gen`, higher `runtime_epoch`), under the new identity and a
    /// trust generation that never decreases. Nothing changes on failure.
    pub fn rebind(
        &mut self,
        account_id: &str,
        atem_device_id: &str,
        host_trust_gen: u64,
        runtime_gen: &str,
        runtime_epoch: u64,
    ) -> Result<Vec<Effect>, String> {
        if !wire::is_opaque_id(account_id) || !wire::is_opaque_id(atem_device_id) {
            return Err("invalid account or device id".into());
        }
        if host_trust_gen < self.ctx.host_trust_gen || host_trust_gen > MAX_SAFE_INTEGER {
            return Err("host_trust_gen must not decrease".into());
        }
        let previous = self.ctx.clone();
        self.ctx.account_id = account_id.to_string();
        self.ctx.atem_device_id = atem_device_id.to_string();
        self.ctx.host_trust_gen = host_trust_gen;
        let restarted = self.restart(runtime_gen, runtime_epoch);
        if restarted.is_err() {
            self.ctx = previous;
        }
        restarted
    }

    fn reload(&mut self) -> Result<(), JournalError> {
        let replayed = journal::replay(self.journal.load()?)?;
        self.install(replayed);
        Ok(())
    }

    fn install(&mut self, replayed: journal::Replayed) {
        // A new run: the start's resolution records the list's entries.
        self.listed.clear();
        self.unlisted.clear();
        self.receipts = replayed
            .receipts
            .into_iter()
            .map(|(rid, stored)| {
                let entry = Entry {
                    last_run: stored.state == ReceiptState::Executing,
                    on_its_way: false,
                    stored,
                    submitted_by: None,
                    observe_deadline: None,
                    chat: None,
                    turn_id: None,
                    at_once: false,
                    shell: false,
                };
                (rid, entry)
            })
            .collect();
        // Nobody is confirmed in a new run (r8 §H).
        self.principals = replayed
            .principals
            .into_iter()
            .map(
                |(
                    p,
                    ControlState {
                        control,
                        control_gen,
                        fence_seq,
                    },
                )| {
                    let st = PrincipalState {
                        control,
                        control_gen,
                        confirmed: false,
                        fence_seq,
                    };
                    (p, st)
                },
            )
            .collect();
        self.by_session.clear();
        let ids: Vec<(String, String)> = self
            .receipts
            .values()
            .map(|e| {
                (
                    e.stored.target.session_id.clone(),
                    e.stored.request_id.clone(),
                )
            })
            .collect();
        for (sid, rid) in ids {
            self.index(&sid, &rid);
        }
        self.lease_floors = replayed.lease_epochs;
        self.next_order = self
            .receipts
            .values()
            .map(|e| e.stored.order + 1)
            .max()
            .unwrap_or(0);
    }

    /// The per-session index lists exactly the receipts there are.
    #[cfg(test)]
    pub fn index_matches_receipts(&self) -> bool {
        let mut rebuilt: HashMap<String, BTreeSet<String>> = HashMap::new();
        for e in self.receipts.values() {
            rebuilt
                .entry(e.stored.target.session_id.clone())
                .or_default()
                .insert(e.stored.request_id.clone());
        }
        rebuilt == self.by_session
    }

    /// The start's rules (r8 §H Recovery, §I.3), once per start, before
    /// anything is dispatched: requests on the refusal list are `rejected`
    /// with the detail each entry records ("acceptance not confirmed" for a
    /// failed admission write, "withdrawn by the host" for host-work's
    /// withdrawal, R9.14 item 4), then the list is cleared; every other
    /// recovered `accepted` request of the `host-work` principal is
    /// `rejected` ("withdrawn at recovery", R9.14 item 6: it is never
    /// confirmed, whatever the clean close says); after a run without a
    /// clean close every other one is `rejected` ("authorization history
    /// unknown"); after a clean close a changed trust generation rejects it
    /// ("host trust changed"), a `control_gen` below its principal's durable
    /// one too ("control revoked"), and the rest waits for its principal to
    /// be welcomed with `control` (`CONFIRM_MS`). An own device's chat message
    /// (§J) waits on after either end, for the pinned device list's word
    /// alone (`control_gate`). Work `executing` when the last run ended is never
    /// dispatched again, only reconciled (`Effect::Reconcile`); what this run
    /// started before (a message goes as soon as its session is adopted) isn't
    /// touched. If a
    /// resolution can't be persisted, remote sessions stay disabled
    /// (`start_error`, the journal halted) and nothing is dispatched or
    /// reconciled.
    ///
    /// Host-work's order at a start (design I.6.2: its interrupt intents at
    /// step 3, the reconciliation of its tasks with their attempts'
    /// receipts at step 4). A host-work prompt's `Reconcile` carries the
    /// turn it started (`turn_started`), and the runtime decides it from the
    /// adopted worker's chat with `reconcile_turn`: a turn still running
    /// stays `executing`, its request rebound to the chat's current turn, so
    /// the intents carried out after this find it executing and current
    /// (R9.14 item 5: "delivering once more if that turn is still the
    /// session's current turn"). Every other case is settled here:
    /// - a turn that ended (`completed` with its outcome, or
    ///   `outcome_unknown` when the outcome isn't known) or a worker that is
    ///   gone (`agent exited`): nothing is left to deliver ("a turn that has
    ///   already ended makes it do nothing");
    /// - a turn never journaled, a chat without turn state (withdrawn), a
    ///   chat showing another turn, or one that never arrived within
    ///   `RECONCILE_MS` (`outcome could not be established`): the turn may
    ///   still run, but no turn state proves it current, and the interrupt
    ///   writes no blind Esc, so an intent can't be delivered; its task is
    ///   Paused, `needs a decision`.
    ///
    /// Until the adopted chat arrives the receipt stays `executing` and the
    /// interrupt's turn check refuses (`NotCurrentTurn`, no turn state):
    /// `HostBridge::host_work_reconciling` tells host-work's recovery (Task
    /// 26) to keep such an intent pending until the decision.
    pub fn recover(&mut self) -> Vec<Effect> {
        self.resolve_once();
        if self.start_error.is_some() {
            return self.take();
        }
        // The runtime adopted every session there is: the messages of one
        // that is gone, or whose agent is another process now, wait for
        // nothing.
        let runs = |t: &Target| {
            let session = self.sessions.get(&t.session_id);
            session.is_some_and(|s| s.spec.process_gen == t.process_gen)
        };
        for rid in self.accepted(|t| !runs(t)) {
            if self.receipts[&rid].stored.queue {
                self.waiting.remove(&rid);
                self.finish_closed(&rid);
            }
        }
        let mut executing: Vec<&Entry> = self
            .receipts
            .values()
            .filter(|e| e.last_run && e.stored.state == ReceiptState::Executing)
            .collect();
        executing.sort_by_key(|e| e.stored.order);
        let reconcile: Vec<Effect> = executing
            .into_iter()
            .map(|e| Effect::Reconcile {
                request_id: e.stored.request_id.clone(),
                target: e.stored.target.clone(),
                kind: e.stored.kind,
                turn: e.stored.turn.clone(),
            })
            .collect();
        self.out.extend(reconcile);
        self.take()
    }

    /// The start's resolution, once per start: before `recover`'s
    /// reconciliation, and before the first connect (a link may connect
    /// while workers are still being adopted; its control changes then
    /// apply to resolved work, so recovered work gets the start's detail).
    /// Principals already confirmed get their waiting work at once.
    fn resolve_once(&mut self) {
        if self.resolved {
            return;
        }
        self.resolved = true;
        if let Err(e) = self.resolve_start() {
            self.halt_journal();
            self.start_error = Some(e);
            return;
        }
        let confirmed: Vec<String> = self
            .principals
            .iter()
            .filter(|(_, p)| p.confirmed && p.control)
            .map(|(id, _)| id.clone())
            .collect();
        for p in confirmed {
            self.confirm(&p);
        }
    }

    fn resolve_start(&mut self) -> Result<(), String> {
        const UNPERSISTED: &str = "the recovered requests could not be resolved durably";
        let refused = self.journal.refusals().map_err(|e| e.0)?;
        let mut on_list = HashSet::new();
        for r in refused {
            on_list.insert(r.request_id.clone());
            match self.receipts.get(&r.request_id).map(|e| e.stored.state) {
                Some(ReceiptState::Accepted) => {
                    // The detail its entry records (R9.14 item 4).
                    let detail = Some(refusal_detail(&r));
                    if !self.transition(&r.request_id, ReceiptState::Rejected, detail) {
                        return Err(UNPERSISTED.into());
                    }
                }
                // Already resolved (a restart after a crash mid-way): it
                // keeps its state.
                Some(_) => {}
                None => self
                    .record_refused(r)
                    .map_err(|()| UNPERSISTED.to_string())?,
            }
        }
        self.journal.clear_refusals().map_err(|e| e.0)?;
        let mut queued: Vec<(u64, String)> = self
            .receipts
            .values()
            .filter(|e| e.stored.state == ReceiptState::Accepted)
            .map(|e| (e.stored.order, e.stored.request_id.clone()))
            .collect();
        queued.sort();
        // Every queued request's principal held `control` durably when it
        // was accepted (`principals`), at a generation no lower than the
        // request's: one the file doesn't name, or names lower, means the
        // control history was lost (a missing or older `principals`), and a
        // fence it held can't be told from none. The `host-work`
        // principal's requests are left out: they are withdrawn whatever
        // that history says (R9.14 item 6), and its control state is never
        // fenced (item 1).
        let history_lost = queued.iter().any(|(_, rid)| {
            let s = &self.receipts[rid].stored;
            !by_host_work(s)
                && self
                    .principals
                    .get(&s.principal)
                    .is_none_or(|p| p.control_gen < s.control_gen)
        });
        for (_, rid) in queued {
            debug_assert!(!on_list.contains(&rid));
            let (principal, control_gen, trust, host_work, own_message, shell) = {
                let s = &self.receipts[&rid].stored;
                let host_work = by_host_work(s);
                (
                    s.principal.clone(),
                    s.control_gen,
                    s.target.host_trust_gen,
                    host_work,
                    s.queue && is_own_device(&s.principal),
                    s.kind == ReceiptKind::Prompt
                        && s.payload.as_ref().is_some_and(chat_command::is_one),
                )
            };
            let detail = if shell {
                // It never waits, whatever that history says.
                Some(DETAIL_COMMAND_NOT_TYPED)
            } else if host_work {
                // R9.14 item 6: never confirmed, so never scheduled (nor
                // when `welcome_r9` confirms the principal): no side effect,
                // and host-work queues the task again for a new attempt.
                // §H's rules 2 and 3 don't apply to it.
                Some(DETAIL_WITHDRAWN_AT_RECOVERY)
            } else if (!self.previous_clean && !own_message) || history_lost {
                Some(DETAIL_HISTORY_UNKNOWN)
            } else if trust != self.ctx.host_trust_gen {
                Some(DETAIL_TRUST_CHANGED)
            } else if control_gen < self.principal(&principal).control_gen {
                Some(DETAIL_CONTROL_REVOKED)
            } else {
                None
            };
            match detail {
                Some(d) => {
                    if !self.transition(&rid, ReceiptState::Rejected, Some(d)) {
                        return Err(UNPERSISTED.into());
                    }
                }
                None if own_message => {}
                None => {
                    self.waiting.insert(rid);
                }
            }
        }
        Ok(())
    }

    /// A refused request whose `accepted` record never reached the disk:
    /// recorded directly as `rejected` with its immutable values (§I.3), the
    /// detail its entry records and its provenance (R9.14 item 4).
    fn record_refused(&mut self, r: Refusal) -> Result<(), ()> {
        let updated_at = self.wall();
        let record = Record::Rejected {
            request_id: r.request_id.clone(),
            target: r.target.clone(),
            kind: r.kind,
            payload_digest: r.payload_digest.clone(),
            detail: refusal_detail(&r).into(),
            updated_at,
            provenance: r.provenance.clone(),
        };
        if !self.append(record) {
            return Err(());
        }
        let order = self.next_order;
        self.next_order += 1;
        let stored = Stored {
            updated_at,
            ..refused_stored(&r, order)
        };
        self.index(&r.target.session_id, &r.request_id);
        self.receipts.insert(
            r.request_id,
            Entry {
                stored,
                submitted_by: None,
                observe_deadline: None,
                chat: None,
                turn_id: None,
                at_once: false,
                last_run: false,
                on_its_way: false,
                shell: false,
            },
        );
        Ok(())
    }

    /// Recovered work waiting for its principal: in admission order, each
    /// is dispatched if its `control_gen` is still current, else rejected.
    fn confirm(&mut self, principal: &str) {
        let Some(st) = self.principals.get_mut(principal) else {
            return;
        };
        if !st.control {
            return;
        }
        st.confirmed = true;
        let mut mine: Vec<(u64, String)> = self
            .waiting
            .iter()
            .filter_map(|rid| self.receipts.get(rid))
            .filter(|e| e.stored.principal == principal)
            .map(|e| (e.stored.order, e.stored.request_id.clone()))
            .collect();
        mine.sort();
        for (_, rid) in mine {
            self.waiting.remove(&rid);
            self.schedule(&rid);
        }
    }

    // ── Queries ──

    /// The attachment holding `session_id`'s lease.
    pub fn lease_holder(&self, session_id: &str) -> Option<&str> {
        self.sessions
            .get(session_id)?
            .lease
            .as_ref()
            .map(|l| l.attachment.as_str())
    }

    /// The principal whose attachment holds `session_id`'s lease.
    pub fn lease_principal(&self, session_id: &str) -> Option<&str> {
        let lease = self.sessions.get(session_id)?.lease.as_ref()?;
        Some(&lease.principal)
    }

    /// The session's current descriptor (as `list` would send it).
    pub fn descriptor_of(&self, session_id: &str) -> Option<Descriptor> {
        self.sessions.get(session_id).map(|s| self.descriptor(s))
    }

    /// The deadline (monotonic ms) of the session's current lease, if one is
    /// held.
    pub fn lease_deadline(&self, session_id: &str) -> Option<u64> {
        self.sessions
            .get(session_id)?
            .lease
            .as_ref()
            .map(|l| l.deadline)
    }

    /// Whether a request of `principal` on `session_id` is still open
    /// (`accepted` or `executing`): the `host-work` principal's turn runs
    /// (session-v1 R9.14 item 1).
    pub fn has_open_request(&self, principal: &str, session_id: &str) -> bool {
        self.receipts_of(session_id)
            .any(|e| e.stored.principal == principal && !journal::is_final(e.stored.state))
    }

    /// The sessions whose lease `attachment` holds.
    pub fn leases_of(&self, attachment: &str) -> Vec<String> {
        self.sessions
            .iter()
            .filter(|(_, s)| s.lease.as_ref().is_some_and(|l| l.attachment == attachment))
            .map(|(sid, _)| sid.clone())
            .collect()
    }

    /// Live attachments that were welcomed (r8 fixtures' `attachments`).
    #[cfg(test)]
    pub fn welcomed_attachments(&self) -> usize {
        self.attachments.values().filter(|a| a.welcomed()).count()
    }

    /// The live attachment `attachment` was granted `permission`.
    pub fn attachment_can(&self, attachment: &str, permission: Permission) -> bool {
        self.attachments
            .get(attachment)
            .is_some_and(|a| a.can(permission))
    }

    pub fn lease_epoch(&self, session_id: &str) -> Option<u64> {
        self.sessions.get(session_id).map(|s| s.lease_epoch)
    }

    pub fn input_epoch(&self, session_id: &str) -> Option<u64> {
        self.sessions.get(session_id).map(|s| s.input_epoch)
    }

    /// A receipt as sent: with `result` on a completed prompt when
    /// `receipt.result` is on (its replies unfilled, see `fill_result`).
    fn render(&self, s: &Stored) -> Receipt {
        to_receipt(s, self.config.receipt_result)
    }

    pub fn receipt(&self, request_id: &str) -> Option<Receipt> {
        self.stored_or_listed(request_id).map(|s| self.render(&s))
    }

    /// The recorded request `request_id`; or, for one host-work withdrew
    /// before it was journaled (R9.14 item 4), the `rejected` request its
    /// refusal-list entry stands for in this run, as the restart records it
    /// (`refused_stored`). So a listed request reads the same before the
    /// restart as after (PR 5 review M2).
    fn stored_or_listed(&self, request_id: &str) -> Option<std::borrow::Cow<'_, Stored>> {
        if let Some(e) = self.receipts.get(request_id) {
            return Some(std::borrow::Cow::Borrowed(&e.stored));
        }
        let r = self.listed.get(request_id)?;
        Some(std::borrow::Cow::Owned(refused_stored(r, 0)))
    }

    /// The receipt of host-work's attempt `request_id` for the task
    /// `task_id`, which host-work settles the attempt by (design I.6.3,
    /// I.6.4). Only a request of the `host-work` principal whose provenance
    /// names that task is the attempt's: a receipt recorded under another
    /// submitter under that id (R9.14 item 7), or host-work's for another
    /// task, is not, and reads as `None`, as an absent one does (the
    /// attempt was never admitted; Task 14's review).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn attempt_receipt(&self, request_id: &str, task_id: &str) -> Option<Receipt> {
        let s = self.stored_or_listed(request_id)?;
        let its = by_host_work(&s) && s.provenance.as_ref().is_some_and(|p| p.task_id == task_id);
        its.then(|| self.render(&s))
    }

    /// The chat accepted host-work's prompt `request_id`, which started
    /// `turn` (R9.14 items 5, 6): journaled durably, once, so a restart
    /// reconciles the receipt with the adopted worker's chat
    /// (`Effect::Reconcile`'s `turn`). Only for an `executing` prompt of the
    /// `host-work` principal with no turn yet, and opaque ids
    /// (`journal::turn_coherent`): for anything else nothing is written, so
    /// a v1 prompt's journal is unchanged. Nothing is sent. True when it is
    /// durable; a failed write halts the journal (§I), and the restart then
    /// fails the receipt closed (`outcome_unknown`).
    pub fn turn_started(&mut self, request_id: &str, turn: TurnIds) -> bool {
        let Some(e) = self.receipts.get(request_id) else {
            return false;
        };
        let s = &e.stored;
        let host_work = is_host_work(&s.principal);
        if !journal::turn_coherent(s.state, s.kind, host_work, s.turn.is_some(), &turn) {
            return false;
        }
        let record = Record::TurnStarted {
            request_id: request_id.to_string(),
            turn: turn.clone(),
        };
        if !self.append(record) {
            return false;
        }
        self.receipts.get_mut(request_id).unwrap().stored.turn = Some(turn);
        true
    }

    /// The turn host-work's prompt `request_id` started, as journaled.
    #[cfg(test)]
    pub fn recorded_turn(&self, request_id: &str) -> Option<&TurnIds> {
        self.receipts.get(request_id)?.stored.turn.as_ref()
    }

    /// Every receipt's request id (a listed request's too, as `receipt`
    /// reads it), every registered session's id and every principal with a
    /// control state (debug builds: the real runtime's fixture state dump).
    #[cfg(any(test, debug_assertions))]
    pub fn debug_ids(&self) -> (Vec<String>, Vec<String>, Vec<String>) {
        (
            self.receipts
                .keys()
                .chain(self.listed.keys())
                .cloned()
                .collect(),
            self.sessions.keys().cloned().collect(),
            self.principals.keys().cloned().collect(),
        )
    }

    /// Receipts `attachment` could read with `receipt_query` (view
    /// permission, current trust generation, a visible session).
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fn receipts_visible(&self, attachment: &str) -> usize {
        let Some(a) = self.attachments.get(attachment) else {
            return 0;
        };
        if !a.welcomed() || !a.can(Permission::View) {
            return 0;
        }
        self.receipts
            .values()
            .filter(|e| {
                let t = &e.stored.target;
                self.same_host(t) && self.sessions.contains_key(&t.session_id)
            })
            .count()
    }

    fn same_host(&self, t: &Target) -> bool {
        t.account_id == self.ctx.account_id
            && t.atem_device_id == self.ctx.atem_device_id
            && t.host_trust_gen == self.ctx.host_trust_gen
    }

    // ── Messages ──

    /// One message from `attachment`, arriving at monotonic `now`, strictly
    /// decoded here.
    #[cfg(test)]
    pub fn receive(&mut self, attachment: &str, bytes: &[u8], now: u64) -> Vec<Effect> {
        self.receive_decoded(attachment, wire::decode(bytes), now)
    }

    /// One message from `attachment`, arriving at monotonic `now`, already
    /// decoded with `wire::decode`. Timers due by `now` fire first, so expiry
    /// (`now >= deadline`) never depends on `advance` having run.
    pub fn receive_decoded(
        &mut self,
        attachment: &str,
        msg: Result<Envelope, DecodeError>,
        now: u64,
    ) -> Vec<Effect> {
        self.tick(now);
        let re = match &msg {
            Ok(Envelope::Session(m)) => Some(m.id.clone()),
            Err(e) => e.id.clone(),
            Ok(Envelope::Family(_)) => None,
        };
        if !self.attachments.contains_key(attachment) {
            // Unknown or fenced: refused, and nothing else happens.
            self.error(attachment, re, ErrorCode::Unauthorized, None);
            return self.take();
        }
        match msg {
            // An unknown op or an invalid representation: no effect.
            Err(e) => self.error(attachment, e.id, e.code, None),
            Ok(Envelope::Session(m)) => self.on_session(attachment, m),
            Ok(Envelope::Family(f)) => self.on_family(attachment, f),
        }
        self.take()
    }

    /// `receive_decoded` for a submit that is a `!` command
    /// (`super::chat_command`), with what the runtime says of it. The only way
    /// one gets in.
    pub fn receive_command(
        &mut self,
        attachment: &str,
        message: Envelope,
        door: Door,
        now: u64,
    ) -> Vec<Effect> {
        self.door = Some(door);
        let effects = self.receive_decoded(attachment, Ok(message), now);
        self.door = None;
        effects
    }

    /// The first refusal of the `!` command `request_id` that comes before the
    /// lease. One that was accepted and comes again gets its receipt (§6).
    fn check_command(&mut self, request_id: &str) -> Checked {
        let no_door = Some((ErrorCode::InvalidRequest, Some(DETAIL_NOT_FROM_THE_CHAT)));
        let refused = self.door.map_or(no_door, |door| door.refused);
        match refused.filter(|_| !self.receipts.contains_key(request_id)) {
            Some((code, detail)) => {
                self.refused.detail = detail;
                Err(code)
            }
            None => Ok(()),
        }
    }

    /// Delegated host work (session-v1 R9.14 item 2): the `host-work`
    /// principal's internal `attachment` submits `data` (a session-v1
    /// `submit`'s `data`: a `prompt`, which must acquire, `acquire: true`)
    /// with its `provenance`, recorded with `accepted` and carried by each
    /// of the request's receipts as `task_id` and `sender`. The rest is §6
    /// and §F, answered on the attachment, where nothing leaves the host:
    /// the runtime reads the outcome with `receipt`. Refused
    /// `invalid_request`, nothing recorded: another principal's attachment,
    /// a provenance the receipt reader would refuse, anything but a
    /// `prompt` submit, one that doesn't acquire (R9.14 item 1: each prompt
    /// acquires with the prompt), a `takeover` (it acquires only while
    /// nobody holds the lease). The `host-work` principal submits no other
    /// way. Admitted, the
    /// request starts only after the start check says so (R9.14 item 3); a
    /// `request_id` recorded under another submitter is `request_id_reused`
    /// (item 7), and one host-work withdrew before it was journaled gets
    /// its `rejected` receipt (item 4).
    pub fn submit_host_work(
        &mut self,
        attachment: &str,
        data: Value,
        provenance: Provenance,
    ) -> Vec<Effect> {
        let bytes = serde_json::to_vec(&json!({"type": "session", "data": data}))
            .expect("JSON values serialize");
        let decoded = wire::decode(&bytes);
        let now = self.now;
        if let (Some(a), Ok(Envelope::Session(m))) = (self.attachments.get(attachment), &decoded) {
            // A prompt that never takes over (only an interrupt the owner
            // chose may, R9.14 item 5).
            let prompt = matches!(
                m.op,
                Op::Submit {
                    kind: ReceiptKind::Prompt,
                    acquire: Some(true),
                    takeover: None,
                    ..
                }
            );
            if !is_host_work(&a.principal) || !prompt || !provenance.valid() {
                let re = Some(m.id.clone());
                self.error(attachment, re, ErrorCode::InvalidRequest, None);
                return self.take();
            }
        }
        self.admitting = Some(provenance);
        let effects = self.receive_decoded(attachment, decoded, now);
        self.admitting = None;
        effects
    }

    /// Installs host-work's start check (R9.14 item 3), in place of any
    /// earlier one.
    pub fn set_start_check(&mut self, check: Box<dyn StartCheck>) {
        self.start_check = Some(check);
    }

    /// Host-work withdraws its own request `request_id` (session-v1 R9.14
    /// item 4, design I.5.6), serialized with the start check's step (each
    /// is one call on the session host, so neither sees the other half
    /// done):
    /// - **recorded and still `accepted`:** it is `rejected` (`withdrawn by
    ///   the host`), durable before this returns `Rejected`; one `rejected`
    ///   already, for any reason, is `Rejected` too, nothing written;
    /// - **not in the journal:** its immutable values go on the refusal list
    ///   with that detail and the attempt's provenance (`Listed`): a late
    ///   submit of it gets that `rejected` receipt instead of running, and
    ///   the restart records it so. An id this run listed already is
    ///   `Listed`, nothing written. With the list full nothing is written
    ///   and the journal doesn't halt (`ListFull`): a submit of it in this
    ///   run is `busy` (`refusal list full`); past `MAX_UNLISTED` of those,
    ///   the journal halts (`Halted`);
    /// - **recorded under another submitter:** `Reused`, nothing written or
    ///   changed (that request isn't host-work's to withdraw; the attempt's
    ///   own submit is `request_id_reused`, item 7);
    /// - **`executing` or past it:** `Started`, nothing changes.
    ///
    /// A write it needs that fails halts the journal (§I), and nothing
    /// becomes `executing` until the restart, which settles the request
    /// (`Halted`). An `accepted` request whose rejection couldn't be
    /// written goes on the refusal list too, if that write works, so the
    /// restart rejects it with this detail (as the start check's refusal
    /// does). A recorded request of host-work's is found by its id,
    /// whatever `immutable` says. Never offered to a client. Its effects
    /// (the submitter's `rejected` receipt) wait for `take_effects`.
    pub fn withdraw(&mut self, request_id: &str, immutable: &Immutable) -> Withdrawal {
        let state = self.receipts.get(request_id).map(|e| {
            let s = &e.stored;
            (by_host_work(s), s.state)
        });
        match state {
            Some((false, _)) => Withdrawal::Reused,
            Some((true, ReceiptState::Accepted)) => {
                if self.transition(
                    request_id,
                    ReceiptState::Rejected,
                    Some(DETAIL_WITHDRAWN_BY_HOST),
                ) {
                    self.waiting.remove(request_id);
                    return Withdrawal::Rejected;
                }
                self.list_unwritten_withdrawal(request_id);
                Withdrawal::Halted
            }
            Some((true, ReceiptState::Rejected)) => Withdrawal::Rejected,
            Some((true, _)) => Withdrawal::Started,
            None if self.listed.contains_key(request_id) => Withdrawal::Listed,
            None if self.unlisted.contains(request_id) => Withdrawal::ListFull,
            None => {
                debug_assert!(immutable.provenance.valid(), "{immutable:?}");
                let refusal = self.withdrawn_refusal(
                    request_id,
                    &immutable.target,
                    &immutable.payload_digest,
                    Some(immutable.provenance.clone()),
                );
                match self.journal.record_refusal(refusal.clone()) {
                    Ok(()) => {
                        self.listed.insert(request_id.to_string(), refusal);
                        Withdrawal::Listed
                    }
                    // A certain refusal, nothing written: fail closed for
                    // this request only (the log is healthy), while memory
                    // allows; past that, as a failed write.
                    Err(e) if e.refusal_list_full() && self.unlisted.len() < MAX_UNLISTED => {
                        self.unlisted.insert(request_id.to_string());
                        Withdrawal::ListFull
                    }
                    Err(_) => {
                        self.halt_journal();
                        Withdrawal::Halted
                    }
                }
            }
        }
    }

    /// The refusal-list entry of host-work's withdrawn request (R9.14 item
    /// 4): its immutable values (a `prompt`), `withdrawn by the host` and
    /// the attempt's provenance (left out if it isn't valid: no receipt may
    /// carry such a provenance, and a submit with it is refused anyway).
    fn withdrawn_refusal(
        &self,
        request_id: &str,
        target: &Target,
        payload_digest: &str,
        provenance: Option<Provenance>,
    ) -> Refusal {
        Refusal {
            request_id: request_id.to_string(),
            target: target.clone(),
            kind: ReceiptKind::Prompt,
            payload_digest: payload_digest.to_string(),
            updated_at: self.wall(),
            detail: Some(DETAIL_WITHDRAWN_BY_HOST.to_string()),
            provenance: provenance.filter(Provenance::valid),
        }
    }

    /// A withdrawal of the `accepted` host-work request `rid` (the start
    /// check's refusal, or `withdraw`) couldn't be written, so the journal
    /// halted (§I) and it stays `accepted` until the restart. It goes on the
    /// refusal list too, best effort, so the restart rejects it `withdrawn
    /// by the host` before anything is dispatched (R9.14 items 4, 6.1);
    /// should that write fail as well, the restart's recovery settles it
    /// (`withdrawn at recovery`, item 6.2).
    fn list_unwritten_withdrawal(&mut self, rid: &str) {
        self.halt_journal();
        let s = &self.receipts[rid].stored;
        let refusal =
            self.withdrawn_refusal(rid, &s.target, &s.payload_digest, s.provenance.clone());
        let _ = self.journal.record_refusal(refusal);
    }

    /// The `host-work` principal's internal `attachment` renews the lease
    /// it holds on `session_id` at monotonic `now` (session-v1 R9.14 item
    /// 1: the runtime does on its own pass, every 5 s while the turn runs).
    /// As a client's `renew` (§5): it never acquires, and a lease it
    /// doesn't hold live is `stale_lease`. Its effects wait for
    /// `take_effects` (its own `lease` reply goes nowhere).
    pub fn renew(&mut self, attachment: &str, session_id: &str, now: u64) -> Checked {
        let b = self.internal_binding(attachment, session_id, now)?;
        self.on_renew(attachment, None, &b)
    }

    /// The `host-work` principal's internal `attachment` releases the lease
    /// it holds on `session_id` at monotonic `now` (its turn ended, R9.14
    /// item 1), as a client's `release` (§5): viewers get `lease_changed`
    /// (`released`). Its effects wait for `take_effects`.
    pub fn release(&mut self, attachment: &str, session_id: &str, now: u64) -> Checked {
        let b = self.internal_binding(attachment, session_id, now)?;
        self.on_release(attachment, None, &b)
    }

    /// The binding a `host-work` attachment's own lease request carries:
    /// the session's current process and lease epoch. Timers due by `now`
    /// fire first; refused as any request after a journal halt (`busy`).
    fn internal_binding(&mut self, att: &str, session_id: &str, now: u64) -> Checked<Binding> {
        self.tick(now);
        if !self
            .attachments
            .get(att)
            .is_some_and(|a| is_host_work(&a.principal))
        {
            return Err(ErrorCode::Unauthorized);
        }
        self.admit_request(att)?;
        let s = self
            .sessions
            .get(session_id)
            .ok_or(ErrorCode::UnknownSession)?;
        Ok(Binding {
            target: Target {
                account_id: self.ctx.account_id.clone(),
                atem_device_id: self.ctx.atem_device_id.clone(),
                host_trust_gen: self.ctx.host_trust_gen,
                session_id: session_id.to_string(),
                process_gen: s.spec.process_gen.clone(),
            },
            attachment_gen: att.to_string(),
            lease_epoch: Some(s.lease_epoch),
        })
    }

    fn send(&mut self, attachment: &str, re: Option<String>, op: Op) {
        let message = Envelope::Session(SessionMessage {
            id: self.new_id(),
            re,
            op,
        });
        self.out.push(Effect::Send {
            attachment: attachment.to_string(),
            message,
        });
    }

    fn error(
        &mut self,
        attachment: &str,
        re: Option<String>,
        code: ErrorCode,
        detail: Option<&str>,
    ) {
        let detail = detail.map(str::to_string);
        let op = Op::Error {
            code,
            detail,
            controller: None,
            file_ids: Vec::new(),
        };
        self.send(attachment, re, op);
    }

    /// Answers a refused request: its code, with what `self.refused` adds
    /// (a detail, `lease_held`'s holder), or no reply and the link closed.
    fn refuse(&mut self, att: &str, re: Option<String>, code: ErrorCode) {
        let refused = std::mem::take(&mut self.refused);
        if refused.close {
            self.drop_attachment(att);
            self.out.push(Effect::Close {
                attachment: att.to_string(),
            });
            return;
        }
        let detail = refused.detail.or(match code {
            ErrorCode::Busy if self.journal_halted => Some(DETAIL_JOURNAL_HALTED),
            ErrorCode::Busy if self.halted => Some(DETAIL_REPAIR),
            _ => None,
        });
        let op = Op::Error {
            code,
            detail: detail.map(str::to_string),
            controller: refused.controller,
            file_ids: refused.file_ids,
        };
        self.send(att, re, op);
    }

    /// r9 (§R9.8): welcomes the connected attachment `att` admitted through
    /// `atem-ch1` (the channel's `hello` was judged by the r9 admission),
    /// the only way an attachment is welcomed. Returns its new
    /// `controller_session` and the authorization left. Refused:
    /// `unauthorized` for an attachment it doesn't know, `busy` once the
    /// journal halted (r8 §I) or the host's counters ran out,
    /// `invalid_request` for one welcomed already, `paused` past the
    /// authorization deadline. A principal welcomed with `control` is
    /// confirmed (r8 §H).
    pub fn welcome_r9(&mut self, att: &str, now: u64) -> Result<(String, u64), ErrorCode> {
        self.tick(now);
        let Some(a) = self.attachments.get(att) else {
            return Err(ErrorCode::Unauthorized);
        };
        if self.journal_halted || self.halted {
            return Err(ErrorCode::Busy);
        }
        if a.welcomed() {
            return Err(ErrorCode::InvalidRequest);
        }
        if self.now >= a.authorization_deadline {
            return Err(ErrorCode::Paused);
        }
        let ms_left = a.authorization_deadline - self.now;
        let controller_session = self.new_id();
        self.attachments.get_mut(att).unwrap().controller_session =
            Some(controller_session.clone());
        if self.attachments[att].can(Permission::Control) {
            let principal = self.attachments[att].principal.clone();
            self.confirm(&principal);
        }
        Ok((controller_session, ms_left))
    }

    /// The principal attachment `att` speaks for.
    pub fn attachment_principal(&self, att: &str) -> Option<&str> {
        self.attachments.get(att).map(|a| a.principal.as_str())
    }

    /// The pending effects (r9 admission's `welcome_r9` and fences).
    pub fn take_effects(&mut self) -> Vec<Effect> {
        self.take()
    }

    /// Checks shared by every request after `welcome`. After a journal halt
    /// every request is `busy`, on a welcomed attachment or not (r8 §I).
    fn admit_request(&self, att: &str) -> Checked {
        let a = &self.attachments[att];
        if self.journal_halted {
            return Err(ErrorCode::Busy);
        }
        if !a.welcomed() {
            // Nothing is served before `welcome` (§3).
            return Err(ErrorCode::UnsupportedVersion);
        }
        if self.halted {
            return Err(ErrorCode::Busy);
        }
        if self.now >= a.authorization_deadline {
            return Err(ErrorCode::Paused);
        }
        Ok(())
    }

    fn on_session(&mut self, att: &str, m: SessionMessage) {
        let re = Some(m.id.clone());
        let result = self.admit_request(att).and_then(|()| match m.op {
            Op::List {} => self.list(att, re.clone()),
            Op::Acquire { binding, takeover } => self.acquire(att, re.clone(), &binding, takeover),
            Op::Renew { binding } => self.on_renew(att, re.clone(), &binding),
            Op::Release { binding } => self.on_release(att, re.clone(), &binding),
            Op::Submit {
                binding,
                request_id,
                kind,
                payload,
                acquire,
                takeover,
                expected_controller,
                deliver,
            } => {
                let send = SendParams {
                    acquire,
                    takeover,
                    expected_controller,
                    deliver,
                };
                self.submit_session(att, re.clone(), &binding, &request_id, kind, payload, send)
            }
            Op::ReceiptQuery {
                binding,
                request_ids,
            } => self.receipt_query(att, re.clone(), &binding, &request_ids),
            Op::FileOpen { binding, file } => {
                self.file_request(att, m.id, &binding, FileRequest::Open(file))
            }
            Op::FilePut {
                binding,
                file_id,
                offset,
                data,
            } => {
                let put = FileRequest::Put {
                    file_id,
                    offset,
                    data,
                };
                self.file_request(att, m.id, &binding, put)
            }
            Op::FileDrop { binding, file_id } => {
                self.file_request(att, m.id, &binding, FileRequest::Drop { file_id })
            }
            Op::FileGet {
                binding,
                file_id,
                offset,
            } => self.file_request(att, m.id, &binding, FileRequest::Get { file_id, offset }),
            // Host-to-client ops are not requests.
            _ => Err(ErrorCode::UnsupportedVersion),
        });
        if let Err(code) = result {
            self.refuse(att, re, code);
        }
        self.refused = Refused::default();
    }

    // ── A prompt's files (§6 "Files") ──

    /// Who may prompt a session may add files for it: `control`, no lease.
    /// An own device that sees its chat may read a message's, also once the
    /// session ended (`file_get`).
    fn file_request(
        &mut self,
        att: &str,
        re: String,
        b: &Binding,
        request: FileRequest,
    ) -> Checked {
        let state = self.check_binding(att, b)?.state;
        let a = &self.attachments[att];
        let reads = matches!(request, FileRequest::Get { .. });
        let may = match reads {
            true => a.is_own_device(),
            false => a.can(Permission::Control),
        };
        if !may {
            return Err(ErrorCode::Forbidden);
        }
        // A `file_open`'s fields are the store's to check.
        if let FileRequest::Put { file_id, .. }
        | FileRequest::Drop { file_id }
        | FileRequest::Get { file_id, .. } = &request
            && !wire::is_uuid_v4(file_id)
        {
            return Err(ErrorCode::InvalidRequest);
        }
        let ends = matches!(request, FileRequest::Drop { .. });
        if state != SessionState::Running && !ends && !reads {
            return Err(ErrorCode::SessionClosed);
        }
        self.out.push(Effect::File {
            attachment: att.to_string(),
            re,
            session_id: b.target.session_id.clone(),
            principal: a.principal.clone(),
            request,
        });
        Ok(())
    }

    /// The runtime's answer to an [`Effect::File`]: `file_state` or
    /// `file_data`.
    pub fn file_answer(
        &mut self,
        att: &str,
        re: String,
        answer: Result<Op, (ErrorCode, &'static str)>,
    ) -> Vec<Effect> {
        match answer {
            Ok(op) => self.send(att, Some(re), op),
            Err((code, detail)) => self.error(att, Some(re), code, Some(detail)),
        }
        self.take()
    }

    /// `principal` uploaded `file_id` for the session `sid`: its prompts may
    /// name it, until `file_gone`.
    pub fn file_ready(&mut self, sid: &str, file_id: &str, principal: &str) {
        self.files
            .entry(sid.to_string())
            .or_default()
            .insert(file_id.to_string(), principal.to_string());
    }

    /// `file_id` is no longer on this host.
    pub fn file_gone(&mut self, sid: &str, file_id: &str) {
        if let Some(files) = self.files.get_mut(sid) {
            files.remove(file_id);
            if files.is_empty() {
                self.files.remove(sid);
            }
        }
    }

    /// The binding names this host, this attachment and a live session the
    /// attachment may see. Mismatches never reveal current values.
    fn check_binding(&self, att: &str, b: &Binding) -> Checked<&Session> {
        let a = &self.attachments[att];
        if b.attachment_gen != att || !self.same_host(&b.target) {
            return Err(ErrorCode::StaleTarget);
        }
        let s = self
            .sessions
            .get(&b.target.session_id)
            .filter(|_| a.can(Permission::View))
            .ok_or(ErrorCode::UnknownSession)?;
        if s.spec.process_gen != b.target.process_gen {
            return Err(ErrorCode::StaleTarget);
        }
        Ok(s)
    }

    /// A mutation needs `control`, the current lease held by this attachment
    /// at exactly `lease_epoch`, and a running session.
    fn check_mutation(&self, att: &str, s: &Session, lease_epoch: Option<u64>) -> Checked {
        if !self.attachments[att].can(Permission::Control) {
            return Err(ErrorCode::Forbidden);
        }
        // A session that no longer accepts work says so, whatever the lease.
        if s.state != SessionState::Running {
            return Err(ErrorCode::SessionClosed);
        }
        if !self.lease_live(att, s, lease_epoch) {
            return Err(ErrorCode::StaleLease);
        }
        Ok(())
    }

    /// `att` holds `s`'s lease at exactly `lease_epoch` and it hasn't expired.
    fn lease_live(&self, att: &str, s: &Session, lease_epoch: Option<u64>) -> bool {
        s.lease.as_ref().is_some_and(|l| {
            l.attachment == att && Some(s.lease_epoch) == lease_epoch && self.now < l.deadline
        })
    }

    // ── Registry (§4) ──

    fn descriptor(&self, s: &Session) -> Descriptor {
        let mut capabilities = vec!["terminal-v1".to_string()];
        if s.spec.chat {
            capabilities.push("chat-v1".into());
        }
        Descriptor {
            session_id: s.spec.session_id.clone(),
            process_gen: s.spec.process_gen.clone(),
            provider: s.spec.provider.clone(),
            cwd_label: s.spec.cwd_label.clone(),
            state: s.state,
            activity: s.activity,
            activity_since: s.activity_since,
            controller: s.lease.as_ref().map(|l| Controller {
                controller_session: l.controller_session.clone(),
                lease_epoch: s.lease_epoch,
            }),
            capabilities,
            created_at: s.created_at,
            model: s.spec.model.clone(),
            models: s.spec.models.clone(),
            sign_in: s.spec.sign_in.then(|| wire::SIGN_IN_NEEDED.to_string()),
            // Per viewer, from the runtime's chat history: filled in as each
            // attachment's copy is sent (`session.last_message`).
            last_message: None,
            // The group it belongs to (designs/groups.md §4).
            group_id: self.session_group(&s.spec.session_id).map(str::to_string),
        }
    }

    fn next_seq(&mut self, att: &str) -> Option<u64> {
        let a = self.attachments.get_mut(att)?;
        let next = a.registry_seq.unwrap_or(0).checked_add(1);
        match next.filter(|n| *n <= MAX_SAFE_INTEGER) {
            Some(n) => {
                a.registry_seq = Some(n);
                Some(n)
            }
            None => {
                self.halted = true;
                None
            }
        }
    }

    /// `list` subscribes the attachment: a snapshot now, changes after it.
    fn list(&mut self, att: &str, re: Option<String>) -> Checked {
        if !self.attachments[att].can(Permission::View) {
            return Err(ErrorCode::Forbidden);
        }
        if !self.send_snapshot(att, re) {
            return Err(ErrorCode::Busy);
        }
        // Catch-up: every pending approval and active rule set, after the
        // snapshot.
        self.approvals_catch_up(att, |_| true);
        Ok(())
    }

    /// The pending approvals (in their opening order), then the active
    /// session rules (r7.2), of the sessions `of` names, to `att` when it
    /// may answer them (`control`; r9's filter leaves out what its scope
    /// or ops don't cover): after a `list`'s snapshot, of every session;
    /// after a rescope, of each session it came to see, whose approvals it
    /// had dropped or never got (§4 "Scope gap").
    fn approvals_catch_up(&mut self, att: &str, of: impl Fn(&str) -> bool) {
        if !self
            .attachments
            .get(att)
            .is_some_and(|a| a.can(Permission::Control))
        {
            return;
        }
        let mut pending: Vec<&Approval> = self
            .approvals
            .values()
            .filter(|a| a.handed_off.is_none() && of(&a.request.session_id))
            .collect();
        pending.sort_by_key(|a| a.order);
        let requests: Vec<ApprovalRequest> =
            pending.into_iter().map(|a| a.request.clone()).collect();
        for r in requests {
            self.send(att, None, Op::ApprovalRequest(r));
        }
        let rules: Vec<Op> = self
            .rules
            .iter()
            .filter(|(sid, (_, r))| !r.is_empty() && of(sid))
            .map(|(sid, (process_gen, r))| Op::ApprovalRules {
                session_id: sid.clone(),
                process_gen: process_gen.clone(),
                rules: r.clone(),
            })
            .collect();
        for op in rules {
            self.send(att, None, op);
        }
    }

    /// `att`'s registry snapshot (`sessions`) at its next `seq`: every
    /// session it may see (`sees_session`, the rule r9's filter applies to
    /// the snapshot too), as the reply to the `list` that `re` names, or
    /// unsolicited (no `re`) for an attachment that lost sight of a session
    /// (§4). `false` when its `seq` can't move (the journal halts).
    fn send_snapshot(&mut self, att: &str, re: Option<String>) -> bool {
        let sessions: Vec<Descriptor> = self
            .sessions
            .iter()
            .filter(|(sid, _)| self.sees_session(att, sid))
            .map(|(_, s)| self.descriptor(s))
            .collect();
        let Some(seq) = self.next_seq(att) else {
            return false;
        };
        let op = Op::Sessions {
            runtime_gen: self.ctx.runtime_gen.clone(),
            runtime_epoch: self.ctx.runtime_epoch,
            seq,
            sessions,
        };
        self.send(att, re, op);
        true
    }

    /// The group session `sid` belongs to now (its id; none: it belongs
    /// to none; designs/groups.md §4), what `groups` scopes are compared
    /// with (given before the session is registered too): one session's
    /// [`SessionHost::registry_rescope_all`].
    pub fn registry_rescope(&mut self, sid: &str, group: Option<String>) {
        self.registry_rescope_all(vec![(sid.to_string(), group)]);
    }

    /// The group each session belongs to now, for every session whose
    /// group changed at once (given before a session is registered too).
    /// Who may see them may have changed; for the sessions the host has,
    /// each subscribed viewer:
    /// - that saw one of them and doesn't any more is sent one unsolicited
    ///   `sessions` snapshot (no `re`) at its next `seq`, listing what it
    ///   sees now (those of them it came to see included): the session
    ///   leaves its list at once (§4, agreed with Astation, #120
    ///   7689564172);
    /// - else, that sees one now, is sent its descriptor (which names its
    ///   group);
    /// - else gets nothing.
    ///
    /// Then, to one that came to see any and may answer approvals, their
    /// pending approvals and active rules (`approvals_catch_up`): a session
    /// that comes back into sight brings back what its client dropped when
    /// it left.
    ///
    /// Its effects are taken with [`SessionHost::take_effects`].
    pub fn registry_rescope_all(&mut self, changes: Vec<(String, Option<String>)>) {
        let known: Vec<String> = changes
            .iter()
            .filter(|(sid, group)| self.session_group(sid) != group.as_deref())
            .map(|(sid, _)| sid.clone())
            .filter(|sid| self.sessions.contains_key(sid))
            .collect();
        let sight = |host: &Self, att: &str| -> Vec<bool> {
            known
                .iter()
                .map(|sid| host.sees_session(att, sid))
                .collect()
        };
        let before: Vec<(String, Vec<bool>)> = self
            .subscribers()
            .into_iter()
            .map(|a| {
                let saw = sight(self, &a);
                (a, saw)
            })
            .collect();
        for (sid, group) in changes {
            match group {
                Some(group) => self.session_groups.insert(sid, group),
                None => self.session_groups.remove(&sid),
            };
        }
        for (att, saw) in before {
            let sees = sight(self, &att);
            let picked = |pick: fn(bool, bool) -> bool| -> Vec<&String> {
                known
                    .iter()
                    .zip(saw.iter().zip(&sees))
                    .filter(|(_, (saw, sees))| pick(**saw, **sees))
                    .map(|(sid, _)| sid)
                    .collect()
            };
            let gained = picked(|saw, sees| !saw && sees);
            if saw.iter().zip(&sees).any(|(saw, sees)| *saw && !*sees) {
                self.send_snapshot(&att, None);
            } else {
                for sid in picked(|_, sees| sees) {
                    let descriptor = self.descriptor(&self.sessions[sid]);
                    self.send_descriptor(&att, &descriptor);
                }
            }
            if !gained.is_empty() {
                self.approvals_catch_up(&att, |sid| gained.iter().any(|g| *g == sid));
            }
        }
    }

    /// The session's descriptor again to the subscribed viewers `to` names
    /// that may see it, though the host's part of it didn't change: the
    /// runtime's per-viewer `last_message` did for them
    /// (`session.last_message`). Its effects are taken with
    /// [`SessionHost::take_effects`].
    pub fn registry_resend_where(&mut self, sid: &str, to: impl Fn(&str) -> bool) {
        self.registry_changed_where(sid, to);
    }

    /// The attachments subscribed to the registry (`list`) that may view.
    pub fn registry_subscribers(&self) -> Vec<String> {
        self.subscribers()
    }

    /// Sends the session's complete new descriptor to every subscribed
    /// viewer that may see it.
    fn registry_changed(&mut self, sid: &str) {
        self.registry_changed_where(sid, |_| true);
    }

    /// `registry_changed`, to the subscribed viewers `to` names; each in its
    /// own sequence. Every `session_changed` goes through here: one goes
    /// only to an attachment that may see the session (`sees_session`), so
    /// none out of its scope spends a `seq` of its (§4).
    fn registry_changed_where(&mut self, sid: &str, to: impl Fn(&str) -> bool) {
        let Some(descriptor) = self.sessions.get(sid).map(|s| self.descriptor(s)) else {
            return;
        };
        let viewers: Vec<String> = self
            .subscribers()
            .into_iter()
            .filter(|a| self.sees_session(a, sid) && to(a))
            .collect();
        for att in viewers {
            self.send_descriptor(&att, &descriptor);
        }
    }

    /// `descriptor` to `att` as a `session_changed`, at its next `seq`.
    fn send_descriptor(&mut self, att: &str, descriptor: &Descriptor) {
        let Some(seq) = self.next_seq(att) else {
            return;
        };
        let op = Op::SessionChanged {
            runtime_gen: self.ctx.runtime_gen.clone(),
            runtime_epoch: self.ctx.runtime_epoch,
            seq,
            descriptor: descriptor.clone(),
        };
        self.send(att, None, op);
    }

    // ── Leases (§5) ──

    fn lease_reply(&mut self, att: &str, re: Option<String>, b: &Binding) {
        let s = &self.sessions[&b.target.session_id];
        let l = s.lease.as_ref().expect("replying for a held lease");
        let binding = Binding {
            lease_epoch: Some(s.lease_epoch),
            ..b.clone()
        };
        let ms_left = l.deadline.saturating_sub(self.now);
        self.send(att, re, Op::Lease { binding, ms_left });
    }

    fn lease_changed(&mut self, sid: &str, reason: LeaseChangeReason, except: Option<&str>) {
        let s = &self.sessions[sid];
        let op = Op::LeaseChanged {
            session_id: sid.to_string(),
            process_gen: s.spec.process_gen.clone(),
            controller: s.lease.as_ref().map(|l| Controller {
                controller_session: l.controller_session.clone(),
                lease_epoch: s.lease_epoch,
            }),
            lease_epoch: s.lease_epoch,
            reason,
        };
        let viewers: Vec<String> = self
            .attachments
            .iter()
            .filter(|(id, a)| {
                a.welcomed() && a.can(Permission::View) && Some(id.as_str()) != except
            })
            .map(|(id, _)| id.clone())
            .collect();
        for att in viewers {
            self.send(&att, None, op.clone());
        }
    }

    /// Ends the held lease (new epoch, input epoch bumped first so queued
    /// remote bytes are dropped) and tells viewers.
    fn end_lease(&mut self, sid: &str, reason: LeaseChangeReason, except: Option<&str>) {
        let Some(s) = self.sessions.get_mut(sid) else {
            return;
        };
        if s.lease.take().is_none() {
            return;
        }
        s.input_epoch += 1;
        // Within the reservation: a grant reserves its own revocation epoch.
        s.lease_epoch += 1;
        self.lease_changed(sid, reason, except);
        self.registry_changed(sid);
        // Pending approvals stay: an attachment with `control` may still
        // answer them.
    }

    /// Makes sure epochs up to `need` are durably reserved.
    fn reserve_epochs(&mut self, sid: &str, need: u64) -> bool {
        if need <= self.sessions[sid].epochs_reserved {
            return true;
        }
        let Some(reserved) = need
            .checked_add(LEASE_EPOCH_BLOCK)
            .filter(|r| *r <= MAX_SAFE_INTEGER)
        else {
            self.halted = true;
            return false;
        };
        let record = Record::LeaseEpochs {
            session_id: sid.to_string(),
            reserved,
        };
        if !self.append(record) {
            return false;
        }
        self.sessions.get_mut(sid).unwrap().epochs_reserved = reserved;
        self.lease_floors.insert(sid.to_string(), reserved);
        true
    }

    fn acquire(&mut self, att: &str, re: Option<String>, b: &Binding, takeover: bool) -> Checked {
        let s = self.check_binding(att, b)?;
        if !self.attachments[att].can(Permission::Control) {
            return Err(ErrorCode::Forbidden);
        }
        if s.state != SessionState::Running {
            return Err(ErrorCode::SessionClosed);
        }
        let controller = self.attachments[att].controller_session.clone().unwrap();
        let held = s
            .lease
            .as_ref()
            .map(|l| (l.attachment.clone(), l.controller_session.clone()));
        // The grant's epoch and the epoch that will end it.
        let need = s.lease_epoch + 2;
        let previous = match held {
            // Repeat acquire: the current lease, unchanged.
            Some((holder, _)) if holder == att => {
                self.lease_reply(att, re, b);
                return Ok(());
            }
            Some((_, c)) if c == controller => return Err(ErrorCode::StaleLease),
            Some((_, c)) if !takeover => {
                // r8 §F: every `lease_held` names the holder.
                self.refused.controller = Some(Controller {
                    controller_session: c,
                    lease_epoch: need - 2,
                });
                return Err(ErrorCode::LeaseHeld);
            }
            Some((holder, _)) => Some(holder),
            None => None,
        };
        let sid = b.target.session_id.clone();
        if !self.reserve_epochs(&sid, need) {
            return Err(ErrorCode::Busy);
        }
        self.grant(att, &sid, previous.is_some());
        self.lease_reply(att, re, b);
        self.lease_announced(&sid, previous.is_some(), Some(att));
        // A takeover keeps pending approvals: the new holder saw them (they
        // follow every snapshot) and answers under its own epoch.
        Ok(())
    }

    /// Gives `att` the lease of `sid` (epochs reserved): a new epoch, and a
    /// new input epoch when it was taken from another holder.
    fn grant(&mut self, att: &str, sid: &str, takeover: bool) {
        let controller = self.attachments[att].controller_session.clone().unwrap();
        let principal = self.attachments[att].principal.clone();
        let deadline = self
            .now
            .saturating_add(LEASE_MS)
            .min(self.attachments[att].authorization_deadline);
        let s = self.sessions.get_mut(sid).unwrap();
        if takeover {
            s.input_epoch += 1;
        }
        s.lease_epoch += 1;
        s.lease = Some(Lease {
            attachment: att.to_string(),
            principal,
            controller_session: controller,
            deadline,
        });
    }

    fn lease_announced(&mut self, sid: &str, takeover: bool, except: Option<&str>) {
        let reason = if takeover {
            LeaseChangeReason::Takeover
        } else {
            LeaseChangeReason::Granted
        };
        self.lease_changed(sid, reason, except);
        self.registry_changed(sid);
    }

    fn holds(&self, att: &str, b: &Binding) -> Checked<()> {
        let s = self.check_binding(att, b)?;
        if self.lease_live(att, s, b.lease_epoch) {
            Ok(())
        } else {
            Err(ErrorCode::StaleLease)
        }
    }

    /// Renews only the live lease at its epoch; never re-acquires.
    fn on_renew(&mut self, att: &str, re: Option<String>, b: &Binding) -> Checked {
        self.holds(att, b)?;
        if !self.attachments[att].can(Permission::Control) {
            return Err(ErrorCode::Forbidden);
        }
        let deadline = self
            .now
            .saturating_add(LEASE_MS)
            .min(self.attachments[att].authorization_deadline);
        let s = self.sessions.get_mut(&b.target.session_id).unwrap();
        s.lease.as_mut().unwrap().deadline = deadline;
        self.lease_reply(att, re, b);
        Ok(())
    }

    fn on_release(&mut self, att: &str, re: Option<String>, b: &Binding) -> Checked {
        self.holds(att, b)?;
        self.end_lease(&b.target.session_id, LeaseChangeReason::Released, Some(att));
        self.send(att, re, Op::LeaseReleased {});
        Ok(())
    }

    // ── Submissions and receipts (§6) ──

    #[allow(clippy::too_many_arguments)]
    fn submit_session(
        &mut self,
        att: &str,
        re: Option<String>,
        b: &Binding,
        request_id: &str,
        kind: ReceiptKind,
        payload: Value,
        send: SendParams,
    ) -> Checked {
        self.submit(att, Reply::Session(re), b, request_id, kind, payload, send)
    }

    /// r8 §F field rules of the admission parameters: `None` for the r7 form
    /// (none present), else whether a takeover was confirmed and of which
    /// lease. Refused `invalid_request`, nothing recorded. Beside an approval
    /// answer they are r7's removed `acquire` (§G): `unsupported_version`.
    fn send_rules(
        &self,
        kind: ReceiptKind,
        b: &Binding,
        send: &SendParams,
    ) -> Checked<Option<Option<Controller>>> {
        if !send.any() {
            return Ok(None);
        }
        if kind == ReceiptKind::Approval {
            return Err(ErrorCode::UnsupportedVersion);
        }
        let valid = send.acquire == Some(true)
            && send.takeover.is_none_or(|t| t)
            && send.takeover.is_some() == send.expected_controller.is_some()
            && b.lease_epoch.is_none()
            && kind == ReceiptKind::Prompt;
        if !valid {
            return Err(ErrorCode::InvalidRequest);
        }
        Ok(Some(send.expected_controller.clone()))
    }

    /// r8 §F ownership at this instant (expiry already applied by the tick
    /// that came with the message), never as a client last displayed it.
    /// `expected` is `Some` for a confirmed takeover.
    fn lease_plan(
        &mut self,
        att: &str,
        sid: &str,
        expected: Option<&Controller>,
    ) -> Checked<LeasePlan> {
        let controller = self.attachments[att].controller_session.clone();
        let s = &self.sessions[sid];
        let Some(l) = &s.lease else {
            // Nobody's control is taken: a grant, with or without takeover.
            return Ok(LeasePlan::Grant);
        };
        if l.attachment == att {
            return Ok(LeasePlan::Own);
        }
        if Some(&l.controller_session) == controller.as_ref() {
            return Err(ErrorCode::StaleLease);
        }
        let current = Controller {
            controller_session: l.controller_session.clone(),
            lease_epoch: s.lease_epoch,
        };
        if expected == Some(&current) {
            return Ok(LeasePlan::Takeover);
        }
        // Held by another; no takeover, or one confirmed against a lease
        // that is no longer the holder's.
        self.refused.controller = Some(current);
        Err(ErrorCode::LeaseHeld)
    }

    /// §6 admission, with r8's §F acquire (`send`) and §I persistence.
    /// `reply` is how the submitter hears about it: session `receipt`s, or
    /// chat-v1 ops for a chat `submit`.
    #[allow(clippy::too_many_arguments)]
    fn submit(
        &mut self,
        att: &str,
        reply: Reply,
        b: &Binding,
        request_id: &str,
        kind: ReceiptKind,
        payload: Value,
        send: SendParams,
    ) -> Checked {
        // R9.14 item 2: the `host-work` principal submits only with its
        // provenance (`submit_host_work`), and only it carries one.
        if is_host_work(&self.attachments[att].principal) != self.admitting.is_some() {
            return Err(ErrorCode::InvalidRequest);
        }
        // Host work's is refused with its text, below.
        let shell = kind == ReceiptKind::Prompt
            && self.admitting.is_none()
            && chat_command::is_one(&payload);
        if shell {
            self.check_command(request_id)?;
        }
        self.check_binding(att, b)?;
        // `deliver` (session-v1 §6): a mode this host takes (`queue`,
        // `chat.queue`; any other value is refused) and only beside a
        // prompt; field rules as §F's are (`invalid_request`, before any
        // lease state).
        let queue = match send.deliver.as_deref() {
            None => false,
            Some(value) => match wire::Deliver::parse(value) {
                Some(wire::Deliver::Queue) if kind == ReceiptKind::Prompt => true,
                _ => return Err(ErrorCode::InvalidRequest),
            },
        };
        let files = match payload.get(wire::FILES_FIELD) {
            Some(files) if kind == ReceiptKind::Prompt => {
                let ids = wire::file_ids(files).filter(|ids| check_file_ids(ids));
                ids.ok_or(ErrorCode::InvalidRequest)?
            }
            _ => Vec::new(),
        };
        let acquire = self.send_rules(kind, b, &send)?;
        let digest =
            canonical::payload_digest(&payload).map_err(|_| ErrorCode::UnsupportedVersion)?;
        let host_work = is_host_work(&self.attachments[att].principal);
        // A request host-work withdrew while the refusal list was full: in
        // this run it is never admitted, whoever submits it.
        if self.unlisted.contains(request_id) {
            self.refused.detail = Some(DETAIL_REFUSAL_LIST_FULL);
            return Err(ErrorCode::Busy);
        }
        // R9.14 item 4: a request host-work withdrew before it was
        // journaled gets the `rejected` receipt its refusal-list entry
        // records instead of running (no lease, nothing recorded); the
        // entry is host-work's (item 7 below).
        if let Some(r) = self.listed.get(request_id) {
            if !host_work || r.target != b.target || r.kind != kind || r.payload_digest != digest {
                return Err(ErrorCode::RequestIdReused);
            }
            let stored = refused_stored(r, 0);
            self.report_stored(att, reply, stored);
            return Ok(());
        }
        if let Some(e) = self.receipts.get(request_id) {
            let st = &e.stored;
            // R9.14 item 7: recorded under another submitter, where either
            // is the `host-work` principal, it is reused even with every
            // immutable value equal (between any others, §6 as before).
            if by_host_work(st) != host_work
                || st.target != b.target
                || st.kind != kind
                || st.payload_digest != digest
            {
                return Err(ErrorCode::RequestIdReused);
            }
            // Same request, whatever flags it carries: the recorded state,
            // no lease, no re-execution.
            self.report_state(att, reply, request_id);
            return Ok(());
        }
        let sid = b.target.session_id.clone();
        let answer = match kind {
            ReceiptKind::Approval => {
                Some(ApprovalAnswer::parse(&payload).map_err(|_| ErrorCode::UnsupportedVersion)?)
            }
            _ => None,
        };
        // A command of the agent's own: at once, whatever its `deliver`, and
        // only from who may send one.
        let text = payload["text"].as_str().unwrap_or_default();
        let command =
            kind == ReceiptKind::Prompt && !host_work && crate::chat::session::is_command(text);
        if command && !files.is_empty() {
            return Err(ErrorCode::InvalidRequest);
        }
        if command && !self.attachments[att].may_command() {
            return Err(ErrorCode::Forbidden);
        }
        let message = queue && !command;
        let mut plan = None;
        if let Some(expected) = &acquire {
            // §F: `control`, a session that accepts work and runs chat, then
            // ownership, then the prompt's static checks.
            if !self.attachments[att].can(Permission::Control) {
                return Err(ErrorCode::Forbidden);
            }
            let s = &self.sessions[&sid];
            if s.state != SessionState::Running {
                return Err(ErrorCode::SessionClosed);
            }
            if !s.spec.chat {
                self.refused.detail = Some(DETAIL_NO_CHAT);
                return Err(ErrorCode::Busy);
            }
            plan = Some(match self.lease_principal(&sid) {
                // Nobody takes a task over to send a message (§J).
                Some(holder) if message && is_host_work(holder) => LeasePlan::Without,
                _ => self.lease_plan(att, &sid, expected.as_ref())?,
            });
            let clean = match command {
                // Judged at its door.
                _ if shell => Ok(text),
                true => crate::chat::session::clean_command(text),
                false => crate::chat::session::clean_prompt(text, !files.is_empty()),
            };
            if let Err(why) = clean {
                self.refused.detail = Some(why);
                return Err(ErrorCode::InvalidRequest);
            }
        } else if matches!(
            kind,
            ReceiptKind::ApprovalRuleRevoke | ReceiptKind::Approval
        ) {
            // r7.3 revoke and r8 §G answer: `control` and a running session;
            // the lease is neither needed nor checked (a stale or foreign
            // `lease_epoch` is ignored), and they never take, renew or move
            // it, nor fence the holder's queued input.
            if !self.attachments[att].can(Permission::Control) {
                return Err(ErrorCode::Forbidden);
            }
            if self.sessions[&sid].state != SessionState::Running {
                return Err(ErrorCode::SessionClosed);
            }
        } else {
            self.check_mutation(att, &self.sessions[&sid], b.lease_epoch)?;
        }
        if let Some(answer) = &answer {
            if !self.answerable(&b.target, answer) {
                return Err(ErrorCode::StaleTarget);
            }
            // The card stays: nothing is recorded.
            let approval = &self.approvals[&answer.approval_id];
            if let Err(why) = approval.request.check(answer) {
                self.refused.detail = Some(why);
                return Err(ErrorCode::InvalidRequest);
            }
            // Codex takes blanks for no answer.
            let later = approval.request.tool == codex::async_questions::TOOL;
            let codexs = later || approval.request.tool == codex::questions::TOOL;
            let mut texts = answer
                .answers
                .iter()
                .flatten()
                .filter_map(|a| a.text.as_deref());
            if codexs && texts.any(codex::questions::is_blank) {
                self.refused.detail = Some(AnswerProblem::TextEmpty.detail());
                return Err(ErrorCode::InvalidRequest);
            }
            // What a no to Codex's plan says goes in as a prompt.
            let prompt = (approval.request.tool == codex::plan::TOOL)
                .then_some(answer.message.as_deref())
                .flatten();
            if let Some(Err(why)) = prompt.map(|p| crate::chat::session::clean_prompt(p, false)) {
                self.refused.detail = Some(why);
                return Err(ErrorCode::InvalidRequest);
            }
            // No answer goes behind a stuck one, but an Escape may end the question:
            // the worker sees whether it would.
            let blank = answer
                .message
                .as_deref()
                .is_none_or(codex::questions::is_blank);
            let escape = answer.decision == wire::ApprovalDecision::Deny && blank;
            let ends = |why: &&str| escape && *why == DETAIL_ANSWER_STUCK;
            if let Some(busy) = approval.busy.filter(|why| !ends(why)) {
                self.refused.detail = Some(busy);
                return Err(ErrorCode::Busy);
            }
            // An answer to a question Codex doesn't wait for goes in as a
            // message, but isn't kept as one: what is in its way now refuses it.
            let message = later && (answer.answers.is_some() || answer.message.is_some());
            let reason = self.sessions[&sid].reason.filter(|_| message);
            if let Some(detail) = reason.and_then(WaitReason::refuses_an_answer) {
                self.refused.detail = Some(detail);
                return Err(ErrorCode::Busy);
            }
        }
        if kind == ReceiptKind::ApprovalRuleRevoke {
            let revoke = RuleRevoke::parse(&payload).map_err(|_| ErrorCode::UnsupportedVersion)?;
            if !self.rule_active(&b.target, &revoke.rule_id) {
                return Err(ErrorCode::StaleTarget);
            }
        }
        // Its files are all here, sent by whoever names them for this very
        // session; else nothing is recorded and no lease moves.
        if !files.is_empty() {
            let principal = &self.attachments[att].principal;
            let ready = self.files.get(&sid);
            let missing: Vec<String> = files
                .iter()
                .filter(|id| ready.and_then(|r| r.get(*id)) != Some(principal))
                .cloned()
                .collect();
            if !missing.is_empty() {
                self.refused.file_ids = missing;
                return Err(ErrorCode::FilesNotReady);
            }
        }
        // §J: a chat message waits while the agent can't take it, or behind
        // others. What is never kept is refused then: `busy` with why, nothing
        // recorded, no lease moved (the sender keeps its text).
        let s = &self.sessions[&sid];
        let busy = match (message, kind) {
            (true, _) => (s.kept.len() >= MAX_MESSAGES_WAITING).then_some(DETAIL_TOO_MANY_WAIT),
            (false, ReceiptKind::Prompt | ReceiptKind::Model) => {
                // Host work has its own order: a rollback goes first.
                let prompt = kind == ReceiptKind::Prompt && !host_work;
                let others = prompt && !s.kept.is_empty();
                let reason = match self.door.filter(|_| shell) {
                    Some(door) => door.busy,
                    None => s.reason.and_then(|r| r.refusal(command)),
                };
                reason.or(others.then_some(DETAIL_MESSAGES_WAIT))
            }
            _ => None,
        };
        // One the agent would refuse anyway goes there at once, to hear why.
        let waits = message
            && (s.reason.is_some() || !s.kept.is_empty() || self.dispatch_held())
            && crate::chat::session::clean_prompt(text, !files.is_empty()).is_ok();
        if let Some(detail) = busy {
            self.refused.detail = Some(detail);
            return Err(ErrorCode::Busy);
        }
        let held = self.by_session.get(&sid).map_or(0, BTreeSet::len);
        if held >= self.config.max_receipts_per_session {
            return Err(ErrorCode::ReceiptLimit);
        }
        // A message that waits is none: the session's own limit holds it (§J).
        let waits_still = |s: &Stored| s.queue && s.state == ReceiptState::Accepted;
        let in_flight = self
            .receipts
            .values()
            .filter(|e| e.submitted_by.as_deref() == Some(att))
            .filter(|e| !journal::is_final(e.stored.state) && !waits_still(&e.stored))
            .count();
        if in_flight >= MAX_IN_FLIGHT {
            return Err(ErrorCode::Busy);
        }
        let updated_at = self.wall();
        let moves = matches!(plan, Some(LeasePlan::Grant | LeasePlan::Takeover));
        // §F step 9: a grant or takeover reserves its epochs durably first.
        if moves {
            let need = self.sessions[&sid].lease_epoch + 2;
            if !self.reserve_epochs(&sid, need) {
                if !self.journal_halted {
                    return Err(ErrorCode::Busy); // counters exhausted
                }
                return self.admission_failed(request_id, &b.target, kind, &digest, updated_at);
            }
        }
        let principal = self.attachments[att].principal.clone();
        let control_gen = self.principal(&principal).control_gen;
        let record = Record::Accepted {
            request_id: request_id.to_string(),
            target: b.target.clone(),
            kind,
            payload_digest: digest.clone(),
            payload: payload.clone(),
            updated_at,
            principal: principal.clone(),
            control_gen,
            provenance: self.admitting.clone(),
            queue: message,
        };
        // §I.1: accepted only once durable; only then does anything act.
        if !self.append(record) {
            return self.admission_failed(request_id, &b.target, kind, &digest, updated_at);
        }
        let order = self.next_order;
        self.next_order += 1;
        let stored = Stored {
            request_id: request_id.to_string(),
            target: b.target.clone(),
            kind,
            payload_digest: digest,
            payload: Some(payload),
            state: ReceiptState::Accepted,
            detail: None,
            updated_at,
            result: None,
            order,
            principal,
            control_gen,
            provenance: self.admitting.clone(),
            queue: message,
            turn: None,
        };
        let kept = waits.then(|| Kept::of(&stored));
        let chat = match &reply {
            Reply::Chat { conversation_id } => Some(conversation_id.clone()),
            Reply::Session(_) => None,
        };
        self.index(&b.target.session_id, request_id);
        self.receipts.insert(
            request_id.to_string(),
            Entry {
                stored,
                submitted_by: Some(att.to_string()),
                observe_deadline: None,
                chat,
                turn_id: None,
                at_once: queue || command || shell,
                last_run: false,
                on_its_way: false,
                shell,
            },
        );
        if !files.is_empty() {
            self.out.push(Effect::FilesNamed {
                session_id: sid.clone(),
                file_ids: files,
            });
        }
        // §F step 11: only now the lease moves, then the reply carries it.
        if moves {
            let takeover = plan == Some(LeasePlan::Takeover);
            self.grant(att, &sid, takeover);
            self.lease_announced(&sid, takeover, Some(att));
        }
        match (plan.filter(|p| *p != LeasePlan::Without), reply) {
            (Some(_), Reply::Session(re)) => {
                let s = &self.sessions[&sid];
                let l = s.lease.as_ref().expect("an admitted Send holds the lease");
                let mut receipt = self.render(&self.receipts[request_id].stored);
                receipt.lease = Some(ReceiptLease {
                    lease_epoch: s.lease_epoch,
                    ms_left: l.deadline.saturating_sub(self.now),
                });
                self.send(att, re, Op::Receipt(receipt));
            }
            (Some(_), Reply::Chat { conversation_id }) => {
                let s = &self.sessions[&sid];
                let l = s.lease.as_ref().expect("an admitted Send holds the lease");
                let lease = ReceiptLease {
                    lease_epoch: s.lease_epoch,
                    ms_left: l.deadline.saturating_sub(self.now),
                };
                self.out.push(Effect::Chat {
                    attachment: att.to_string(),
                    conversation_id,
                    session_id: sid.clone(),
                    reply: ChatReply::Accepted {
                        request_id: request_id.to_string(),
                        lease: Some(lease),
                    },
                });
            }
            (_, reply) => self.report_state(att, reply, request_id),
        }
        let Some(kept) = kept else {
            self.schedule(request_id);
            return Ok(());
        };
        if let Some(s) = self.sessions.get_mut(&sid) {
            s.kept.push(kept);
        }
        self.out.push(Effect::Waiting {
            session_id: sid.clone(),
            request_id: request_id.to_string(),
        });
        self.give_kept(&sid);
        Ok(())
    }

    /// §I.2: an admission write failed (the journal halted). Nothing moved,
    /// nothing was recorded or scheduled. The refusal goes on the refusal
    /// list before the reply (`busy`, "acceptance not recorded"); if even
    /// that can't be written, the link is closed without a reply (§I.4).
    fn admission_failed(
        &mut self,
        request_id: &str,
        target: &Target,
        kind: ReceiptKind,
        digest: &str,
        updated_at: u64,
    ) -> Checked {
        let refusal = Refusal {
            request_id: request_id.to_string(),
            target: target.clone(),
            kind,
            payload_digest: digest.to_string(),
            updated_at,
            detail: None,
            // A `host-work` prompt's, so the restart's receipt carries it.
            provenance: self.admitting.clone(),
        };
        match self.journal.record_refusal(refusal) {
            Ok(()) => self.refused.detail = Some(DETAIL_ACCEPTANCE_NOT_RECORDED),
            Err(_) => self.refused.close = true,
        }
        Err(ErrorCode::Busy)
    }

    /// Tells `att` the receipt of a request that isn't in `receipts` (one
    /// on this run's refusal list) on its channel.
    fn report_stored(&mut self, att: &str, reply: Reply, stored: Stored) {
        match reply {
            Reply::Session(re) => {
                let receipt = self.render(&stored);
                self.send(att, re, Op::Receipt(receipt));
            }
            Reply::Chat { conversation_id } => {
                let session_id = stored.target.session_id.clone();
                let reply = chat_reply(&Entry {
                    stored,
                    submitted_by: None,
                    observe_deadline: None,
                    chat: None,
                    turn_id: None,
                    at_once: false,
                    last_run: false,
                    on_its_way: false,
                    shell: false,
                });
                self.out.push(Effect::Chat {
                    attachment: att.to_string(),
                    conversation_id,
                    session_id,
                    reply,
                });
            }
        }
    }

    /// Tells `att` the request's current state on its channel.
    fn report_state(&mut self, att: &str, reply: Reply, rid: &str) {
        let e = &self.receipts[rid];
        match reply {
            Reply::Session(re) => {
                let receipt = self.render(&e.stored);
                self.send(att, re, Op::Receipt(receipt));
            }
            Reply::Chat { conversation_id } => {
                let reply = chat_reply(e);
                self.out.push(Effect::Chat {
                    attachment: att.to_string(),
                    conversation_id,
                    session_id: e.stored.target.session_id.clone(),
                    reply,
                });
            }
        }
    }

    /// Prompts paste one at a time per session (queued while another prompt
    /// executes); interrupt, stop and a `model` switch go at once (the
    /// runtime refuses a switch while a turn runs). So does a chat message
    /// that needn't wait: it goes into the executing prompt's turn, or, the
    /// agent ready, starts its own.
    fn schedule(&mut self, rid: &str) {
        let e = &self.receipts[rid];
        let sid = e.stored.target.session_id.clone();
        if self.keeps(&sid, rid) {
            self.give_kept(&sid);
            return;
        }
        if e.stored.kind != ReceiptKind::Prompt || (e.at_once && !self.dispatch_held()) {
            self.start(rid);
            return;
        }
        match self.sessions.get_mut(&sid) {
            Some(s) => {
                s.queued.push_back(rid.to_string());
                self.pump_queue(&sid);
            }
            None => self.finish_closed(rid),
        }
    }

    // ── Chat messages that wait (§J) ──

    /// The runtime's word on why the agent of `sid` takes no chat message now
    /// (`None`: it takes one). The messages that wait are given once it does
    /// (`take_effects`).
    pub fn set_wait_reason(&mut self, sid: &str, reason: Option<WaitReason>) {
        if let Some(s) = self.sessions.get_mut(sid) {
            s.reason = reason;
        }
        self.give_kept(sid);
    }

    pub fn wait_reason(&self, sid: &str) -> Option<WaitReason> {
        self.sessions.get(sid).and_then(|s| s.reason)
    }

    /// The chat messages that wait on `sid`, in order.
    pub fn kept(&self, sid: &str) -> &[Kept] {
        self.sessions.get(sid).map_or(&[], |s| &s.kept)
    }

    fn keeps(&self, sid: &str, rid: &str) -> bool {
        self.kept(sid).iter().any(|k| k.request_id == rid)
    }

    /// The sessions with messages that wait.
    pub fn sessions_keeping(&self) -> Vec<String> {
        (self.sessions.iter())
            .filter(|(_, s)| !s.kept.is_empty())
            .map(|(sid, _)| sid.clone())
            .collect()
    }

    /// The messages `sid`'s receipts say wait, in order: what the last run
    /// left.
    fn kept_receipts(&self, sid: &str) -> Vec<Kept> {
        let mut kept: Vec<&Stored> = self
            .receipts_of(sid)
            .map(|e| &e.stored)
            .filter(|s| s.queue && s.state == ReceiptState::Accepted)
            .collect();
        kept.sort_by_key(|s| s.order);
        kept.into_iter().map(Kept::of).collect()
    }

    /// Whether a message that waits names the file `file_id` of `sid`.
    pub fn file_waits(&self, sid: &str, file_id: &str) -> bool {
        self.receipts_of(sid)
            .filter(|e| e.stored.queue)
            .filter_map(|e| e.stored.payload.as_ref())
            .any(|p| payload_files(p).iter().any(|f| f == file_id))
    }

    /// The request `rid` is a `!` command that came through its door
    /// (`receive_command`) in this run.
    pub fn is_shell(&self, rid: &str) -> bool {
        self.receipts.get(rid).is_some_and(|e| e.shell)
    }

    /// The request `rid` is a chat message (`deliver: "queue"`).
    pub fn is_message(&self, rid: &str) -> bool {
        self.receipts.get(rid).is_some_and(|e| e.stored.queue)
    }

    /// Gives the first message that waits on `sid` when the agent can take it;
    /// the next once this one's write is reported. One whose sender isn't
    /// known to be allowed yet, after a restart, holds the others (§H: 60 s at
    /// most for a sender that is away).
    fn give_kept(&mut self, sid: &str) {
        if self.resolved && !self.journal_halted {
            for rid in self.kept_revoked(sid) {
                let detail = Some(DETAIL_CONTROL_REVOKED);
                self.finish(&rid, ReceiptState::Rejected, detail);
            }
        }
        while self.resolved && !self.journal_halted && !self.dispatch_held() {
            let Some(s) = self.sessions.get(sid).filter(|s| s.reason.is_none()) else {
                return;
            };
            let Some(rid) = s.kept.first().map(|k| k.request_id.clone()) else {
                return;
            };
            let accepted = self
                .receipts
                .get(&rid)
                .is_some_and(|e| e.stored.state == ReceiptState::Accepted);
            if !accepted || matches!(self.control_gate(&rid), Gate::Wait) {
                return;
            }
            self.start(&rid);
        }
    }

    /// The messages that wait on `sid` whose senders lost the right to them.
    fn kept_revoked(&self, sid: &str) -> Vec<String> {
        (self.kept(sid).iter().map(|k| &k.request_id))
            .filter(|rid| {
                let e = self.receipts.get(*rid);
                e.is_some_and(|e| e.stored.state == ReceiptState::Accepted)
                    && matches!(self.control_gate(rid), Gate::Revoked)
            })
            .cloned()
            .collect()
    }

    /// The runtime wrote the text of the message `rid`: it waits no more,
    /// whatever becomes of its turn.
    pub fn written(&mut self, rid: &str) -> Vec<Effect> {
        if let Some(e) = self.receipts.get_mut(rid) {
            e.on_its_way = false;
            let sid = e.stored.target.session_id.clone();
            self.let_go(&sid, rid, Gone::Given);
            self.give_kept(&sid);
        }
        self.take()
    }

    /// The message `rid` waits no more, if it did.
    fn let_go(&mut self, sid: &str, rid: &str, outcome: Gone) {
        let Some(s) = self.sessions.get_mut(sid) else {
            return;
        };
        let Some(at) = s.kept.iter().position(|k| k.request_id == rid) else {
            return;
        };
        s.kept.remove(at);
        self.out.push(Effect::WaitingGone {
            session_id: sid.to_string(),
            request_id: rid.to_string(),
            outcome,
        });
    }

    /// Whether a message waits whose sender only the pinned device list can
    /// vouch for (`set_members`): an own device's, since a restart.
    pub fn asks_the_list(&self) -> bool {
        (self.sessions.values())
            .flat_map(|s| &s.kept)
            .filter_map(|k| self.receipts.get(&k.request_id))
            .any(|e| {
                is_own_device(&e.stored.principal) && !self.principal(&e.stored.principal).confirmed
            })
    }

    /// The own devices that the pinned device list gives `control` now, by
    /// principal; none while the list can't be read.
    pub fn set_members(&mut self, members: Option<HashSet<String>>) {
        self.members = members;
    }

    /// chat-v1 `cancel` of the message `request_id` on `sid`, asked by the
    /// attachment `att` (it holds `control`, checked with the request): an own
    /// device may take any back, a service or a browser grant only its own.
    pub fn cancel(&mut self, att: &str, sid: &str, request_id: &str) -> (Cancel, Vec<Effect>) {
        let unknown = Cancel::Now("unknown");
        let Some((a, s)) = self.attachments.get(att).zip(
            (self.receipts.get(request_id))
                .map(|e| &e.stored)
                .filter(|s| s.queue && s.target.session_id == sid),
        ) else {
            return (unknown, Vec::new());
        };
        if !a.is_own_device() && a.principal != s.principal {
            return (Cancel::Forbidden, Vec::new());
        }
        let waits = s.state == ReceiptState::Accepted && self.keeps(sid, request_id);
        if waits {
            self.waiting.remove(request_id);
            let rejected = ReceiptState::Rejected;
            if !self.transition(request_id, rejected, Some(DETAIL_CANCELLED)) {
                // Not recorded: the restart may still give it.
                return (unknown, self.take());
            }
        }
        let done = self.cancel_outcome(request_id);
        (done.map_or(Cancel::AfterTheWrite, Cancel::Now), self.take())
    }

    /// What a `cancel` of the message `rid`, which waits no more, is answered;
    /// none while it is being written.
    pub fn cancel_outcome(&self, rid: &str) -> Option<&'static str> {
        let Some(e) = self.receipts.get(rid) else {
            return Some("unknown");
        };
        let cancelled = e.stored.detail.as_deref() == Some(DETAIL_CANCELLED);
        match e.stored.state {
            ReceiptState::Executing if e.on_its_way => None,
            ReceiptState::Rejected if cancelled => Some(Gone::Cancelled.as_str()),
            ReceiptState::Rejected | ReceiptState::OutcomeUnknown => Some("unknown"),
            _ => Some(Gone::Given.as_str()),
        }
    }

    fn prompt_executing(&self, sid: &str) -> bool {
        self.receipts_of(sid).any(|e| {
            e.stored.kind == ReceiptKind::Prompt && e.stored.state == ReceiptState::Executing
        })
    }

    /// Fixtures (`hold_dispatch`): accepted work stays queued, not
    /// executing. Debug builds only (also the real runtime's fixture hook,
    /// `runtime::test_hooks::hold_dispatch`).
    #[cfg(any(test, debug_assertions))]
    pub fn hold_dispatch(&mut self, hold: bool) {
        self.dispatch_held = hold;
    }

    #[cfg(any(test, debug_assertions))]
    fn dispatch_held(&self) -> bool {
        self.dispatch_held
    }

    #[cfg(not(any(test, debug_assertions)))]
    fn dispatch_held(&self) -> bool {
        false
    }

    fn pump_queue(&mut self, sid: &str) {
        // r8 §H: nothing queued is dispatched after a journal halt.
        while !self.journal_halted && !self.dispatch_held() && !self.prompt_executing(sid) {
            let Some(rid) = self
                .sessions
                .get_mut(sid)
                .and_then(|s| s.queued.pop_front())
            else {
                return;
            };
            if self
                .receipts
                .get(&rid)
                .is_some_and(|e| e.stored.state == ReceiptState::Accepted)
            {
                self.start(&rid);
            }
        }
    }

    /// Host-work's start check says the `host-work` request `rid` may
    /// start (R9.14 item 3). Fails closed: no check installed, or a request
    /// without its provenance, never starts.
    fn may_start(&self, rid: &str) -> bool {
        let s = &self.receipts[rid].stored;
        let (Some(check), Some(provenance)) = (&self.start_check, &s.provenance) else {
            return false;
        };
        let req = StartRequest {
            request_id: &s.request_id,
            session_id: &s.target.session_id,
            process_gen: &s.target.process_gen,
            provenance,
        };
        check.check(&req) == StartVerdict::Go
    }

    /// Why an accepted request may not be dispatched now, if it may not.
    fn dispatch_blocker(&self, t: &Target) -> Option<&'static str> {
        if t.host_trust_gen != self.ctx.host_trust_gen {
            return Some(DETAIL_TRUST_CHANGED);
        }
        let running = self.sessions.get(&t.session_id).is_some_and(|s| {
            s.spec.process_gen == t.process_gen && s.state == SessionState::Running
        });
        (!running).then_some(DETAIL_SESSION_CLOSED)
    }

    /// r8 §H dispatch check: the submitter principal must hold `control`
    /// now, confirmed in this run, at the recorded `control_gen`. Of an own
    /// device's chat message the pinned device list says so while the device
    /// is away (§J). A message may outlive its sender's grant, and its session
    /// may leave the sender's scope.
    fn control_gate(&self, rid: &str) -> Gate {
        let s = &self.receipts[rid].stored;
        let sid = &s.target.session_id;
        let p = self.principal(&s.principal);
        let rights = self.rights.get(&s.principal).filter(|_| s.queue);
        let expired = rights.is_some_and(|a| a.expired(self.wall()));
        let left = rights.is_some_and(|a| {
            !a.session_in_scope(&self.ctx.atem_device_id, sid, self.session_group(sid))
        });
        if p.control_gen != s.control_gen || (p.confirmed && !p.control) || expired {
            Gate::Revoked
        } else if left && self.untold.contains(sid) {
            Gate::Wait
        } else if left {
            Gate::Revoked
        } else if p.confirmed {
            Gate::Go
        } else if s.queue && is_own_device(&s.principal) {
            match &self.members {
                Some(members) if members.contains(&s.principal) => Gate::Go,
                Some(_) => Gate::Revoked,
                None => Gate::Wait,
            }
        } else {
            Gate::Wait
        }
    }

    /// accepted → executing (durable before the first side effect) → Dispatch.
    fn start(&mut self, rid: &str) {
        if self.journal_halted {
            // r8 §H: it stays accepted; the restart resolves it.
            return;
        }
        let target = self.receipts[rid].stored.target.clone();
        match self.dispatch_blocker(&target) {
            Some(DETAIL_SESSION_CLOSED) => return self.finish_closed(rid),
            Some(detail) => return self.finish(rid, ReceiptState::Rejected, Some(detail)),
            None => {}
        }
        match self.control_gate(rid) {
            Gate::Go => {}
            Gate::Wait => {
                self.waiting.insert(rid.to_string());
                return;
            }
            Gate::Revoked => {
                self.finish(rid, ReceiptState::Rejected, Some(DETAIL_CONTROL_REVOKED));
                return;
            }
        }
        // R9.14 item 3: a `host-work` request starts only after host-work's
        // start check, in this same step, before its `executing` record and
        // any effect; refused, it is `rejected` (`withdrawn by the host`).
        if is_host_work(&self.receipts[rid].stored.principal) && !self.may_start(rid) {
            if !self.transition(rid, ReceiptState::Rejected, Some(DETAIL_WITHDRAWN_BY_HOST)) {
                // The journal halted, as `withdraw`'s failed write does.
                self.list_unwritten_withdrawal(rid);
            }
            return;
        }
        // The payload is dropped once the request leaves `accepted`.
        let payload = self.receipts[rid]
            .stored
            .payload
            .clone()
            .unwrap_or(Value::Null);
        let kind = self.receipts[rid].stored.kind;
        let answer = if kind == ReceiptKind::Approval {
            // Handed over only while its approval is still pending (after a
            // restart it never is).
            match ApprovalAnswer::parse(&payload) {
                Ok(a) if self.answerable(&target, &a) => Some(a),
                _ => {
                    self.finish(rid, ReceiptState::Rejected, Some(DETAIL_APPROVAL_CLOSED));
                    return;
                }
            }
        } else {
            None
        };
        if !self.transition(rid, ReceiptState::Executing, None) {
            // §I.6: no effect; the journal halted, so the rejection can't be
            // recorded either: the restart resolves it (it stays accepted).
            return;
        }
        // Debug builds: the runtime is killed here, a host-work attempt's
        // `executing` durable and its prompt not dispatched (VII.A test 7).
        #[cfg(not(test))]
        if is_host_work(&self.receipts[rid].stored.principal) {
            crate::runtime::test_hooks::crash_point(
                "crash_after_executing",
                "after a host-work attempt's executing record, before its dispatch",
            );
        }
        let now = self.now;
        let e = self.receipts.get_mut(rid).unwrap();
        e.on_its_way = e.stored.queue;
        if matches!(e.stored.kind, ReceiptKind::Interrupt | ReceiptKind::Stop) {
            e.observe_deadline = Some(now.saturating_add(OBSERVE_MS));
        }
        let s = &e.stored;
        if let Some(a) = answer {
            self.hand_off(rid, &target, a);
            return;
        }
        let effect = Effect::Dispatch {
            request_id: rid.to_string(),
            target: s.target.clone(),
            kind: s.kind,
            payload,
        };
        self.out.push(effect);
    }

    // ── Approvals (r7) ──

    /// The runtime opens an agent permission prompt for `session_id`'s
    /// process `process_gen` at monotonic `now` (timers due by then fire
    /// first). Refused (`Err`: the agent's own prompt asks) unless the
    /// session runs that process, the info is within bounds and fewer than
    /// `MAX_PENDING_APPROVALS` are pending — whoever holds the lease. One the
    /// worker kept over a restart of the runtime comes with its id, and `wall`
    /// is when it was asked first.
    /// Subscribed attachments with `control` get `approval_request`, and the
    /// relay is asked to push it (`Effect::PushApproval`). The effects are
    /// returned either way. Its `created_at` is the caller's wall clock
    /// `wall` (the runtime's host clock, §R9.5: the session host's own wall
    /// is an offset fixed at its start plus a monotonic clock that stands
    /// still while the machine sleeps; the approval's `created_at` is the
    /// card's and its push hints', §R9.9).
    pub fn open_approval_at(
        &mut self,
        session_id: &str,
        process_gen: &str,
        info: ApprovalInfo,
        now: u64,
        wall: u64,
    ) -> (Result<String, String>, Vec<Effect>) {
        self.tick(now);
        let opened = self.open_checked(session_id, process_gen, info, wall);
        (opened, self.take())
    }

    /// [`SessionHost::open_approval_at`] at the session host's own wall
    /// clock.
    #[cfg(test)]
    pub fn open_approval(
        &mut self,
        session_id: &str,
        process_gen: &str,
        info: ApprovalInfo,
        now: u64,
    ) -> (Result<String, String>, Vec<Effect>) {
        self.tick(now);
        let wall = self.wall();
        let opened = self.open_checked(session_id, process_gen, info, wall);
        (opened, self.take())
    }

    fn open_checked(
        &mut self,
        session_id: &str,
        process_gen: &str,
        info: ApprovalInfo,
        wall: u64,
    ) -> Result<String, String> {
        if self.halted || self.journal_halted {
            // Nobody could answer it: the agent's own prompt asks.
            return Err("host halted".into());
        }
        self.sessions
            .get(session_id)
            .filter(|s| s.state == SessionState::Running && s.spec.process_gen == process_gen)
            .ok_or("no running session with that process")?;
        let pending = self
            .approvals
            .values()
            .filter(|a| a.request.session_id == session_id && a.handed_off.is_none())
            .count();
        if pending >= MAX_PENDING_APPROVALS {
            return Err("too many pending approvals".into());
        }
        let approval_id = match info.approval_id {
            Some(id) => id,
            None => self.new_id(),
        };
        let request = ApprovalRequest {
            approval_id: approval_id.clone(),
            session_id: session_id.to_string(),
            process_gen: process_gen.to_string(),
            tool: info.tool,
            summary: info.summary,
            created_at: wall.min(MAX_SAFE_INTEGER),
            always_rules: info.always_rules,
            questions: info.questions,
            plan: info.plan,
        };
        request.validate()?;
        if self.approvals.contains_key(&approval_id) {
            return Err("that approval is open".into());
        }
        self.approvals_opened += 1;
        self.approvals.insert(
            approval_id.clone(),
            Approval {
                request: request.clone(),
                order: self.approvals_opened,
                handed_off: None,
                handoff_deadline: None,
                busy: None,
            },
        );
        for att in self.approval_viewers() {
            self.send(&att, None, Op::ApprovalRequest(request.clone()));
        }
        self.out.push(Effect::PushApproval { request });
        Ok(approval_id)
    }

    /// What is in the way of an answer to `approval_id`: one is refused meanwhile
    /// (`busy`, with this `detail`), and it stays pending.
    pub fn approval_busy(&mut self, approval_id: &str, busy: Option<&'static str>) {
        if let Some(a) = self.approvals.get_mut(approval_id) {
            a.busy = busy;
        }
    }

    /// The runtime saw the approval end without the remote answer: answered
    /// in the terminal, interrupted (Esc), timed out, or the process ended.
    /// A pending one closes for viewers; one whose remote answer was already
    /// handed over finishes `outcome_unknown` (the answers crossed, or the
    /// agent never confirmed it). `answered_remote` is the host's own reason
    /// and is ignored here, as are unknown ids.
    pub fn close_approval(
        &mut self,
        approval_id: &str,
        reason: ApprovalCloseReason,
    ) -> Vec<Effect> {
        // The host owns the remote hand-off.
        if reason == ApprovalCloseReason::AnsweredRemote {
            return Vec::new();
        }
        let Some(a) = self.approvals.remove(approval_id) else {
            return Vec::new();
        };
        match a.handed_off {
            Some(rid) => {
                let detail = match reason {
                    ApprovalCloseReason::AnsweredTerminal => DETAIL_APPROVAL_CROSSED,
                    ApprovalCloseReason::ProcessEnded => DETAIL_AGENT_EXITED,
                    _ => DETAIL_APPROVAL_UNCONFIRMED,
                };
                self.finish(&rid, ReceiptState::OutcomeUnknown, Some(detail));
            }
            None => self.approval_closed(approval_id, reason),
        }
        self.take()
    }

    /// The agent's report on a handed-over answer: applied (`completed`), or
    /// not known to be (`outcome_unknown`: the terminal's answer may have
    /// won). Ignored for anything not handed over.
    pub fn approval_applied(&mut self, approval_id: &str, ok: bool) -> Vec<Effect> {
        let rid = match self.approvals.get(approval_id) {
            Some(Approval {
                handed_off: Some(rid),
                ..
            }) => rid.clone(),
            _ => return Vec::new(),
        };
        self.approvals.remove(approval_id);
        if ok {
            self.finish(&rid, ReceiptState::Completed, None);
        } else {
            self.finish(
                &rid,
                ReceiptState::OutcomeUnknown,
                Some(DETAIL_APPROVAL_CROSSED),
            );
        }
        self.take()
    }

    /// Pending (not yet answered) approvals of `session_id`, in opening order.
    pub fn pending_approvals(&self, session_id: &str) -> Vec<String> {
        let mut pending: Vec<&Approval> = self
            .approvals
            .values()
            .filter(|a| a.request.session_id == session_id && a.handed_off.is_none())
            .collect();
        pending.sort_by_key(|a| a.order);
        pending
            .into_iter()
            .map(|a| a.request.approval_id.clone())
            .collect()
    }

    /// Whether an approval of `session_id` is pending that its agent waits for. A
    /// question Codex doesn't wait for leaves it at work, or ready.
    pub fn waits_for_an_answer(&self, session_id: &str) -> bool {
        self.approvals.values().any(|a| {
            a.request.session_id == session_id
                && a.handed_off.is_none()
                && a.request.tool != codex::async_questions::TOOL
        })
    }

    /// The answer names an approval pending for exactly this target's
    /// session and process, and (for `allow_always`) one of its rules.
    fn answerable(&self, t: &Target, answer: &ApprovalAnswer) -> bool {
        self.approvals.get(&answer.approval_id).is_some_and(|a| {
            let r = &a.request;
            a.handed_off.is_none()
                && r.session_id == t.session_id
                && r.process_gen == t.process_gen
                && answer
                    .rule_id
                    .as_ref()
                    .is_none_or(|id| r.always_rules.iter().any(|x| &x.rule_id == id))
        })
    }

    /// `executing` is durable: the approval closes for viewers
    /// (`answered_remote`) and the decision goes to the agent.
    fn hand_off(&mut self, rid: &str, target: &Target, a: ApprovalAnswer) {
        let deadline = self.now.saturating_add(APPROVAL_HANDOFF_MS);
        if let Some(entry) = self.approvals.get_mut(&a.approval_id) {
            entry.handed_off = Some(rid.to_string());
            entry.handoff_deadline = Some(deadline);
        }
        self.approval_closed(&a.approval_id, ApprovalCloseReason::AnsweredRemote);
        self.out.push(Effect::Approval {
            request_id: rid.to_string(),
            session_id: target.session_id.clone(),
            answer: a,
        });
    }

    /// Tells every attachment that got the approval that it closed, and
    /// resolves its push.
    fn approval_closed(&mut self, approval_id: &str, reason: ApprovalCloseReason) {
        for att in self.approval_viewers() {
            let op = Op::ApprovalClosed {
                approval_id: approval_id.to_string(),
                reason,
            };
            self.send(&att, None, op);
        }
        self.out.push(Effect::PushResolved {
            approval_id: approval_id.to_string(),
            reason,
        });
    }

    /// Subscribed attachments that may answer approvals (`control`).
    fn approval_viewers(&self) -> Vec<String> {
        self.subscribers()
            .into_iter()
            .filter(|id| self.attachments[id].can(Permission::Control))
            .collect()
    }

    /// Closes `sid`'s pending approvals (the host's decision: the process
    /// ended) and has the runtime answer them "no decision".
    fn close_pending(&mut self, sid: &str, reason: ApprovalCloseReason) {
        let ids = self.pending_approvals(sid);
        for id in ids {
            self.approvals.remove(&id);
            self.approval_closed(&id, reason);
            self.out.push(Effect::ApprovalReleased {
                session_id: sid.to_string(),
                approval_id: id,
            });
        }
    }

    /// Forgets handed-off approvals whose receipt is final (e.g. finished
    /// with the process); the agent's report on them would change nothing.
    fn forget_finished_approvals(&mut self) {
        let receipts = &self.receipts;
        self.approvals.retain(|_, a| {
            a.handed_off.as_ref().is_none_or(|rid| {
                receipts
                    .get(rid)
                    .is_some_and(|e| !journal::is_final(e.stored.state))
            })
        });
    }

    // ── Atem session rules (r7.2) ──

    /// The runtime's report of `session_id`'s active session rules for its
    /// process `process_gen` (the worker owns them). A change goes to every
    /// subscribed attachment with `control` as `approval_rules`. Refused
    /// for another process or out-of-bounds rules.
    pub fn set_approval_rules(
        &mut self,
        session_id: &str,
        process_gen: &str,
        rules: Vec<AlwaysRule>,
    ) -> Result<Vec<Effect>, String> {
        wire::validate_session_rules(&rules)?;
        self.sessions
            .get(session_id)
            .filter(|s| s.state == SessionState::Running && s.spec.process_gen == process_gen)
            .ok_or("no running session with that process")?;
        let unchanged = self
            .rules
            .get(session_id)
            .is_some_and(|(g, r)| g == process_gen && *r == rules)
            || (rules.is_empty() && !self.rules.contains_key(session_id));
        if !unchanged {
            if rules.is_empty() {
                self.rules.remove(session_id);
            } else {
                self.rules.insert(
                    session_id.to_string(),
                    (process_gen.to_string(), rules.clone()),
                );
            }
            self.rules_changed(session_id, process_gen, rules);
        }
        Ok(self.take())
    }

    /// `session_id`'s active session rules (none for an unknown session).
    pub fn approval_rules(&self, session_id: &str) -> Vec<AlwaysRule> {
        self.rules
            .get(session_id)
            .map(|(_, r)| r.clone())
            .unwrap_or_default()
    }

    /// `rule_id` is one of the target process's active rules.
    fn rule_active(&self, t: &Target, rule_id: &str) -> bool {
        self.rules
            .get(&t.session_id)
            .is_some_and(|(g, r)| *g == t.process_gen && r.iter().any(|x| x.rule_id == rule_id))
    }

    fn rules_changed(&mut self, sid: &str, process_gen: &str, rules: Vec<AlwaysRule>) {
        for att in self.approval_viewers() {
            let op = Op::ApprovalRules {
                session_id: sid.to_string(),
                process_gen: process_gen.to_string(),
                rules: rules.clone(),
            };
            self.send(&att, None, op);
        }
    }

    /// The process ended: its rules went with it (an empty list says so).
    fn clear_rules(&mut self, sid: &str) {
        if let Some((process_gen, _)) = self.rules.remove(sid) {
            self.rules_changed(sid, &process_gen, Vec::new());
        }
    }

    /// Welcomed attachments subscribed to the registry (`list`) with `view`.
    fn subscribers(&self) -> Vec<String> {
        self.attachments
            .iter()
            .filter(|(_, a)| a.registry_seq.is_some() && a.can(Permission::View))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Persists and applies one transition, then tells the submitter.
    /// `false` (nothing changed) when the durable write fails.
    fn transition(&mut self, rid: &str, to: ReceiptState, detail: Option<&str>) -> bool {
        self.transition_with(rid, to, detail, None)
    }

    /// `transition`, with a completed prompt's turn ids (r8 §D).
    fn transition_with(
        &mut self,
        rid: &str,
        to: ReceiptState,
        detail: Option<&str>,
        result: Option<TurnIds>,
    ) -> bool {
        let Some(e) = self.receipts.get(rid) else {
            return false;
        };
        let from = e.stored.state;
        if !journal::valid_transition(from, to) {
            return false;
        }
        let updated_at = self.wall();
        let detail = detail.map(str::to_string);
        let record = Record::Transition {
            request_id: rid.to_string(),
            state: to,
            detail: detail.clone(),
            updated_at,
            result: result.clone(),
        };
        if !self.append(record) {
            return false;
        }
        let e = self.receipts.get_mut(rid).unwrap();
        e.stored.state = to;
        e.stored.detail = detail;
        e.stored.result = result;
        e.stored.updated_at = updated_at;
        e.stored.payload = None;
        let kind = e.stored.kind;
        let sid = e.stored.target.session_id.clone();
        let reply = match e.chat.clone() {
            // chat-v1 has no `executing`: the turn just runs. So does a `!`
            // command that was typed.
            Some(_) if to == ReceiptState::Executing => None,
            Some(_) if to == ReceiptState::Completed && e.shell => None,
            Some(conversation_id) => Some(Reply::Chat { conversation_id }),
            None => Some(Reply::Session(None)),
        };
        if let (Some(att), Some(reply)) = (e.submitted_by.clone(), reply) {
            self.report_state(&att, reply, rid);
        }
        if journal::is_final(to) {
            let cancelled = self.receipts[rid].stored.detail.as_deref() == Some(DETAIL_CANCELLED);
            let outcome = match to {
                ReceiptState::Completed => Gone::Given,
                _ if cancelled => Gone::Cancelled,
                _ => Gone::NotSent,
            };
            self.let_go(&sid, rid, outcome);
        }
        if from == ReceiptState::Executing && kind == ReceiptKind::Prompt {
            self.pump_queue(&sid);
            self.give_kept(&sid);
        }
        true
    }

    /// A transition to a final state, reported once durable. If the write
    /// fails the journal halts (r8 §I.6) and the receipt stays where it was
    /// until the restart resolves it.
    fn finish(&mut self, rid: &str, to: ReceiptState, detail: Option<&str>) {
        self.transition(rid, to, detail);
    }

    /// Only receipts bound to exactly the binding's target; ids of other
    /// targets are simply absent.
    fn receipt_query(
        &mut self,
        att: &str,
        re: Option<String>,
        b: &Binding,
        request_ids: &[String],
    ) -> Checked {
        let a = &self.attachments[att];
        if b.attachment_gen != att || !self.same_host(&b.target) {
            return Err(ErrorCode::StaleTarget);
        }
        // Receipts stay addressable by session_id/process_gen (§3), so an
        // earlier process_gen of a visible session may be queried. Of a
        // session out of the list, a sender hears of its own requests.
        let listed = self.sessions.contains_key(&b.target.session_id);
        let principal = a.principal.clone();
        if !a.can(Permission::View) || !(listed || self.has_sent(&principal, &b.target.session_id))
        {
            return Err(ErrorCode::UnknownSession);
        }
        let mut seen = Vec::new();
        let receipts: Vec<Receipt> = request_ids
            .iter()
            .filter(|rid| {
                let first = !seen.contains(rid);
                seen.push(*rid);
                first
            })
            .filter_map(|rid| self.stored_or_listed(rid))
            .filter(|s| s.target == b.target && (listed || s.principal == principal))
            .map(|s| self.render(&s))
            .collect();
        self.send(att, re, Op::Receipts { receipts });
        Ok(())
    }

    /// Whether `principal` sent a request to `sid` whose receipt is still here.
    pub fn has_sent(&self, principal: &str, sid: &str) -> bool {
        self.receipts_of(sid)
            .any(|e| e.stored.principal == principal)
    }

    // ── terminal-v1 and chat-v1 (§2) ──

    fn on_family(&mut self, att: &str, f: FamilyMessage) {
        let result = match f.family.as_str() {
            "terminal" | "agentChat" => self.admit_request(att).and_then(|()| {
                if f.family == "terminal" {
                    self.on_terminal(att, &f)
                } else {
                    self.on_chat(att, &f)
                }
            }),
            // Not session traffic: nothing to authorize here.
            _ => Ok(()),
        };
        if let Err(code) = result {
            let refused = std::mem::take(&mut self.refused);
            if refused.close {
                // r8 §I.4: no durable refusal, no reply.
                self.drop_attachment(att);
                self.out.push(Effect::Close {
                    attachment: att.to_string(),
                });
            } else {
                self.family_error(att, &f, code, refused);
            }
        }
        self.refused = Refused::default();
    }

    /// A refused terminal-v1 or chat-v1 request is answered in its own family
    /// (one that doesn't decode never gets here: it gets a session `error`). Nothing about other targets is disclosed.
    fn family_error(&mut self, att: &str, f: &FamilyMessage, code: ErrorCode, refused: Refused) {
        let field = |name: &str| {
            f.data
                .as_ref()
                .and_then(|d| d.get(name))
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        match f.family.as_str() {
            "terminal" => {
                let mut data = json!({
                    "v": 1,
                    "op": "error",
                    "terminal_id": field("terminal_id"),
                    "code": code_name(code),
                    "message": code_text(code),
                });
                if let Some(stream_id) = field("stream_id") {
                    data["stream_id"] = Value::String(stream_id);
                }
                self.out.push(Effect::Send {
                    attachment: att.to_string(),
                    message: Envelope::Family(FamilyMessage {
                        family: "terminal".into(),
                        data: Some(data),
                        binding: None,
                        request: None,
                    }),
                });
            }
            "agentChat" => {
                let op = field("op");
                let names_one = matches!(op.as_deref(), Some("submit" | "cancel"));
                // A history request's error carries its valid `page_id`.
                let page_id = field("page_id")
                    .filter(|p| op.as_deref() == Some("history") && valid_page_id(p));
                self.out.push(Effect::Chat {
                    attachment: att.to_string(),
                    conversation_id: field("conversationId").unwrap_or_default(),
                    session_id: field("agentId").unwrap_or_default(),
                    reply: ChatReply::Error {
                        request_id: field("requestId").filter(|_| names_one),
                        code: code_name(code),
                        text: refused.detail.unwrap_or(code_text(code)).to_string(),
                        sequenced: !f.data.as_ref().is_some_and(refused_chat_form),
                        controller: refused.controller,
                        page_id,
                        file_ids: refused.file_ids,
                    },
                });
            }
            _ => self.error(att, None, code, None),
        }
    }

    fn on_terminal(&mut self, att: &str, f: &FamilyMessage) -> Checked {
        // Host-only terminal ops (frame, attached, …) are not requests.
        let (Some(req), Some(b)) = (&f.request, &f.binding) else {
            return Err(ErrorCode::UnsupportedVersion);
        };
        let s = self.check_binding(att, b)?.clone();
        f.check_binding_ids()?;
        let sid = s.spec.session_id.clone();
        let stream = |host: &Self, stream_id: &str| -> Checked {
            let current = host.attachments[att].streams.get(&sid);
            if current.map(String::as_str) == Some(stream_id) {
                Ok(())
            } else {
                Err(ErrorCode::StaleTarget)
            }
        };
        match req {
            TerminalRequest::Subscribe { .. } => {
                let stream_id = self.new_id();
                let info = crate::terminal_share::SessionInfo {
                    terminal_id: sid.clone(),
                    generation: s.spec.process_gen.clone(),
                    provider: s.spec.provider.clone(),
                    rows: s.spec.rows,
                    cols: s.spec.cols,
                    exit_status: s.exit_status.clone(),
                    rendering: "vt100-screen-diff".into(),
                    width_profile: "atem-unicode-width-0.1.14".into(),
                };
                let attached = crate::terminal_share::Envelope::from(
                    crate::terminal_share::Message::Attached {
                        session: info,
                        stream_id: stream_id.clone(),
                    },
                );
                let replaced = self
                    .attachments
                    .get_mut(att)
                    .unwrap()
                    .streams
                    .insert(sid.clone(), stream_id.clone());
                if let Some(old) = replaced {
                    self.out.push(Effect::StreamClosed {
                        attachment: att.to_string(),
                        session_id: sid.clone(),
                        stream_id: old,
                    });
                }
                let data = serde_json::to_value(attached).expect("terminal message serializes");
                self.out.push(Effect::Send {
                    attachment: att.to_string(),
                    message: Envelope::Family(FamilyMessage {
                        family: "terminal".into(),
                        data: Some(data),
                        binding: None,
                        request: None,
                    }),
                });
                self.out.push(Effect::StreamOpened {
                    attachment: att.to_string(),
                    session_id: sid,
                    stream_id,
                });
            }
            TerminalRequest::Unsubscribe { stream_id, .. } => {
                stream(self, stream_id)?;
                self.attachments.get_mut(att).unwrap().streams.remove(&sid);
                self.out.push(Effect::StreamClosed {
                    attachment: att.to_string(),
                    session_id: sid,
                    stream_id: stream_id.clone(),
                });
            }
            TerminalRequest::Ack { stream_id, .. } => {
                stream(self, stream_id)?;
                self.out.push(Effect::Forward {
                    attachment: att.to_string(),
                    session_id: sid,
                    message: f.clone(),
                });
            }
            TerminalRequest::Input {
                stream_id,
                sequence,
                bytes,
                ..
            } => {
                stream(self, stream_id)?;
                self.check_mutation(att, &s, b.lease_epoch)?;
                use base64::{Engine, engine::general_purpose::STANDARD};
                let bytes = STANDARD
                    .decode(bytes)
                    .map_err(|_| ErrorCode::UnsupportedVersion)?;
                let origin = Origin::Remote {
                    input_epoch: s.input_epoch,
                    attachment: att.to_string(),
                    stream_id: stream_id.clone(),
                    sequence: *sequence,
                };
                self.out.push(Effect::PtyWrite {
                    session_id: sid,
                    bytes,
                    origin,
                });
            }
            TerminalRequest::Resize {
                stream_id,
                rows,
                cols,
                ..
            } => {
                stream(self, stream_id)?;
                self.check_mutation(att, &s, b.lease_epoch)?;
                let s = self.sessions.get_mut(&sid).unwrap();
                s.spec.rows = *rows;
                s.spec.cols = *cols;
                self.out.push(Effect::Resize {
                    session_id: sid,
                    rows: *rows,
                    cols: *cols,
                });
            }
            TerminalRequest::Stop { stream_id, .. } => {
                stream(self, stream_id)?;
                self.check_mutation(att, &s, b.lease_epoch)?;
                self.out.push(Effect::Stop { session_id: sid });
            }
        }
        Ok(())
    }

    /// chat-v1 `submit` is the §6 `submit` (`kind:"prompt"`, `request_id =
    /// requestId`, `payload = {"text": text}`); `open`/`close` are reads the
    /// runtime serves.
    fn on_chat(&mut self, att: &str, f: &FamilyMessage) -> Checked {
        let Some(b) = &f.binding else {
            // A `close` without a binding names only its conversation: the
            // runtime ends it if it is this attachment's.
            if let Some(data) = f.data.as_ref().filter(|d| d["op"] == "close") {
                self.out.push(Effect::Forward {
                    attachment: att.to_string(),
                    session_id: data["agentId"].as_str().unwrap_or_default().to_string(),
                    message: f.clone(),
                });
                return Ok(());
            }
            // Host-only chat ops are not requests.
            return Err(ErrorCode::UnsupportedVersion);
        };
        if f.data.as_ref().is_some_and(refused_chat_form) {
            return Err(ErrorCode::UnsupportedVersion);
        }
        let s = self.check_binding(att, b)?;
        f.check_binding_ids()?;
        if !s.spec.chat {
            return Err(ErrorCode::UnknownSession);
        }
        let sid = s.spec.session_id.clone();
        let data = f.data.as_ref().ok_or(ErrorCode::UnsupportedVersion)?;
        match data["op"].as_str() {
            // A session rule revoked from chat (r7.3: `control`, no lease).
            Some("submit") if data.get(wire::RULE_REVOKE_FIELD).is_some() => {
                let request_id = data["requestId"]
                    .as_str()
                    .ok_or(ErrorCode::UnsupportedVersion)?
                    .to_string();
                let payload = data[wire::RULE_REVOKE_FIELD].clone();
                let reply = Reply::Chat {
                    conversation_id: data["conversationId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                };
                let send = chat_send_params(data)?;
                self.submit(
                    att,
                    reply,
                    b,
                    &request_id,
                    ReceiptKind::ApprovalRuleRevoke,
                    payload,
                    send,
                )
            }
            Some("submit") if data.get("approval").is_some() => {
                let request_id = data["requestId"]
                    .as_str()
                    .ok_or(ErrorCode::UnsupportedVersion)?
                    .to_string();
                let payload = data["approval"].clone();
                let reply = Reply::Chat {
                    conversation_id: data["conversationId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                };
                // §G: `acquire` beside an answer is the removed r7 form
                // (`send_rules` refuses it `unsupported_version`).
                let send = chat_send_params(data)?;
                self.submit(
                    att,
                    reply,
                    b,
                    &request_id,
                    ReceiptKind::Approval,
                    payload,
                    send,
                )
            }
            Some("submit") => {
                let text = data["text"].as_str().ok_or(ErrorCode::UnsupportedVersion)?;
                let request_id = data["requestId"]
                    .as_str()
                    .ok_or(ErrorCode::UnsupportedVersion)?;
                if text.len() > MAX_PROMPT_BYTES {
                    return Err(ErrorCode::UnsupportedVersion);
                }
                let mut payload = json!({ "text": text });
                if let Some(files) = data.get(wire::FILES_FIELD) {
                    let ids = wire::file_ids(files).ok_or(ErrorCode::UnsupportedVersion)?;
                    payload[wire::FILES_FIELD] = json!(ids);
                }
                let request_id = request_id.to_string();
                let reply = Reply::Chat {
                    conversation_id: data["conversationId"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                };
                if chat_command::is_one(&payload) {
                    // Its refusals come first, a `deliver`'s among them.
                    self.check_command(&request_id)?;
                }
                // §F: the same admission parameters as the session form.
                let send = chat_send_params(data)?;
                self.submit(
                    att,
                    reply,
                    b,
                    &request_id,
                    ReceiptKind::Prompt,
                    payload,
                    send,
                )
            }
            // Reads the runtime serves from its chat history (r8 §B: the
            // runtime checks a `history`'s selector and fields), and what
            // concerns the messages that wait (§J): it knows which
            // conversations are open.
            Some(op @ ("open" | "close" | "history" | "cancel" | "send_anyway")) => {
                let a = &self.attachments[att];
                let may = match op {
                    "cancel" => a.can(Permission::Control),
                    "send_anyway" => a.can(Permission::Control) && a.is_own_device(),
                    _ => true,
                };
                if !may {
                    return Err(ErrorCode::Forbidden);
                }
                self.out.push(Effect::Forward {
                    attachment: att.to_string(),
                    session_id: sid,
                    message: f.clone(),
                });
                Ok(())
            }
            _ => Err(ErrorCode::UnsupportedVersion),
        }
    }
}

/// The §F admission parameters beside a chat-v1 `submit` (`acquire`,
/// `takeover`, `expected_controller`); a value of the wrong type fails
/// decoding (`unsupported_version`), the field rules are `send_rules`'.
fn chat_send_params(data: &Value) -> Checked<SendParams> {
    // chat-v1 takes no `deliver` (`chat.queue` is session-v1's): a submit
    // carrying one is refused, never run as a plain prompt.
    if data.get("deliver").is_some() {
        return Err(ErrorCode::InvalidRequest);
    }
    fn field<T: serde::de::DeserializeOwned>(data: &Value, name: &str) -> Checked<Option<T>> {
        data.get(name)
            .map(|v| serde_json::from_value(v.clone()))
            .transpose()
            .map_err(|_| ErrorCode::UnsupportedVersion)
    }
    Ok(SendParams {
        acquire: field(data, "acquire")?,
        takeover: field(data, "takeover")?,
        expected_controller: field(data, "expected_controller")?,
        deliver: None,
    })
}

/// How a submitter hears about its request.
#[derive(Debug, Clone)]
enum Reply {
    /// session-v1 `receipt` (with `re` for the direct reply).
    Session(Option<String>),
    /// chat-v1 `accepted` / `complete` / `error`.
    Chat { conversation_id: String },
}

/// A chat submit's current state in chat-v1 terms.
fn chat_reply(e: &Entry) -> ChatReply {
    let s = &e.stored;
    let request_id = s.request_id.clone();
    let error = |code: &str| ChatReply::Error {
        request_id: Some(request_id.clone()),
        code: code.to_string(),
        text: s.detail.clone().unwrap_or_default(),
        sequenced: true,
        controller: None,
        page_id: None,
        file_ids: Vec::new(),
    };
    match s.state {
        ReceiptState::Accepted | ReceiptState::Executing => ChatReply::Accepted {
            request_id: request_id.clone(),
            lease: None,
        },
        // Typed: its `complete` comes when it is over, to every chat.
        ReceiptState::Completed if e.shell => ChatReply::Accepted {
            request_id: request_id.clone(),
            lease: None,
        },
        ReceiptState::Completed => ChatReply::Complete {
            request_id: request_id.clone(),
            turn_id: e
                .turn_id
                .clone()
                .or_else(|| s.result.as_ref().map(|r| r.turn_id.clone())),
            interrupted: s.kind == ReceiptKind::Prompt
                && s.detail.as_deref() == Some(DETAIL_TURN_INTERRUPTED),
        },
        ReceiptState::Rejected => error("rejected"),
        ReceiptState::OutcomeUnknown => error("outcome_unknown"),
    }
}

/// chat-v1 forms r8 refuses before anything else (§A), answered with an
/// unsequenced `unsupported_version`: `open.before`/`open.generation` (the
/// r7.2 paging form, removed: never read as an open of the newest page; an
/// open conversation is not reset and none opens). Older pages come with
/// `history`.
fn refused_chat_form(data: &Value) -> bool {
    data["op"] == "open" && (data.get("before").is_some() || data.get("generation").is_some())
}

/// The wire name of a §7 code.
pub fn code_name(code: ErrorCode) -> String {
    match serde_json::to_value(code) {
        Ok(Value::String(s)) => s,
        _ => unreachable!("error codes serialize as strings"),
    }
}

/// Fixed human text per code: never paths, OS errors or other targets' ids.
pub fn code_text(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::UnsupportedVersion => "unsupported request",
        ErrorCode::Unauthorized => "not authorized",
        ErrorCode::Forbidden => "not permitted",
        ErrorCode::StaleTarget => "the session changed; list again",
        ErrorCode::UnknownSession => "unknown session",
        ErrorCode::LeaseHeld => "another controller holds this session",
        ErrorCode::StaleLease => "control lease is not current",
        ErrorCode::RequestIdReused => "request id already used",
        ErrorCode::ReceiptLimit => "too many requests for this session",
        ErrorCode::SessionClosed => "the session no longer accepts requests",
        ErrorCode::Busy => "busy; try again",
        ErrorCode::Paused => "authorization expired; control paused",
        ErrorCode::InvalidRequest => "invalid request",
        ErrorCode::NoSpace => "this host has no room for the file",
        ErrorCode::DigestMismatch => "the file changed while it was sent",
        ErrorCode::FilesNotReady => "the files aren't on this host yet",
        ErrorCode::FileGone => "the file is no longer on this host",
        ErrorCode::FileChanged => "the file on this host isn't the one that was sent",
    }
}

fn to_receipt(s: &Stored, with_result: bool) -> Receipt {
    // r8 §D: the journaled ids and outcome; the replies are the runtime's
    // to fill from its retained history when the receipt is sent
    // (`fill_result`), unavailable until then.
    let result = s
        .result
        .as_ref()
        .filter(|_| with_result && s.kind == ReceiptKind::Prompt)
        .filter(|_| s.state == ReceiptState::Completed)
        .and_then(|ids| {
            Some(ReceiptResult {
                turn_id: ids.turn_id.clone(),
                user_message_id: ids.user_message_id.clone(),
                outcome: s.detail.clone()?,
                reply_message_ids: Vec::new(),
                more: false,
                replies: Coverage::Unavailable,
            })
        });
    Receipt {
        request_id: s.request_id.clone(),
        target: s.target.clone(),
        kind: s.kind,
        state: s.state,
        detail: s.detail.clone(),
        updated_at: s.updated_at,
        lease: None,
        result,
        // Delegated host work (session-v1 R9.14 item 2): only the
        // `host-work` principal's prompts carry them, as admitted.
        task_id: s.provenance.as_ref().map(|p| p.task_id.clone()),
        sender: s.provenance.as_ref().map(|p| p.sender.clone()),
    }
}

/// The files a prompt's payload names.
fn payload_files(payload: &Value) -> Vec<String> {
    (payload.get(wire::FILES_FIELD).and_then(wire::file_ids)).unwrap_or_default()
}

/// A native member of the account's device list (`Principal::Native`).
fn is_own_device(principal: &str) -> bool {
    principal.starts_with("member:")
}

/// The host-local principal of delegated host work (session-v1 R9.14).
fn is_host_work(principal: &str) -> bool {
    principal == wire::HOST_WORK_PRINCIPAL
}

/// Whether a recorded request is the `host-work` principal's: its
/// principal, or, for one recorded straight as `rejected` from the refusal
/// list (no principal recorded), its provenance (R9.14 item 2).
fn by_host_work(s: &Stored) -> bool {
    is_host_work(&s.principal) || s.provenance.is_some()
}

/// The detail of the `rejected` receipt a refusal-list entry stands for:
/// the one it records (`withdrawn by the host`, R9.14 item 4), else a
/// failed admission write's (§I.3).
fn refusal_detail(r: &Refusal) -> &str {
    r.detail
        .as_deref()
        .unwrap_or(DETAIL_ACCEPTANCE_NOT_CONFIRMED)
}

/// The `rejected` receipt a refusal-list entry stands for, at `order`:
/// its immutable values, detail and provenance; nothing was accepted.
fn refused_stored(r: &Refusal, order: u64) -> Stored {
    Stored {
        request_id: r.request_id.clone(),
        target: r.target.clone(),
        kind: r.kind,
        payload_digest: r.payload_digest.clone(),
        payload: None,
        state: ReceiptState::Rejected,
        detail: Some(refusal_detail(r).to_string()),
        updated_at: r.updated_at,
        result: None,
        order,
        principal: journal::refused_principal(r.provenance.as_ref()),
        control_gen: 0,
        provenance: r.provenance.clone(),
        queue: false,
        turn: None,
    }
}

/// A turn's replies as the retained history holds them (r8 §D), from the
/// runtime's chat history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnReplies {
    /// The turn's assistant message ids, timeline order (all of them).
    pub ids: Vec<String>,
    pub coverage: Coverage,
}

/// Fills `receipt.result`'s replies from `replies` (at most 32 ids, `more`
/// when more are retained); `None` (no history for the target) leaves them
/// unavailable.
pub fn fill_result(receipt: &mut Receipt, replies: Option<TurnReplies>) {
    let Some(result) = receipt.result.as_mut() else {
        return;
    };
    let TurnReplies { mut ids, coverage } = replies.unwrap_or(TurnReplies {
        ids: Vec::new(),
        coverage: Coverage::Unavailable,
    });
    result.more = ids.len() > wire::MAX_REPLY_MESSAGE_IDS;
    ids.truncate(wire::MAX_REPLY_MESSAGE_IDS);
    result.reply_message_ids = ids;
    result.replies = coverage;
}

/// r8 §D: every receipt `result` in `message` gets its replies from
/// `replies` (the runtime's retained history of the receipt's target, now:
/// late content and eviction show), `None` leaving them unavailable.
pub fn fill_results(
    message: &mut Envelope,
    mut replies: impl FnMut(&Target, &ReceiptResult) -> Option<TurnReplies>,
) {
    let Envelope::Session(m) = message else {
        return;
    };
    let receipts = match &mut m.op {
        Op::Receipt(r) => std::slice::from_mut(r),
        Op::Receipts { receipts } => receipts.as_mut_slice(),
        _ => return,
    };
    for receipt in receipts {
        let Some(result) = &receipt.result else {
            continue;
        };
        let turn = replies(&receipt.target, result);
        fill_result(receipt, turn);
    }
}

/// `detail` is bounded (§1); cut at a char boundary.
fn bounded_detail(d: &str) -> String {
    let mut end = d.len().min(wire::MAX_DETAIL_BYTES);
    while !d.is_char_boundary(end) {
        end -= 1;
    }
    d[..end].to_string()
}
