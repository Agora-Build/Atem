//! The session features of `welcome.features` (atem-session-v1.md appendix
//! "r8", §A) a host advertises.

pub const CHAT_HISTORY_END: &str = "chat.history_end";
pub const CHAT_HISTORY: &str = "chat.history";
pub const CHAT_LOOKUP: &str = "chat.lookup";
pub const CHAT_COVERAGE: &str = "chat.coverage";
pub const RECEIPT_RESULT: &str = "receipt.result";
pub const APPROVAL_SESSION_RULES: &str = "approval.session_rules";
pub const APPROVAL_CARD_REASON: &str = "approval.card_reason";
pub const CHAT_SEND_ACQUIRE: &str = "chat.send_acquire";
pub const APPROVAL_LEASE_FREE: &str = "approval.lease_free";
/// The `model` submission kind (designs/agent-auth.md §5).
pub const SESSION_MODEL: &str = "session.model";
/// Each descriptor's `last_message`: the session's newest message as the
/// viewer's chat history shows it.
pub const SESSION_LAST_MESSAGE: &str = "session.last_message";
/// A `prompt` submit's `deliver: "queue"`: given to the agent at once when
/// it can be, else kept until it can (session-v1 §J), and what an open chat
/// gets and may ask about the messages that wait. A client sends
/// `deliver: "X"` only when the welcome lists `chat.X`.
pub const CHAT_QUEUE: &str = "chat.queue";
/// A task prompt's chat-v1 user message carries `task: {task_id, prompt}`
/// (designs/task-results.md §3.1; agreed with Astation, #120 7689758065):
/// the task's id and the sender's text, live, recovered and in history
/// pages, for every attachment that may open the chat.
pub const CHAT_TASK_TURNS: &str = "chat.task_turns";

/// What this host implements and advertises in `welcome.features`, in the
/// appendix's order. A feature is added here only once its fixtures pass
/// (§A). Every r8 feature is implemented, and `session.model`,
/// `session.last_message`, `chat.queue` and `chat.task_turns`.
pub const FEATURES: &[&str] = &[
    CHAT_HISTORY_END,
    CHAT_HISTORY,
    CHAT_LOOKUP,
    CHAT_COVERAGE,
    RECEIPT_RESULT,
    APPROVAL_SESSION_RULES,
    APPROVAL_CARD_REASON,
    CHAT_SEND_ACQUIRE,
    APPROVAL_LEASE_FREE,
    SESSION_MODEL,
    SESSION_LAST_MESSAGE,
    CHAT_QUEUE,
    CHAT_TASK_TURNS,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// Task turns in the history (designs/task-results.md §3.1): this host
    /// marks them and lists the feature, last.
    #[test]
    fn chat_task_turns_is_advertised() {
        assert_eq!(CHAT_TASK_TURNS, "chat.task_turns");
        assert_eq!(FEATURES.last(), Some(&CHAT_TASK_TURNS));
    }
}
