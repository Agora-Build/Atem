//! Session feature `chat.task_turns` in the bridge (designs/task-results.md
//! §3; agreed with Astation, #120 7689758065): the chat-v1 user message of
//! a task's prompt carries `task: {task_id, prompt}`, the task's id and the
//! sender's own text (redacted, none when blank or no longer kept), for
//! every attachment that may open the chat, view-only ones too (their
//! framing tags masked as any chat-v1 text is, `send_chat`).
//!
//! - **Live.** The receipt id of each task prompt this runtime submits (a
//!   v1 task's, a delegated task's attempt) is kept with its task's mark
//!   (`note_task_prompt`) until the chat pairs the prompt with its user
//!   message: that message is marked in the retained history and in what
//!   goes out (`mark_out`, from `chat_outs`). The receipt's end drops it.
//! - **Stored.** The work pass stores the task's `user_message_id`
//!   (`WorkRecord`, kept by session process in the store's `task_turns`);
//!   a task's user message seen while its receipt wasn't noted (a prompt
//!   dispatched after a restart) is marked then, and the whole message
//!   goes again to open conversations (`note_task_turn`).
//! - **Again.** A worker's history never carries marks: where it replaced
//!   the broker's (an adopted worker's snapshot, a reload;
//!   `BrokerSession::task_marks_due`), and in every session after a
//!   payload drop (the prompt goes, the id stays), the retained messages
//!   are marked again from the store (`mark_task_turns`).
use super::*;
use crate::chat::session::{Role, TaskMark};
use crate::runtime::host_work::WorkRecord;

impl HostBridge {
    /// The task prompt `receipt_id` of `r` was submitted: the user message
    /// the chat pairs with it carries `r`'s mark. Only while its receipt is
    /// live (accepted or executing); entries whose receipt ended without a
    /// user message are dropped here.
    pub(super) fn note_task_prompt(&mut self, receipt_id: &str, r: &WorkRecord) {
        let host = &self.host;
        let live = |rid: &str| {
            host.receipt(rid).is_some_and(|rc| {
                matches!(rc.state, ReceiptState::Accepted | ReceiptState::Executing)
            })
        };
        self.task_prompts.retain(|rid, _| live(rid));
        if live(receipt_id) {
            self.task_prompts.insert(
                receipt_id.to_string(),
                TaskMark::of(&r.task.task_id, &r.task.prompt),
            );
        }
    }

    /// What goes out of `sid`'s chat carries its task marks: the user
    /// message of a prompt `note_task_prompt` noted is marked now, in the
    /// retained history and in `out`; any other user message goes as the
    /// retained history marks it (a reload's recovered ones).
    pub(in crate::runtime::host_bridge) fn mark_out(
        &mut self,
        sid: &str,
        out: &mut Out,
        cx: &mut Cx,
    ) {
        let (Out::Message(message) | Out::Recovered { message, .. }) = out else {
            return;
        };
        if message.role != Role::User {
            return;
        }
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        let noted = message
            .request_id
            .as_deref()
            .and_then(|r| self.task_prompts.remove(r));
        if let Some(mark) = noted {
            session.chat.mark_task(&message.message_id, mark.clone());
            message.task = Some(mark);
        } else if let Some(mark) = session.chat.task_mark(&message.message_id) {
            message.task = Some(mark.clone());
        }
    }

    /// The work pass's look at a task whose prompt went (`r`, its
    /// `user_message_id` as stored): its user message, retained in its
    /// session's process, carries its mark. One that doesn't yet (its
    /// receipt wasn't noted: a prompt dispatched after a restart) is
    /// marked now and goes again, whole, to the session's open
    /// conversations.
    pub(super) fn note_task_turn(&mut self, r: &WorkRecord, cx: &mut Cx) {
        let Some(user_message_id) = r.user_message_id.as_deref() else {
            return;
        };
        let sid = r.task.target.session_id.as_str();
        let Some(session) =
            session_of(cx, sid).filter(|s| s.process_gen == r.task.target.process_gen)
        else {
            return;
        };
        if session
            .chat
            .task_mark(user_message_id)
            .is_some_and(|m| m.task_id == r.task.task_id)
        {
            return;
        }
        let mark = TaskMark::of(&r.task.task_id, &r.task.prompt);
        if !session.chat.mark_task(user_message_id, mark) {
            return;
        }
        let message = session
            .chat
            .retained()
            .find(|m| m.message_id == user_message_id)
            .cloned();
        if let Some(message) = message {
            self.broadcast(sid, &Out::Message(message), None, cx);
        }
    }

    /// Task turns marked again from the store, in each session whose
    /// history its worker's replaced (`task_marks_due`), and in every
    /// session after a payload drop (`task_marks_stale`): each retained
    /// user message the store names for the session's process carries its
    /// task's id and its prompt as stored now. Waits while no store is
    /// open; a store that can't be read leaves the marks as they are (a
    /// runtime.log line).
    pub(in crate::runtime::host_bridge) fn mark_task_turns(&mut self, cx: &mut Cx) {
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let all = std::mem::take(&mut self.task_marks_stale);
        for (id, session) in cx.sessions.iter_mut() {
            if !std::mem::take(&mut session.task_marks_due) && !all {
                continue;
            }
            let turns = match store.task_turns(id.as_str(), &session.process_gen) {
                Ok(turns) => turns,
                Err(error) => {
                    eprintln!("atem runtime: {id}: task turns not marked again: {error}");
                    continue;
                }
            };
            let retained: HashSet<String> = session
                .chat
                .retained()
                .filter(|m| m.role == Role::User)
                .map(|m| m.message_id.clone())
                .collect();
            for turn in turns {
                if retained.contains(&turn.user_message_id) {
                    let prompt = turn.prompt.as_deref().unwrap_or_default();
                    let mark = TaskMark::of(&turn.task_id, prompt);
                    session.chat.mark_task(&turn.user_message_id, mark);
                }
            }
        }
    }
}
