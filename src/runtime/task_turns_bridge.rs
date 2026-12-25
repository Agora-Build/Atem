//! Session feature `chat.task_turns` in the bridge (designs/task-results.md
//! §3; agreed with Astation, #120 7689758065): the chat-v1 user message of
//! a task's prompt carries `task: {task_id, prompt}`, the task's id and the
//! sender's own text (redacted, none when blank or no longer kept), for
//! every attachment that may open the chat, view-only ones too (their
//! framing tags masked as any chat-v1 text is, `send_chat`). A result
//! delivery's prompt (`collab::Frame::Result`, `Frame::HostResult`) is a
//! reply as data, never a task turn: it carries none.
//!
//! - **Live.** The receipt id of each task prompt this runtime submits (the
//!   task's attempt) is kept with its task's mark
//!   (`note_task_prompt`) until the chat pairs the prompt with its user
//!   message: that message is marked in the retained history and in what
//!   goes out, and the task's `user_message_id` is stored with it
//!   (`mark_out`, from `chat_outs`). The receipt's end drops it, except an
//!   error's (the chat's 10 s acceptance timeout among them): the chat
//!   pairs the session's next user entry with that prompt when it is the
//!   prompt's, so its mark waits for that one message.
//! - **Stored.** The work pass stores the task's `user_message_id` too
//!   (`WorkRecord`, kept by session process in the store's `task_turns`);
//!   a task's user message seen while its receipt wasn't noted (a prompt
//!   dispatched after a restart) is marked then, and the whole message
//!   goes again to open conversations (`note_task_turn`).
//! - **Again.** A worker's history never carries marks: where it replaced
//!   the broker's (an adopted worker's snapshot, a reload;
//!   `BrokerSession::task_marks_due`), and in the sessions of the tasks a
//!   payload drop reached (the prompt goes, the id stays), the retained
//!   messages are marked again from the store (`mark_task_turns`).
use super::*;
use crate::chat::session::{Role, TaskMark};
use crate::runtime::host_work::{Store, WorkRecord};

/// The bridge's task turns in memory (see the module doc).
#[derive(Default)]
pub(in crate::runtime::host_bridge) struct TaskTurns {
    /// The task prompts this runtime submitted whose user message the
    /// chat hasn't paired yet: receipt id → its task's mark.
    noted: HashMap<String, TaskMark>,
    /// Per session, a noted prompt whose receipt ended with an error: the
    /// session's next user message spends it, and carries its mark when it
    /// is that prompt's (the chat's own link after its acceptance timeout).
    expired: HashMap<String, (String, TaskMark)>,
    /// The sessions of the tasks whose payloads went (`work_cleanup`).
    dropped: BTreeSet<String>,
    /// A store read failed at the last re-mark (its runtime.log line
    /// written once until one reads).
    failing: bool,
}

impl TaskTurns {
    /// The prompt `request_id` of `sid` ended with an error: its mark
    /// waits for the session's next user message.
    pub(in crate::runtime::host_bridge) fn errored(&mut self, sid: &str, request_id: &str) {
        if let Some(mark) = self.noted.remove(request_id) {
            self.expired
                .insert(sid.to_string(), (request_id.to_string(), mark));
        }
    }

    /// A payload drop reached the tasks of `sessions`: their task turns
    /// are marked again at the next pass (their prompts went).
    pub(in crate::runtime::host_bridge) fn payloads_dropped(
        &mut self,
        sessions: impl IntoIterator<Item = String>,
    ) {
        self.dropped.extend(sessions);
    }

    /// Tests: no noted prompt waits for its user message.
    #[cfg(test)]
    pub(in crate::runtime::host_bridge) fn nothing_noted(&self) -> bool {
        self.noted.is_empty() && self.expired.is_empty()
    }

    /// Tests: every noted prompt forgotten (as a restart loses them).
    #[cfg(test)]
    pub(in crate::runtime::host_bridge) fn forget(&mut self) {
        self.noted.clear();
        self.expired.clear();
    }

    /// Tests: the sessions a payload drop left to mark again.
    #[cfg(test)]
    pub(in crate::runtime::host_bridge) fn dropped(&self) -> &BTreeSet<String> {
        &self.dropped
    }

    /// The prompt `request_id`'s turn ended: nothing waits for it.
    pub(in crate::runtime::host_bridge) fn ended(&mut self, request_id: &str) {
        self.noted.remove(request_id);
    }

    /// The mark a user message of `sid` carrying `request_id` takes, if
    /// any; a live one (`live`) spends the session's errored prompt.
    fn take(&mut self, sid: &str, request_id: Option<&str>, live: bool) -> Option<TaskMark> {
        let expired = if live { self.expired.remove(sid) } else { None };
        let request_id = request_id?;
        if let Some(mark) = self.noted.remove(request_id) {
            return Some(mark);
        }
        expired
            .filter(|(rid, _)| rid == request_id)
            .map(|(_, mark)| mark)
    }
}

/// `task_id` delivers a result to the session that sent its task (a local
/// reply's, `Frame::Result`, or another host's, `Frame::HostResult`), or a
/// line of Atem's own: its prompt is data, never a task turn. A store that
/// can't be read says so too: no mark.
fn delivers_a_result(store: &Store, task_id: &str) -> bool {
    let local = crate::runtime::collab::results::delivered_by(&store.db, task_id);
    let remote = crate::runtime::delegated::results_back::delivery_of(&store.db, task_id);
    let line = store
        .work(task_id)
        .map(|record| record.is_some_and(|r| r.atem_line));
    !matches!((local, remote, line), (Ok(None), Ok(None), Ok(false)))
}

impl HostBridge {
    /// The task prompt `receipt_id` of `r` was submitted: the user message
    /// the chat pairs with it carries `r`'s mark. Only while its receipt is
    /// live (accepted or executing); entries whose receipt ended without a
    /// user message are dropped here. A result delivery's is never noted.
    pub(super) fn note_task_prompt(&mut self, receipt_id: &str, r: &WorkRecord) {
        let host = &self.host;
        let live = |rid: &str| {
            host.receipt(rid).is_some_and(|rc| {
                matches!(rc.state, ReceiptState::Accepted | ReceiptState::Executing)
            })
        };
        self.task_turns.noted.retain(|rid, _| live(rid));
        let delivery = self
            .work
            .store
            .as_ref()
            .is_none_or(|store| delivers_a_result(store, &r.task.task_id));
        if live(receipt_id) && !delivery {
            self.task_turns.noted.insert(
                receipt_id.to_string(),
                TaskMark::of(&r.task.task_id, &r.task.prompt),
            );
        }
    }

    /// What goes out of `sid`'s chat carries its task marks: the user
    /// message of a prompt `note_task_prompt` noted is marked now, in the
    /// retained history and in `out`, and its task stores its
    /// `user_message_id`; any other user message goes as the retained
    /// history marks it (a reload's recovered ones).
    pub(in crate::runtime::host_bridge) fn mark_out(
        &mut self,
        sid: &str,
        out: &mut Out,
        cx: &mut Cx,
    ) {
        let live = matches!(out, Out::Message(_));
        let (Out::Message(message) | Out::Recovered { message, .. }) = out else {
            return;
        };
        if message.role != Role::User {
            return;
        }
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        let noted = self
            .task_turns
            .take(sid, message.request_id.as_deref(), live);
        if let Some(mark) = noted {
            session.chat.mark_task(&message.message_id, mark.clone());
            let process_gen = session.process_gen.clone();
            self.store_user_message(&mark.task_id, sid, &process_gen, &message.message_id);
            message.task = Some(mark);
        } else if let Some(mark) = session.chat.task_mark(&message.message_id) {
            message.task = Some(mark.clone());
        }
    }

    /// `task_id`'s prompt became the user message `message_id` of `sid`'s
    /// process `process_gen`: stored with the task once (where its turn is
    /// found again, `Store::task_turns`), whatever state it is in (one of
    /// unknown outcome the work pass no longer reads). A store that can't
    /// be read or written leaves it to the work pass (a runtime.log line).
    fn store_user_message(&self, task_id: &str, sid: &str, process_gen: &str, message_id: &str) {
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let stored = store.work(task_id).and_then(|record| match record {
            Some(mut r)
                if r.user_message_id.is_none()
                    && r.session_id() == sid
                    && r.process_gen() == process_gen =>
            {
                r.user_message_id = Some(message_id.to_string());
                store.save_work(&r)
            }
            _ => Ok(()),
        });
        if let Err(error) = stored {
            eprintln!("atem runtime: {sid}: task {task_id}'s user message not stored: {error}");
        }
    }

    /// The work pass's look at a task whose prompt went (`r`, its
    /// `user_message_id` as stored): its user message, retained in its
    /// session's process, carries its mark. One that doesn't yet (its
    /// receipt wasn't noted: a prompt dispatched after a restart) is
    /// marked now and goes again, whole, to the session's open
    /// conversations. A result delivery's never is.
    pub(super) fn note_task_turn(&mut self, r: &WorkRecord, cx: &mut Cx) {
        let Some(user_message_id) = r.user_message_id.as_deref() else {
            return;
        };
        let sid = r.session_id();
        let Some(session) = session_of(cx, sid).filter(|s| s.process_gen == r.process_gen()) else {
            return;
        };
        if !session.chat.retains(user_message_id)
            || session
                .chat
                .task_mark(user_message_id)
                .is_some_and(|m| m.task_id == r.task.task_id)
        {
            return;
        }
        if self
            .work
            .store
            .as_ref()
            .is_none_or(|store| delivers_a_result(store, &r.task.task_id))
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
    /// history its worker's replaced (`task_marks_due`), and in the
    /// sessions of the tasks a payload drop reached: each retained user
    /// message the store names for the session's process carries its
    /// task's id and its prompt as stored now (a result delivery's none).
    /// Waits while no store is open; a session whose turns can't be read
    /// keeps its marks as they are and is tried again at the next pass (a
    /// runtime.log line, once until a read succeeds).
    pub(in crate::runtime::host_bridge) fn mark_task_turns(&mut self, cx: &mut Cx) {
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let dropped = std::mem::take(&mut self.task_turns.dropped);
        for (id, session) in cx.sessions.iter_mut() {
            if !session.task_marks_due && !dropped.contains(id.as_str()) {
                continue;
            }
            let turns = match store.task_turns(id.as_str(), &session.process_gen) {
                Ok(turns) => turns,
                Err(error) => {
                    if !std::mem::replace(&mut self.task_turns.failing, true) {
                        eprintln!("atem runtime: {id}: task turns not marked again: {error}");
                    }
                    session.task_marks_due = true;
                    continue;
                }
            };
            self.task_turns.failing = false;
            session.task_marks_due = false;
            let retained: HashSet<String> = session
                .chat
                .retained()
                .filter(|m| m.role == Role::User)
                .map(|m| m.message_id.clone())
                .collect();
            for turn in turns {
                if retained.contains(&turn.user_message_id)
                    && !delivers_a_result(store, &turn.task_id)
                {
                    let prompt = turn.prompt.as_deref().unwrap_or_default();
                    let mark = TaskMark::of(&turn.task_id, prompt);
                    session.chat.mark_task(&turn.user_message_id, mark);
                }
            }
        }
    }
}
