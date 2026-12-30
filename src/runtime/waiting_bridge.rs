//! Chat messages that wait (session-v1 §J, `chat.queue`): why the agent takes
//! none now, and what the open chats hear of them. The session host keeps the
//! messages and gives them (`SessionHost::set_wait_reason`).
use super::*;
use crate::chat::codex::adapter::FIRST_PROMPT;
use crate::chat::files::FileRef;
use crate::session_protocol::host::{Cancel, Gone, Kept, WaitReason, code_text};
use crate::session_protocol::wire::ErrorCode;

/// A `cancel`'s conversation, or `send_anyway`'s.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Asker {
    attachment: String,
    sid: String,
    conversation: String,
}

#[derive(Default)]
pub(super) struct Waiting {
    /// What `status.waiting` last said, by session.
    told: HashMap<String, (usize, WaitReason)>,
    /// `cancel`s of a message that is being written, by its request.
    cancels: Vec<(String, Asker)>,
    /// The messages whose `waiting` an open chat is still to get, for want of
    /// room in its channel: by session and conversation.
    owed: BTreeMap<(String, String), VecDeque<String>>,
}

/// Why the agent of `session` takes no chat message now: the one place that
/// decides it. `task`: a task's turn may run there; `keys`: a command, a
/// `model` switch or a menu's Escape is on its way to the terminal. `None`
/// too where a message would wait for somebody at the machine: its dispatch
/// refuses it, with why.
pub(super) fn wait_reason(session: &BrokerSession, task: bool, keys: bool) -> Option<WaitReason> {
    use crate::runtime::worker_protocol::Held;
    if task {
        return Some(WaitReason::Task);
    }
    if !session.chat_v1 {
        let offered = session.provider == Provider::Claude.as_str() || session.chat_offered;
        return (offered && session.chat_reason.is_none()).then_some(WaitReason::Agent);
    }
    if session.menu() {
        return Some(WaitReason::Menu);
    }
    let status = session.chat.status();
    match session.held {
        Some(Held::Approval) => return Some(WaitReason::Approval),
        // A question that only a running turn asks takes no prompt's Enter
        // once the agent is ready again.
        Some(Held::Question) if session.held_all || !session.chat.takes_prompt() => {
            return Some(WaitReason::Question);
        }
        _ => {}
    }
    match status.state {
        ChatState::Waiting => Some(WaitReason::Approval),
        ChatState::Unknown => {
            (status.detail.as_deref() != Some(FIRST_PROMPT)).then_some(WaitReason::Agent)
        }
        _ if keys => Some(WaitReason::Agent),
        _ => (session.chat.has_unsent_input(session.draft_count())).then_some(WaitReason::Typing),
    }
}

impl HostBridge {
    /// Tells the session host why the agent of `sid` takes no chat message
    /// now, when that changed.
    pub(super) fn sync_wait_reason(&mut self, sid: &str, cx: &mut Cx) {
        let task = match self.view_pauses.get(sid) {
            Some(pauses) => pauses.iter().any(|p| !p.delivers),
            // A pause ends after a day at the latest, its turn may not.
            None => self.host.has_open_request(wire::HOST_WORK_PRINCIPAL, sid),
        };
        let keys = self.pending.iter().any(|((s, _), pending)| {
            let typed = match pending {
                Pending::Delivered(_, detail) => *detail == DETAIL_SENT_AS_COMMAND,
                Pending::Model(..) | Pending::CloseMenu(_) => true,
                _ => false,
            };
            s == sid && typed
        });
        let Some(session) = session_of(cx, sid) else {
            return;
        };
        let reason = (session.state == BrokerState::Running)
            .then(|| wait_reason(session, task, keys))
            .flatten();
        if reason != self.host.wait_reason(sid) {
            self.host.set_wait_reason(sid, reason);
            let effects = self.host.take_effects();
            self.exec(effects, cx);
        }
    }

    /// The pinned device list's word on the own devices whose messages wait
    /// since the last run (§H).
    pub(super) fn sync_message_senders(&mut self) {
        if self.host.asks_the_list() {
            let members = crate::runtime::delegated::start::controllers(&self.start_view());
            self.host.set_members(members);
        }
    }

    // ── What the open chats hear ──

    /// `status.waiting`, and `opened`'s list of the messages that wait.
    pub(super) fn add_waiting(&self, env: &mut ChatEnvelope) {
        let kept = self.host.kept(&env.agent_id);
        if kept.is_empty() {
            return;
        }
        let waiting = json!({"n": kept.len(), "reason": self.told_reason(&env.agent_id).as_str()});
        match env.op.as_str() {
            "status" => {
                env.body.insert("waiting".into(), waiting);
            }
            "opened" => {
                if let Some(status) = env.body.get_mut("status").and_then(Value::as_object_mut) {
                    status.insert("waiting".into(), waiting);
                }
                let ids: Vec<&str> = kept.iter().map(|k| k.request_id.as_str()).collect();
                env.body.insert("waiting".into(), json!(ids));
            }
            _ => {}
        }
    }

    /// Why the messages of `sid` wait: the agent takes them, one after the
    /// other, when nothing else is in the way.
    fn told_reason(&self, sid: &str) -> WaitReason {
        self.host.wait_reason(sid).unwrap_or(WaitReason::Agent)
    }

    /// A new `status` wherever the number of messages that wait, or why they
    /// do, changed; and the `waiting` events there is room for again.
    pub(super) fn waiting_pass(&mut self, cx: &mut Cx) {
        let sids: Vec<String> = self.per.keys().cloned().collect();
        self.waiting
            .told
            .retain(|sid, _| self.per.contains_key(sid));
        for sid in sids {
            let n = self.host.kept(&sid).len();
            let now = (n > 0).then(|| (n, self.told_reason(&sid)));
            if self.waiting.told.get(&sid).copied() == now {
                continue;
            }
            match now {
                Some(now) => self.waiting.told.insert(sid.clone(), now),
                None => self.waiting.told.remove(&sid),
            };
            if let Some(status) = session_of(cx, &sid).map(|s| s.chat.status().clone()) {
                self.broadcast(&sid, &Out::Status(status), None, cx);
            }
        }
        let owed: Vec<(String, String)> = self.waiting.owed.keys().cloned().collect();
        for (sid, conversation) in owed {
            self.send_owed(&sid, &conversation, cx);
        }
    }

    /// The `waiting` of each message `opened` just listed.
    pub(super) fn waiting_opened(&mut self, sid: &str, conversation: &str, cx: &mut Cx) {
        let ids = (self.host.kept(sid).iter()).map(|k| k.request_id.clone());
        let ids: VecDeque<String> = ids.collect();
        let key = (sid.to_string(), conversation.to_string());
        self.waiting.owed.insert(key, ids);
        self.send_owed(sid, conversation, cx);
    }

    /// `Effect::Waiting`.
    pub(super) fn message_waits(&mut self, sid: &str, request_id: &str, cx: &mut Cx) {
        for conversation in self.conversations_of(sid) {
            let key = (sid.to_string(), conversation.clone());
            let owed = self.waiting.owed.entry(key).or_default();
            owed.push_back(request_id.to_string());
            self.send_owed(sid, &conversation, cx);
        }
    }

    fn conversations_of(&self, sid: &str) -> Vec<String> {
        let chats = self.chats.get(sid);
        chats.map_or_else(Vec::new, |c| c.map.keys().cloned().collect())
    }

    fn send_owed(&mut self, sid: &str, conversation: &str, cx: &mut Cx) {
        let key = (sid.to_string(), conversation.to_string());
        let attachment = (self.chats.get(sid))
            .and_then(|c| c.map.get(conversation))
            .map(|c| c.attachment.clone());
        let Some(attachment) = attachment else {
            self.waiting.owed.remove(&key);
            return;
        };
        while self.r9.backlog(&attachment) <= R9_FRAME_BACKLOG {
            let Some(id) = (self.waiting.owed.get_mut(&key)).and_then(VecDeque::pop_front) else {
                self.waiting.owed.remove(&key);
                return;
            };
            let kept = self.host.kept(sid).iter().find(|k| k.request_id == id);
            let Some(kept) = kept.cloned() else {
                continue;
            };
            let files = self.files_of(sid, &kept);
            if let Some(head) = self.next_head(sid, conversation, cx) {
                let text = crate::chat::session::redact(&kept.text);
                let message = chat_wire::WaitingMessage {
                    request_id: &kept.request_id,
                    text: &text,
                    files: &files,
                    at: kept.at,
                };
                let env = chat_wire::waiting(conversation, sid, (&head.0, head.1), message);
                self.send_chat(&attachment, env, cx);
            }
        }
    }

    fn files_of(&self, sid: &str, kept: &Kept) -> Vec<FileRef> {
        let mut gone = FilesPass::default();
        (self.files.refs(sid, &kept.file_ids, &mut gone)).unwrap_or_default()
    }

    /// `Effect::WaitingGone`, then the answers to who wanted it back while it
    /// was being written.
    pub(super) fn message_gone(&mut self, sid: &str, request_id: &str, gone: Gone, cx: &mut Cx) {
        for conversation in self.conversations_of(sid) {
            let asker = self.asker(sid, &conversation);
            let outcome = [("outcome", json!(gone.as_str()))];
            self.tell(asker, "waiting_gone", Some(request_id), &outcome, cx);
        }
        let outcome = match gone {
            Gone::Given => "given",
            _ => "unknown",
        };
        let cancels = std::mem::take(&mut self.waiting.cancels);
        let (now, later) = cancels.into_iter().partition(|(id, _)| id == request_id);
        self.waiting.cancels = later;
        for (id, asker) in now {
            self.cancel_result(asker, &id, outcome, cx);
        }
    }

    // ── cancel ──

    pub(super) fn cancel(&mut self, attachment: &str, env: &ChatEnvelope, cx: &mut Cx) {
        let (sid, conversation) = (&env.agent_id, &env.conversation_id);
        let Some(id) = env.body.get("requestId").and_then(Value::as_str) else {
            return;
        };
        let Some(asker) = self.open_asker(attachment, env, Some(id), cx) else {
            return;
        };
        let (done, effects) = self.host.cancel(attachment, sid, id);
        self.exec(effects, cx);
        match done {
            Cancel::Now(outcome) => self.cancel_result(asker, id, outcome, cx),
            Cancel::AfterTheWrite => self.waiting.cancels.push((id.to_string(), asker)),
            Cancel::Forbidden => {
                let head = self.next_head(sid, conversation, cx);
                let text = code_text(ErrorCode::Forbidden);
                let env = chat_error(conversation, sid, head, Some(id), "forbidden", text);
                self.send_chat(attachment, env, cx);
            }
        }
    }

    fn cancel_result(&mut self, asker: Asker, id: &str, outcome: &str, cx: &mut Cx) {
        let outcome = [("outcome", json!(outcome))];
        self.tell(Some(asker), "cancel_result", Some(id), &outcome, cx);
    }

    /// Who asks in `env`, whose conversation must be open here; else it is told
    /// `stale_target`.
    fn open_asker(
        &mut self,
        attachment: &str,
        env: &ChatEnvelope,
        request_id: Option<&str>,
        cx: &mut Cx,
    ) -> Option<Asker> {
        let (sid, conversation) = (&env.agent_id, &env.conversation_id);
        let asker = self.asker(sid, conversation);
        if let Some(asker) = asker.filter(|a| a.attachment == attachment) {
            return Some(asker);
        }
        let text = "the conversation isn't open; open the chat again";
        let env = chat_error(conversation, sid, None, request_id, "stale_target", text);
        self.send_chat(attachment, env, cx);
        None
    }

    fn asker(&self, sid: &str, conversation: &str) -> Option<Asker> {
        let open = self.chats.get(sid)?.map.get(conversation)?;
        Some(Asker {
            attachment: open.attachment.clone(),
            sid: sid.to_string(),
            conversation: conversation.to_string(),
        })
    }

    /// One event into the conversation of `asker`, while it is open.
    fn tell(
        &mut self,
        asker: Option<Asker>,
        op: &str,
        request_id: Option<&str>,
        fields: &[(&str, Value)],
        cx: &mut Cx,
    ) {
        let Some(to) = asker.filter(|a| self.asker(&a.sid, &a.conversation).as_ref() == Some(a))
        else {
            return;
        };
        let head = self.next_head(&to.sid, &to.conversation, cx);
        let fields = fields.iter().map(|(k, v)| (k.to_string(), v.clone()));
        let mut body: Map<String, Value> = fields.collect();
        if let Some(id) = request_id {
            body.insert("requestId".into(), json!(id));
        }
        let env = chat_envelope(&to.conversation, &to.sid, op, head, body);
        self.send_chat(&to.attachment, env, cx);
    }
}
