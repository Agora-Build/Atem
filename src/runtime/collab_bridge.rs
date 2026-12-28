//! What `atem message` does (designs/messages-and-tasks.md): messages and
//! tasks sent from this host to an address, on this host or others, or to the
//! people in Astation, their replies, and the delivery of tasks' answers into
//! the sessions that sent them.
use super::delegated_send_pass::{SEAL_UNAVAILABLE, STORE_UNAVAILABLE};
use super::*;
use crate::runtime::collab::results::{
    self, Binding, Origin, Reply, ReplyState, ResultRow, ReturnGrant, Submission,
};
use crate::runtime::collab::{
    self, Answers, Directory, DirectoryAgent, DirectoryProject, ForGood, ItemView, Replied,
    SendRequest, Sent, To,
};
use crate::runtime::collab_context::{self, ContextSpec, VaultRef};
use crate::runtime::delegated::send_plan;
use anyhow::{Result, anyhow, bail};
use atem_client::host_mail::HostRef;
use atem_client::session::items::{Activity, Address, Aim, Entry, EntryTo, MAX_MESSAGE_TEXT_BYTES};

/// A reply's text fits the task that carries it to its sender.
const MAX_REPLY_TEXT: usize = atem_client::session::host_work::MAX_REPLY_TEXT_BYTES;

/// The return grants a pass looks at, at most (`collab_result_pass`): after
/// an input changed, thousands may be due at once.
const GRANTS_PER_PASS: i64 = 256;

/// The snapshots known before anything is published: a memory's text; a vault
/// entry is checked once it is read back.
fn known(specs: &[ContextSpec]) -> Vec<hw::ContextSnapshot> {
    specs
        .iter()
        .filter_map(ContextSpec::known_snapshot)
        .collect()
}

/// Whether `task` takes its agent's reply: in its turn, or Paused with that
/// turn over (a reply made before a person decides is what Done completes it
/// with, designs/messages-and-tasks.md §8, §9).
fn takes_reply(task: &WorkRecord) -> bool {
    task.state.in_turn() || task.state.undecided()
}

/// A context publication that failed for good (never retried).
fn publication_refused(error: &anyhow::Error) -> bool {
    let detail = error.to_string();
    error.is::<ForGood>()
        || matches!(
            detail.as_str(),
            "context changed"
                | "invalid context snapshot"
                | "context profile changed"
                | collab_context::VAULT_NEEDS_E2E
                | collab_context::VAULT_CREDENTIAL
                | crate::memory::repo_directory::NOT_CONTEXT
        )
        || detail.starts_with("ambiguous vault reference")
        || detail.starts_with("limit:")
}

/// Why `task` could never be dispatched on its host, as an error for good
/// (`collab::task_problem`).
fn fits(task: &hw::WorkTask) -> Result<()> {
    match collab::task_problem(task) {
        Some(problem) => Err(ForGood(problem.into(), Reason::NotAccepted).into()),
        None => Ok(()),
    }
}

/// Why `sent` could never be dispatched, or read in Astation, as [`fits`]
/// says; `me` is any host's target. One that is only vault entries is judged
/// once they are read.
fn sent_fits(sent: &Sent, me: HostTarget) -> Result<()> {
    if sent.text.trim().is_empty() && sent.context.is_empty() && !sent.specs.is_empty() {
        return Ok(());
    }
    if sent.kind == Kind::Message && sent.text.len() > MAX_MESSAGE_TEXT_BYTES {
        let why = "a message's text is at most 16 KiB";
        return Err(ForGood(why.into(), Reason::NotAccepted).into());
    }
    fits(&sent.task(me)?)
}

impl HostBridge {
    fn collab_origin(&self, session: &BrokerSession) -> Origin {
        let host = self.work_host();
        Origin {
            target: wire::Target {
                account_id: host.account_id,
                atem_device_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
                session_id: session.id.to_string(),
                process_gen: session.process_gen.clone(),
            },
            control_gen: self.host.control_gen("local"),
        }
    }

    /// Whether `origin` still takes the result of a task it sent: the same
    /// process of its session, `local`'s authority unchanged.
    pub(super) fn collab_origin_live(
        &self,
        origin: &Origin,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> bool {
        SessionId::parse(&origin.target.session_id)
            .and_then(|s| sessions.get(&s))
            .is_some_and(|s| s.is_live() && s.process_gen == origin.target.process_gen)
            && self.host.control_gen("local") == origin.control_gen
            && self.work_host().contains(&origin.target)
    }

    /// The provider turn `task`'s prompt became (spec section 10): stored
    /// with the task once known; before that, from its receipt's result, or
    /// from the target session's chat while that turn runs or in its
    /// history. Never the session's turn of the moment.
    pub(super) fn collab_task_turn(
        &self,
        task: &WorkRecord,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Option<String> {
        if let Some(turn) = &task.turn_id {
            return Some(turn.clone());
        }
        let receipt = task.attempt_id.as_deref()?;
        if let Some(turn) = self
            .task_receipt(task)
            .and_then(|r| r.result)
            .map(|r| r.turn_id)
        {
            return Some(turn);
        }
        let session = SessionId::parse(task.session_id())
            .and_then(|s| sessions.get(&s))
            .filter(|s| s.process_gen == task.process_gen())?;
        if session.chat.current_request_id() == Some(receipt) {
            return session.chat.current_turn_id().map(str::to_string);
        }
        session
            .chat
            .retained()
            .find(|m| m.request_id.as_deref() == Some(receipt))
            .map(|m| m.turn_id.clone())
    }

    /// The user message `task`'s prompt became in its turn (r8 §D), stored
    /// with the turn once known (designs/task-results.md §1.3, §3.2): from
    /// its receipt's result, else from the target session's chat (the user
    /// message that carried its receipt, retained or recorded when it
    /// arrived).
    pub(super) fn collab_task_user_message(
        &self,
        task: &WorkRecord,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Option<String> {
        if let Some(id) = &task.user_message_id {
            return Some(id.clone());
        }
        if let Some(id) = self
            .task_receipt(task)
            .and_then(|r| r.result)
            .map(|r| r.user_message_id)
        {
            return Some(id);
        }
        SessionId::parse(task.session_id())
            .and_then(|s| sessions.get(&s))
            .filter(|s| s.process_gen == task.process_gen())?
            .chat
            .user_message_of(task.attempt_id.as_deref()?)
            .map(str::to_string)
    }

    /// `atem message reply`: the calling session's reply to an item sent to
    /// it, by any sender. To a message a session sent it is a message back
    /// ([`Self::message_back`]). To a task ([`takes_reply`] says when), or to
    /// a member device's or a service's message it took, it is the item's one
    /// reply: committed, bound to the item, the session, its process and the
    /// turn the prompt became, before this returns; its
    /// context is published, and a task's is delivered to a local sender,
    /// later and only outside a pause. A pause refuses new sends, never such
    /// a reply.
    pub fn collab_reply(
        &mut self,
        from: &SessionId,
        request: collab::ReplyRequest,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<Replied> {
        self.collab_store_ready()?;
        let session = sessions
            .get(from)
            .filter(|s| s.is_live())
            .ok_or_else(|| anyhow!("the calling session ended"))?;
        // Malformed references are refused before anything is stored. A
        // reply's vault reference names its entry: an ambiguous one could
        // only be found out once the reply was stored.
        if let Some(bare) = request
            .vault
            .iter()
            .find(|v| VaultRef::parse(v).is_ok_and(|r| r.entry.is_none()))
        {
            bail!("ambiguous vault reference {bare}: a reply names the entry, ID:ENTRY@VERSION");
        }
        let references = collab_context::capture(
            &self.work.dir,
            &self.work_host().account_id,
            &request.memory,
            &request.vault,
        )?;
        if request.text.trim().is_empty() && references.is_empty() {
            bail!("a reply needs text");
        }
        if request.text.len() > MAX_REPLY_TEXT {
            bail!("a reply's text is at most 16 KiB");
        }
        if request
            .text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
        {
            bail!("the reply has control characters");
        }
        // Its sender may be remote (`reply_query`): credential values go
        // through the redactor chat-v1 applies to agent output, before the
        // reply is stored and its digest taken. The bound holds for what is
        // stored too.
        let text = crate::chat::session::redact(&request.text);
        if text.len() > MAX_REPLY_TEXT {
            bail!("a reply's text is at most 16 KiB once credential values are redacted");
        }
        let mut reply = Reply {
            binding: Binding {
                task_id: String::new(),
                session_id: from.to_string(),
                process_gen: session.process_gen.clone(),
                turn_id: String::new(),
            },
            text,
            references,
            context: vec![],
            dropped: false,
            turn: false,
        };
        let digest = reply.digest();
        let store = self.work.store.as_ref().unwrap();
        let id = collab::item_id(&store.db, &request.id)?;
        let Some(mut item) = store.work(&id)? else {
            bail!("item {id} isn't on this host");
        };
        let Some(task) = store.row_of(&id, from.as_str(), &session.process_gen)? else {
            bail!("mismatch: item {id} was not sent to this session");
        };
        let message = task.state.kind == Kind::Message;
        if message {
            if task.state.status != Status::Consumed {
                bail!("message {id} didn't reach this session yet");
            }
            if task.reply_to.is_some() {
                bail!(
                    "message {id} is itself a reply and takes none; `atem message send` sends a new message"
                );
            }
            match collab::answers(&task) {
                Some(Answers::Object) => {}
                Some(Answers::Message) => {
                    if let Some(back) = collab::message_back_of(&store.db, &id, from.as_str())? {
                        bail!(
                            "message {id} has this session's reply already ({back}); `atem message send` sends a new message"
                        );
                    }
                    let (text, specs) = (reply.text, reply.references);
                    let sent = self.message_back(session, &task, text, specs)?;
                    return Ok(Replied::Message(sent));
                }
                None => bail!(
                    "message {id} came from a host's terminal: no session or device reads a reply to it"
                ),
            }
        }
        if store.delivers(&id)? {
            bail!("task {id} delivers a result as data; it takes no reply");
        }
        // An identical retry returns the reply recorded, whatever happened
        // to the task since.
        if let Some(old) = results::load(&store.db, &id)? {
            if old.digest == digest {
                return Ok(Replied::Reply(Box::new(old)));
            }
            if message && old.state != ReplyState::Refused {
                bail!("message {id} has a reply already");
            }
        }
        if !message && !takes_reply(&task) {
            bail!(
                "task {id} is {}; only a task in its agent's turn takes a reply",
                task.state
            );
        }
        let now = host_now().wall_ms;
        if self.reply_past_deadline(&task, now, &mut None) {
            bail!("{} {id} expired", task.state.kind.as_str());
        }
        let turn = match self.collab_task_turn(&task, sessions) {
            Some(turn) => turn,
            // Nothing follows from a message's turn.
            None if message => String::new(),
            None if task.state.in_turn() => {
                bail!("the turn of task {id} is not known yet; retry in a moment")
            }
            None => {
                bail!("the runtime never saw task {id}'s prompt accepted; no turn binds a reply")
            }
        };
        reply.binding.task_id = id.clone();
        reply.binding.turn_id = turn.clone();
        // What is known now (a memory's text) must fit the task that would
        // carry the reply; a vault entry is checked once it is read.
        let known = known(&reply.references);
        self.collab_reply_fits(&task, &reply, known)?;
        let row = ResultRow::new(reply, now);
        let tx = store.db.unchecked_transaction()?;
        let row = match results::submit(&tx, &row)? {
            Submission::Recorded(row) => row,
            Submission::Stored(row) => {
                if !message {
                    item.turn_id = Some(turn);
                }
                // Finished already, it keeps this reply 30 days from now,
                // counted by the next payload pass, also when its own content
                // went before (a message past its expiry).
                store.save_work(&mut item)?;
                tx.execute(
                    "INSERT OR IGNORE INTO open_records(kind,id) VALUES('work',?1)",
                    [&id],
                )?;
                row
            }
        };
        tx.commit()?;
        Ok(Replied::Reply(Box::new(row)))
    }

    /// The reply of `session` to the message `to`, which it took and which a
    /// session on a host sent: a new message to that session, with `reply_to`,
    /// of the same workflow and project (designs/messages-and-tasks.md §8).
    /// Its id.
    fn message_back(
        &mut self,
        session: &BrokerSession,
        to: &WorkRecord,
        text: String,
        specs: Vec<ContextSpec>,
    ) -> Result<String> {
        self.collab_ready()?;
        let Aim::Project { project_id, .. } = to.task.target.aim() else {
            bail!("message {} names no project to answer under", to.item_id());
        };
        let me = self.work_host();
        let host_id = match to.delegated.host_admitted() {
            Some((host_id, _)) => host_id.to_owned(),
            None => me.atem_device_id,
        };
        let list = self.send_list().ok_or_else(|| anyhow!(NO_LIST))?;
        let host = list
            .host(&host_id)
            .ok_or_else(|| anyhow!("host {host_id} is no longer a host of the device list"))?;
        let host = HostRef {
            host_trust_gen: host.host_trust_gen,
            host_id,
        };
        let now = host_now().wall_ms;
        let sent = Sent {
            kind: Kind::Message,
            task_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: to.task.workflow_id.clone(),
            to: To::Agents {
                project_id: project_id.clone(),
                repo: None,
                session: to.from_session.clone(),
            },
            origin: Some(self.collab_origin(session)),
            reply_to: Some(to.item_id().to_owned()),
            created_at: now,
            expires_at: now.saturating_add(hw::MAX_LIFETIME_MS),
            text,
            context: known(&specs),
            specs,
        };
        self.collab_submit(&sent, &[host])?;
        Ok(sent.task_id)
    }

    /// Whether the task carrying `reply` (with `context`) to its sender could
    /// be dispatched: the same bounds for every sender. An item with no local
    /// sender is measured against the agent that replied.
    fn collab_reply_fits(
        &self,
        task: &WorkRecord,
        reply: &Reply,
        context: Vec<atem_client::session::host_work::ContextSnapshot>,
    ) -> Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let host = self.work_host();
        let to = results::grant(store, &reply.binding.task_id)?
            .map(|grant| grant.origin.target)
            .unwrap_or_else(|| wire::Target {
                account_id: host.account_id,
                atem_device_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
                session_id: reply.binding.session_id.clone(),
                process_gen: reply.binding.process_gen.clone(),
            });
        let carrier = results::delivery_task(
            &task.task.workflow_id,
            &to,
            task.task.expires_at,
            &reply.text,
            context,
        )?;
        fits(&carrier)
    }

    /// Publishes the context of replies (spec section 8) against the binding
    /// stored with each, whatever its session does meanwhile. A reply to a
    /// local task waits while local collaboration is paused; one to a remote
    /// sender's task only while hosting is (`work_pass` doesn't run then). The
    /// scheduling pass then completes the task whose turn is over: with the
    /// reply, or, one refused for good, with its turn's final answer.
    pub(super) fn collab_reply_pass(&mut self) -> Result<()> {
        let local_waits = !self.collab_paused().is_empty() || !self.local_authorized();
        let now = host_now().wall_ms;
        let due =
            results::publishing_due(&self.work.store.as_ref().unwrap().db, now, !local_waits)?;
        // The delegated clock's `D`, read once a pass if a reply needs it.
        let mut d = None;
        for (row, attempts) in due {
            let store = self.work.store.as_ref().unwrap();
            let task_id = row.task_id().to_string();
            let Some(task) = store.work(&task_id)? else {
                continue;
            };
            if self.reply_past_deadline(&task, now, &mut d) {
                // Its task ends first, `expired`, in the scheduling pass: its
                // turn's final answer would complete it once this is refused.
                if task.state.in_turn() {
                    continue;
                }
                self.work.context_jobs.remove(&row.result_id);
                self.collab_reply_refused(&task_id, results::EXPIRED)?;
                continue;
            }
            let Some(job) = self.work.context_jobs.get_mut(&row.result_id) else {
                if self.work.context_jobs.len() < 2 {
                    self.collab_publish_job(row.result_id.clone(), row.reply.references.clone());
                }
                continue;
            };
            let result = match job.try_recv() {
                Ok(r) => r,
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => continue,
                Err(_) => Err(anyhow!("relay unreachable")),
            };
            self.work.context_jobs.remove(&row.result_id);
            let result = result.and_then(|snapshots| {
                self.collab_reply_fits(&task, &row.reply, snapshots.clone())?;
                Ok(snapshots)
            });
            match result {
                Ok(snapshots) => {
                    let store = self.work.store.as_ref().unwrap();
                    let tx = store.db.unchecked_transaction()?;
                    results::published(&tx, &task_id, snapshots, now)?;
                    tx.commit()?;
                }
                Err(error) if publication_refused(&error) => {
                    self.collab_reply_refused(&task_id, &error.to_string())?;
                }
                Err(_) => {
                    let delay = 1_000u64
                        .saturating_mul(1u64 << attempts.min(9))
                        .min(300_000);
                    results::retry(
                        &self.work.store.as_ref().unwrap().db,
                        &task_id,
                        "relay unreachable; publication will retry",
                        now.saturating_add(delay),
                    )?;
                }
            }
        }
        Ok(())
    }

    /// A reply's publication was refused for good, for `detail`; a corrected
    /// one may replace it while the task takes a reply.
    pub(super) fn collab_reply_refused(&self, task_id: &str, detail: &str) -> Result<()> {
        results::refuse(&self.work.store.as_ref().unwrap().db, task_id, detail)
    }

    /// Whether `item`'s expiry, at wall time `wall`, ends a reply to it, which
    /// is then refused, `expired`: only a task's does, and only while it still
    /// ends the task, so not once that is Paused with its turn over; a
    /// message's ends its delivery (designs/messages-and-tasks.md §8, §9). On
    /// the delegated clock `D` (step 4's clock rule; `d` keeps the reading
    /// taken for it, one a pass; without one, the wall clock, which `D` never
    /// trails).
    pub(super) fn reply_past_deadline(
        &self,
        item: &WorkRecord,
        wall: u64,
        d: &mut Option<u64>,
    ) -> bool {
        if item.state.kind == Kind::Message || item.state.undecided() {
            return false;
        }
        let now = *d.get_or_insert_with(|| {
            let d = self
                .work
                .clock
                .as_ref()
                .filter(|c| !c.damaged())
                .and_then(|c| c.reading())
                .map_or(0, |n| n.d_ms);
            wall.max(d)
        });
        now >= item.task.expires_at
    }

    /// Publishes `specs` in the background (at most two at a time); the
    /// pass collects the snapshots under `key`.
    fn collab_publish_job(&mut self, key: String, specs: Vec<ContextSpec>) {
        let publisher = crate::runtime::collab_context::RelayPublisher::new(
            self.work.dir.clone(),
            self.work_host(),
        );
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.work.context_jobs.insert(key, rx);
        tokio::spawn(async move {
            let result = tokio::time::timeout(
                Duration::from_secs(10),
                crate::runtime::collab_context::publish(&publisher, &specs),
            )
            .await
            .unwrap_or_else(|_| Err(anyhow!("relay unreachable")));
            let _ = tx.send(result);
        });
    }

    /// The one delivery a return grant permits: the submitted reply, queued
    /// as data into the originating session (spec section 10), for 24 h of its
    /// own. Deliveries count against no limit; no room among the unfinished
    /// tasks only delays one. A reply that can't be carried (checked when it was submitted and
    /// published, so this shouldn't happen) uses up the grant, with a
    /// runtime.log line. Whether it used up the grant.
    fn collab_deliver(&self, grant: &ReturnGrant, row: &ResultRow) -> Result<bool> {
        let store = self.work.store.as_ref().unwrap();
        let task = results::delivery_task(
            &grant.workflow_id,
            &grant.origin.target,
            host_now().wall_ms.saturating_add(hw::MAX_LIFETIME_MS),
            &row.reply.text,
            row.reply.context.clone(),
        )?;
        let tx = store.db.unchecked_transaction()?;
        if let Some(problem) = collab::task_problem(&task) {
            eprintln!(
                "atem runtime: the reply to task {} can't be delivered ({problem})",
                grant.task_id
            );
        } else {
            if !store.work_room()? {
                return Ok(false);
            }
            let Ok(admission) = self.admission(&Sender::Local) else {
                return Ok(false);
            };
            tx.execute(
                "UPDATE results SET work_id=?2 WHERE task_id=?1",
                rusqlite::params![grant.task_id, task.task_id],
            )?;
            let digest = hw::digest(&serde_json::to_vec(&(&row.result_id, &row.digest))?);
            store.enqueue(&self.new_work_record(&Sender::Local, admission, digest, &task))?;
        }
        tx.execute(
            "UPDATE return_grants SET state='consumed' WHERE task_id=?1 AND state='open'",
            [&grant.task_id],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// One line of Atem's own for `session`, under the id `workflow_id`,
    /// queued as a reply's delivery is, in the caller's transaction. False
    /// when it can't be queued now.
    pub(super) fn collab_line(
        &self,
        session: &BrokerSession,
        workflow_id: &str,
        line: &str,
    ) -> Result<bool> {
        let store = self.work.store.as_ref().unwrap();
        if !store.work_room()? {
            return Ok(false);
        }
        let Ok(admission) = self.admission(&Sender::Local) else {
            return Ok(false);
        };
        let target = self.collab_origin(session).target;
        let expires_at = host_now().wall_ms + hw::MAX_LIFETIME_MS;
        let task = results::delivery_task(workflow_id, &target, expires_at, line, vec![])?;
        let digest = hw::digest(line.as_bytes());
        let mut record = self.new_work_record(&Sender::Local, admission, digest, &task);
        record.atem_line = true;
        store.enqueue(&record)?;
        Ok(true)
    }

    /// The reply a delivery task carries, with the grant it was queued under.
    pub(super) fn collab_result_delivery(
        &self,
        record: &WorkRecord,
    ) -> Result<Option<(ReturnGrant, ResultRow)>> {
        let Some(store) = self.work.store.as_ref() else {
            return Ok(None);
        };
        let Some(row) = results::delivered_by(&store.db, &record.task.task_id)? else {
            return Ok(None);
        };
        let grant =
            results::grant(store, row.task_id())?.ok_or_else(|| anyhow!("missing return grant"))?;
        Ok(Some((grant, row)))
    }

    /// The reply `record` delivers into the session that sent its task, if it
    /// delivers one: what Atem's lines around it say (`collab::task_prompt`).
    pub(super) fn collab_delivered(
        &self,
        record: &WorkRecord,
    ) -> Result<Option<collab::Delivered>> {
        if record.principal != "local" {
            return Ok(None);
        }
        if let Some((_, row)) = self.collab_result_delivery(record)? {
            let binding = row.reply.binding;
            return Ok(Some(collab::Delivered::Result {
                task_id: binding.task_id,
                from_session: binding.session_id,
            }));
        }
        let Some(store) = self.work.store.as_ref() else {
            return Ok(None);
        };
        let other =
            crate::runtime::delegated::results_back::delivery_of(&store.db, &record.task.task_id)?;
        Ok(
            other.map(|(task_id, host_id)| collab::Delivered::HostResult {
                task_id,
                sender: atem_client::host_principal::host_principal(&host_id),
            }),
        )
    }

    /// The return grants (spec section 10) due for a look (`grant_dues`: a
    /// write to their task, a new grant, a delivery there was no room for),
    /// through an index, at most `GRANTS_PER_PASS` a pass: a pass where
    /// nothing happened reads none. With `full` (what a grant's liveness
    /// depends on changed: `work_inputs`), every open grant is due at once
    /// first. Runs only outside a pause.
    fn collab_result_pass(
        &mut self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        full: bool,
    ) -> Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let now = host_now().wall_ms;
        if full {
            // Through an index, by their state (`grant_state`).
            store.db.execute(
                "INSERT OR REPLACE INTO grant_dues(task_id,due_ms)
                SELECT task_id,0 FROM return_grants WHERE state='open'",
                [],
            )?;
        }
        let due: Vec<(String, u64)> = store
            .db
            .prepare(
                "SELECT task_id,due_ms FROM grant_dues WHERE due_ms<=?1 ORDER BY due_ms LIMIT ?2",
            )?
            .query_map(rusqlite::params![now, GRANTS_PER_PASS], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut next_dues = Vec::new();
        for (task_id, due) in due {
            let next = self.collab_grant_step(&task_id, sessions, now)?;
            if next != Some(due) {
                next_dues.push((task_id, next));
            }
        }
        // When each is looked at next, beside the grant (the grant itself is
        // written only when its state changes), in one transaction.
        let tx = store.db.unchecked_transaction()?;
        for (task_id, next) in next_dues {
            match next {
                Some(next) => tx.execute(
                    "INSERT OR REPLACE INTO grant_dues(task_id,due_ms) VALUES(?1,?2)",
                    rusqlite::params![task_id, next],
                )?,
                None => tx.execute("DELETE FROM grant_dues WHERE task_id=?1", [&task_id])?,
            };
        }
        tx.commit()?;
        Ok(())
    }

    /// One grant's look (`collab_result_pass`); when it is next due (none:
    /// only a write to its task makes it due again). An open grant permits
    /// the one delivery of its task's answer, once the task is Completed
    /// (designs/messages-and-tasks.md §8), however long a person took to
    /// decide it. It ends without one when its task finished with none, and
    /// when the session that sent the task is gone: the task goes on, and its
    /// answer is kept, readable with `atem message status`.
    fn collab_grant_step(
        &self,
        task_id: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        now: u64,
    ) -> Result<Option<u64>> {
        let store = self.work.store.as_ref().unwrap();
        let (Some(grant), Some(task)) = (results::grant(store, task_id)?, store.work(task_id)?)
        else {
            return Ok(None);
        };
        if self.collab_origin_live(&grant.origin, sessions) {
            if !task.state.finished() {
                return Ok(None);
            }
            let answer = results::load(&store.db, task_id)?.filter(|row| {
                task.state.status == Status::Completed
                    && row.state == ReplyState::Submitted
                    && row.work_id.is_none()
            });
            if let Some(row) = answer {
                // No room: tried again in a second.
                let delivered = self.collab_deliver(&grant, &row)?;
                return Ok((!delivered).then_some(now.saturating_add(1_000)));
            }
        }
        store.db.execute(
            "UPDATE return_grants SET state='ended' WHERE task_id=?1 AND state='open'",
            [task_id],
        )?;
        Ok(None)
    }

    /// What pauses local collaboration, in the owner's words: the receipt
    /// database failed, until a restart, or couldn't be opened yet (tried
    /// again every minute, `work_config`). A pause only waits (spec section
    /// 9): queued local tasks, replies and their deliveries wait, nothing
    /// is fenced. Empty exactly when the pause is over (`local_healthy`
    /// adds the authority checks).
    pub(super) fn collab_paused(&self) -> Vec<String> {
        if self.work.error {
            vec!["agent hosting records are unavailable; run `atem runtime restart`".into()]
        } else if let Some((why, _)) = &self.work.store_retry {
            vec![format!(
                "agent hosting records can't be opened ({why}); Atem tries again every minute"
            )]
        } else {
            Vec::new()
        }
    }

    /// What keeps a new send from going out, in the owner's words: the
    /// pause (`collab_paused`), the pairing and the device list. Sending
    /// needs no setting: a paired host's agents may send.
    fn collab_unavailable(&self) -> Vec<String> {
        let mut missing = self.collab_paused();
        missing.extend(self.collab_unauthorized());
        missing
    }

    /// What `local` lacks of a verified host's authority, in the owner's
    /// words: the pairing, the device list, the session journal. The
    /// pinned device list is read from the list itself (`list_pinned`): a
    /// host without one serves no end-to-end authenticated link (design
    /// section 6), so collaboration doesn't run there.
    fn collab_unauthorized(&self) -> Vec<String> {
        let mut missing = Vec::new();
        if self.host.context().account_id == UNPAIRED {
            missing.push("pair and verify this device with Astation (`atem pair`)".into());
        } else if let Some(error) = &self.membership_error {
            missing.push(format!("the device list is unusable ({error})"));
        } else if !self.list_pinned() {
            missing.push("collaboration needs a pinned device list: run `atem pair`".into());
        } else if let Some(m) = &self.membership {
            if m.is_frozen() {
                missing
                    .push("the device list is frozen; a managing device must reconcile it".into());
            } else if m.faulted().is_some() || m.held().is_some() {
                missing.push(
                    "the device list is held after a fault; a managing device must reconcile it (see `atem status`)"
                        .into(),
                );
            }
        }
        if self.host.journal_halted() {
            missing.push("the session journal halted; run `atem runtime restart`".into());
        }
        missing
    }

    /// The task store as a reply or a completion needs it: under the host's
    /// current authority and readable. A pause doesn't matter here.
    fn collab_store_ready(&mut self) -> Result<()> {
        self.work_config();
        let mut missing = self.collab_unauthorized();
        if self.work.error {
            missing
                .push("agent hosting records are unavailable; run `atem runtime restart`".into());
        }
        if !missing.is_empty() || !self.local_authorized() {
            bail!(
                "collaboration unavailable: {}",
                if missing.is_empty() {
                    "see `atem status`".to_string()
                } else {
                    missing.join("; ")
                }
            );
        }
        if self.work.store.is_none() || !self.work_store_ready(&self.work_host()) {
            bail!("collaboration receipt store unavailable");
        }
        Ok(())
    }

    fn collab_ready(&mut self) -> Result<()> {
        self.work_config();
        let missing = self.collab_unavailable();
        if !missing.is_empty() || !self.local_healthy() {
            bail!(
                "collaboration unavailable: {}",
                if missing.is_empty() {
                    "see `atem status`".to_string()
                } else {
                    missing.join("; ")
                }
            );
        }
        if !self.work_store_ready(&self.work_host()) {
            bail!("collaboration receipt store unavailable");
        }
        Ok(())
    }

    /// `atem message directory`: this host's projects, with their hosts and
    /// repos, and the agents on this host.
    pub fn collab_directory(
        &mut self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<Directory> {
        let host_id = self.work_host().atem_device_id;
        let list = self.send_list().ok_or_else(|| anyhow!(NO_LIST))?;
        let repos = self.documents.held();
        let projects = list
            .host_projects(&host_id)
            .into_iter()
            .map(|p| DirectoryProject {
                address: p.address.clone(),
                messaging: p.messaging,
                hosts: p.hosts.clone(),
                repos: match (repos.of(p), p.repos_hash) {
                    (Some(document), _) => Some(document.labels().to_vec()),
                    (None, None) => Some(vec![]),
                    (None, Some(_)) => None,
                },
            })
            .collect();
        let agents = sessions
            .values()
            .filter(|s| s.is_live())
            .map(|s| DirectoryAgent {
                session_id: s.id.to_string(),
                project: self
                    .project_of(s.id.as_str())
                    .and_then(|id| Some(list.project(&id)?.address.clone())),
                repo: self.repos.key_of(s.id.as_str()).map(str::to_string),
            })
            .collect();
        Ok(Directory {
            host_id,
            projects,
            agents,
        })
    }

    /// The workflow of the item `from` is working on, if any; else a new one.
    /// Only open items are read: one closed (a day past its deadline) is in no
    /// running turn.
    fn collab_workflow(&self, from: &BrokerSession) -> Result<String> {
        let turn = from.chat.current_turn_id();
        let store = self.work.store.as_ref().unwrap();
        for task in store.open_tasks()?.into_iter().chain(store.open_agents()?) {
            if task.session_id() != from.id.as_str() || task.process_gen() != from.process_gen {
                continue;
            }
            let Some(attempt) = task.attempt_id.as_deref() else {
                continue;
            };
            let bound = from.chat.current_request_id() == Some(attempt)
                || turn.is_some_and(|turn| {
                    task.turn_id.as_deref() == Some(turn)
                        || self
                            .task_receipt(&task)
                            .and_then(|r| r.result)
                            .is_some_and(|r| r.turn_id == turn)
                });
            // The child may call us before the worker's prompt hook has
            // reached the broker. Its durable dispatch already owns this
            // session's queue slot; never let that race start a new loop.
            let starting = self
                .task_receipt(&task)
                .is_some_and(|r| r.state == wire::ReceiptState::Executing && r.result.is_none());
            if bound || starting {
                return Ok(task.task.workflow_id);
            }
        }
        Ok(uuid::Uuid::new_v4().to_string())
    }

    /// `atem message send`: from the session `from`, or from the owner's
    /// terminal (none). The address is resolved once, here
    /// ([`send_plan::plan`]). The item's id, and the hosts of the project it
    /// doesn't go to, for they have no encryption key.
    pub fn collab_send(
        &mut self,
        from: Option<&SessionId>,
        request: SendRequest,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<(String, Vec<String>)> {
        self.collab_ready()?;
        let task = request.kind == Kind::Task;
        let address = match Address::parse(&request.to) {
            Ok(Address::Astation) if task => {
                bail!("a task goes to an agent, not to {}", request.to)
            }
            Ok(address) => address,
            Err(why) => bail!("invalid address {}: {why}", request.to),
        };
        let no_context = request.memory.is_empty() && request.vault.is_empty();
        if request.text.trim().is_empty() && (task || no_context) {
            bail!("a {} needs text", request.kind.as_str());
        }
        if !(1_000..=hw::MAX_LIFETIME_MS).contains(&request.expires_ms) {
            bail!("expiry must be between 1s and 24h");
        }
        let host = self.work_host();
        let specs = collab_context::capture(
            &self.work.dir,
            &host.account_id,
            &request.memory,
            &request.vault,
        )?;
        let origin = from
            .map(|from| {
                sessions
                    .get(from)
                    .filter(|s| s.is_live())
                    .ok_or_else(|| anyhow!("originating session ended"))
            })
            .transpose()?;
        let (to, hosts, left_out) = match &address {
            Address::Astation => {
                let project_id = from.and_then(|from| self.project_of(from.as_str()));
                (To::Astation { project_id }, vec![], vec![])
            }
            Address::Project(address) => {
                let list = self.send_list().ok_or_else(|| anyhow!(NO_LIST))?;
                let me = send_plan::Me {
                    host_id: &host.atem_device_id,
                    host_trust_gen: host.host_trust_gen,
                };
                let documents = self.documents.held();
                let plan = send_plan::plan(&list, documents, me, address, request.kind)
                    .map_err(|why| anyhow!(why))?;
                let to = To::Agents {
                    project_id: plan.project_id,
                    repo: plan.repo,
                    session: plan.session,
                };
                (to, plan.hosts, plan.left_out)
            }
        };
        let now = host_now().wall_ms;
        let sent = Sent {
            kind: request.kind,
            task_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: match origin {
                Some(session) => self.collab_workflow(session)?,
                None => uuid::Uuid::new_v4().to_string(),
            },
            to,
            origin: origin.map(|session| self.collab_origin(session)),
            reply_to: None,
            created_at: now,
            expires_at: now.saturating_add(request.expires_ms),
            text: request.text,
            // What is known now must already fit.
            context: known(&specs),
            specs,
        };
        self.collab_submit(&sent, &hosts)?;
        Ok((sent.task_id, left_out))
    }

    /// `sent`, a new item to `hosts`: accepted at once, or, with context to
    /// publish first, once that is done (`collab_pass`).
    fn collab_submit(&self, sent: &Sent, hosts: &[HostRef]) -> Result<()> {
        let me = self.work_host();
        let away = hosts.iter().any(|h| h.host_id != me.atem_device_id);
        if away && self.mail_store().is_none() {
            bail!(STORE_UNAVAILABLE);
        }
        sent_fits(sent, me)?;
        if sent.specs.is_empty() {
            return self.collab_accept(sent, hosts, false);
        }
        let store = self.work.store.as_ref().unwrap();
        if let Some(from) = sent.counted_session() {
            let workflow = &sent.workflow_id;
            collab::check_send(store, &collab::LIMITS, from, workflow, sent.created_at)?;
        }
        let tx = store.db.unchecked_transaction()?;
        collab::record(&tx, sent, hosts, true)?;
        Ok(tx.commit()?)
    }

    /// Accepts `sent`, its context frozen, in one transaction: counted (one a
    /// session sends), and for each of `hosts` an item of this host, or an
    /// envelope to that one; to the people in Astation it stays here. An item
    /// whose session ended while its context was `published` goes on; a host
    /// it can no longer go to then ends it there alone.
    pub(super) fn collab_accept(
        &self,
        sent: &Sent,
        hosts: &[HostRef],
        published: bool,
    ) -> Result<()> {
        let me = self.work_host();
        sent_fits(sent, me.clone())?;
        // Judged when it was addressed too; its context may have taken a
        // while.
        let list = self.send_list().ok_or_else(|| anyhow!(SEAL_UNAVAILABLE))?;
        let project = sent.project_id().and_then(|id| list.project(id));
        let own = |host: &HostRef| host.host_id == me.atem_device_id;
        let store = self.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction()?;
        if let Some(from) = sent.counted_session() {
            let now = sent.created_at;
            collab::count_send(&tx, &collab::LIMITS, from, &sent.workflow_id, now)?;
        }
        if !published {
            collab::record(&tx, sent, hosts, false)?;
        }
        for host in hosts {
            let to = &host.host_id;
            let gone = Reason::of_project(project, &me.atem_device_id, to).map(|reason| {
                anyhow::Error::from(ForGood(format!("not sent: {}", reason.as_text()), reason))
            });
            let taken = match gone {
                Some(refused) => Err(refused),
                None if own(host) => self.collab_own(&tx, sent, me.clone()),
                None => self.remote_seal(&tx, sent, host),
            };
            match taken.map_err(|error| error.downcast::<ForGood>()) {
                Ok(()) => {}
                Err(Ok(refused)) if published => {
                    eprintln!(
                        "atem runtime: item {} not sent to host {to}: {refused}",
                        sent.task_id
                    );
                    collab::cancelled(&tx, &sent.task_id, to, &refused.1)?;
                }
                Err(Ok(refused)) => return Err(refused.into()),
                Err(Err(error)) => return Err(error),
            }
        }
        collab::accepted(&tx, sent, store.work(&sent.task_id)?.is_some())?;
        tx.commit()?;
        if matches!(sent.to, To::Astation { .. }) {
            store.owe_astation_hint(&sent.task_id);
        }
        // Debug builds: the runtime is killed here, the item and its envelopes
        // committed, none put yet.
        #[cfg(not(test))]
        if hosts.iter().any(|host| !own(host)) {
            crate::runtime::test_hooks::crash_point(
                "crash_after_outbox_commit",
                "after an item's envelope to another host was committed, before any put",
            );
        }
        Ok(())
    }

    /// `sent` as an item of this host's own, `me`, in `tx`: a task's answer
    /// goes back into the session that sent it.
    fn collab_own(&self, tx: &rusqlite::Transaction, sent: &Sent, me: HostTarget) -> Result<()> {
        let admission = self
            .admission(&Sender::Local)
            .map_err(|_| anyhow!("the device list isn't open"))?;
        let mut record = WorkRecord::new(
            admission,
            Sender::Local.owner(),
            sent.sender_session().map(str::to_owned),
            sent.task(me)?,
            hw::digest(&serde_json::to_vec(sent)?),
        )
        .of_kind(sent.kind);
        record.reply_to = sent.reply_to.clone();
        record.created_at = sent.created_at;
        self.work.store.as_ref().unwrap().enqueue(&record)?;
        if let Some(origin) = sent.origin.as_ref().filter(|_| sent.kind == Kind::Task) {
            results::save_grant(
                tx,
                &ReturnGrant {
                    task_id: sent.task_id.clone(),
                    workflow_id: sent.workflow_id.clone(),
                    origin: origin.clone(),
                },
            )?;
        }
        Ok(())
    }

    /// One pass of local collaboration; `full`: what return grants depend
    /// on changed (`collab_result_pass`). Whether the grants had their look.
    pub(super) fn collab_pass(&mut self, cx: &mut Cx, full: bool) -> Result<bool> {
        if !self.local_healthy() {
            return Ok(false);
        }
        self.collab_result_pass(cx.sessions, full)?;
        let now = host_now().wall_ms;
        let store = self.work.store.as_ref().unwrap();
        collab::expire_astation(&store.db, now)?;
        let expired: Vec<String> = store
            .db
            .prepare(
                "SELECT id FROM outbox
                WHERE publishing=1 AND json_extract(record,'$.expires_at')<=?1",
            )?
            .query_map([now], |r| r.get(0))?
            .collect::<std::result::Result<_, _>>()?;
        for id in expired {
            self.never_sent(
                &id,
                "it expired before its context was published",
                &Reason::Expired,
            )?;
        }
        // Jobs of sends and of replies still publishing are kept (each of
        // the two at most looked up by its key): a resumed task's earlier
        // reply is gone, and so its job, before its next attempt.
        let mut gone = Vec::new();
        for id in self.work.context_jobs.keys() {
            let publishing: bool = store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE id=?1 AND publishing)
                OR EXISTS(SELECT 1 FROM results WHERE result_id=?1 AND state='publishing')",
                [id],
                |r| r.get(0),
            )?;
            if !publishing {
                gone.push(id.clone());
            }
        }
        for id in gone {
            self.work.context_jobs.remove(&id);
        }
        for (mut sent, attempts) in collab::context_due(store, now)? {
            let id = sent.task_id.clone();
            // An accepted send goes on whether or not its session still runs
            // (`collab_accept`), but never under an authority `local` no
            // longer has.
            if sent
                .origin
                .as_ref()
                .is_some_and(|o| self.host.control_gen("local") != o.control_gen)
            {
                self.work.context_jobs.remove(&id);
                self.never_sent(&id, details::AUTHORITY_CHANGED, &Reason::SenderRemoved)?;
                continue;
            }
            let Some(job) = self.work.context_jobs.get_mut(&id) else {
                if self.work.context_jobs.len() < 2 {
                    self.collab_publish_job(id, sent.specs);
                }
                continue;
            };
            let result = match job.try_recv() {
                Ok(r) => r,
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => continue,
                Err(_) => Err(anyhow!("relay unreachable")),
            };
            self.work.context_jobs.remove(&id);
            let result = result.and_then(|snapshots| {
                sent.context = snapshots;
                let row = collab::sent(&self.work.store.as_ref().unwrap().db, &id)?;
                // A host it was ended on meanwhile gets none.
                let hosts: Vec<HostRef> = row
                    .into_iter()
                    .flat_map(|row| row.hosts)
                    .filter(|(host, state)| !host.host_id.is_empty() && !state.finished())
                    .map(|(host, _)| host)
                    .collect();
                self.collab_accept(&sent, &hosts, true)
            });
            let Err(error) = result else {
                continue;
            };
            if publication_refused(&error) {
                let reason = error
                    .downcast_ref::<ForGood>()
                    .map_or(Reason::NotAccepted, |refused| refused.1.clone());
                self.never_sent(&id, &error.to_string(), &reason)?;
                continue;
            }
            let delay = 1_000u64
                .saturating_mul(1u64 << attempts.min(9))
                .min(300_000);
            let store = self.work.store.as_ref().unwrap();
            collab::publication_failed(store, &id, now.saturating_add(delay))?;
        }
        Ok(true)
    }

    /// The item `id`, whose context was still being published, ends unsent for
    /// `reason`; runtime.log says `why`.
    fn never_sent(&self, id: &str, why: &str, reason: &Reason) -> Result<()> {
        eprintln!("atem runtime: item {id} not sent: {why}");
        let tx = self.work.store.as_ref().unwrap().immediate()?;
        collab::never_sent(&tx, id, reason)?;
        Ok(tx.commit()?)
    }

    /// `atem message status`: one item by its id or a start of it. Inside a
    /// session (`caller`), one it sent or one sent to it; from outside any
    /// session, any (spec section 10, "Who sees what").
    pub fn collab_status(&mut self, caller: Option<&SessionId>, id: &str) -> Result<ItemView> {
        self.work_config();
        let host = self.work_host();
        if !self.work_store_ready(&host) {
            bail!("collaboration receipt store unavailable");
        }
        let store = self.work.store.as_ref().unwrap();
        let id = collab::item_id(&store.db, id)?;
        let scope = caller.map(SessionId::as_str);
        collab::view(store, &id, &host.atem_device_id, scope)?
            .ok_or_else(|| anyhow!("item {id} was neither sent by this session nor to it"))
    }

    /// A page of `atem message list` after `after`, and this host's id: the
    /// host's activity list (`Store::activity`); inside a session (`caller`),
    /// the page's entries of what it sent and what was sent to it.
    pub fn collab_list(
        &mut self,
        caller: Option<&SessionId>,
        after: u64,
    ) -> Result<(String, Activity)> {
        self.work_config();
        let host = self.work_host();
        if !self.work_store_ready(&host) {
            bail!("collaboration receipt store unavailable");
        }
        let me = host.atem_device_id;
        let store = self.work.store.as_ref().unwrap();
        let page = store.activity(&me, None, after)?;
        let Some(caller) = caller.map(SessionId::as_str) else {
            return Ok((me, page));
        };
        let here = atem_client::host_principal::host_principal(&me);
        let of_caller = |entry: &&Entry| {
            let from = entry.from();
            from.sender == here && from.session.as_deref() == Some(caller)
                || matches!(entry.to(), EntryTo::Host { sessions, .. }
                    if sessions.iter().any(|session| session == caller))
        };
        let entries = page.entries().iter().filter(of_caller).cloned().collect();
        let page = Activity::new(entries, page.next(), page.more())
            .map_err(|part| anyhow!("activity page: {part}"))?;
        Ok((me, page))
    }

    /// `atem message cancel`, `resume` and `done` (designs/messages-and-
    /// tasks.md §9, §10): inside a session (`caller`), an item it sent; from
    /// the owner's terminal, any item this host sent or runs. Under the host's
    /// current authority with the store readable, as a reply
    /// (`collab_store_ready`). An item here is decided at once
    /// ([`HostBridge::decide_task`]), a cancel `by owner` when the terminal
    /// didn't send it; for one on other hosts the decision is sent
    /// ([`HostBridge::decide_sent`]). The item as it is then.
    pub fn collab_decide(
        &mut self,
        caller: Option<&SessionId>,
        id: &str,
        decision: Decision,
    ) -> Result<ItemView> {
        self.collab_store_ready()?;
        let caller = caller.map(SessionId::as_str);
        let store = self.work.store.as_ref().unwrap();
        let id = collab::item_id(&store.db, id)?;
        let row = collab::sent(&store.db, &id)?;
        let sender = row
            .as_ref()
            .is_some_and(|row| row.sent.sender_session() == caller);
        if caller.is_some() && !sender {
            bail!(
                "item {id} wasn't sent by this session; only the session that sent it (or the owner, outside any session) decides it"
            );
        }
        let reason = match sender {
            true => Reason::BySender,
            false => Reason::ByOwner,
        };
        let task = store.work(&id)?;
        let kind = match (&task, &row) {
            (Some(task), _) => Some(task.state.kind),
            (None, row) => row.as_ref().map(|row| row.sent.kind),
        };
        if kind == Some(Kind::Message) && decision != Decision::Cancel {
            bail!("item {id} is a message; only a task is resumed or done");
        }
        let state = match (&task, &row) {
            (Some(task), _) => Some(&task.state),
            (None, Some(row)) => row.state(),
            (None, None) => None,
        };
        let state = match state {
            Some(state) if state.finished() => bail!("item {id} is {state}"),
            Some(state) => state.to_string(),
            None => bail!("not found: {id}"),
        };
        let request_id = uuid::Uuid::new_v4().to_string();
        let decided = if let Some(mut task) = task {
            match self.decide_task(&mut task, decision, reason, &request_id) {
                Ok(decided) => decided,
                Err(error) => {
                    // As a pass's failed write: hosting stops until a restart.
                    self.work_fail();
                    return Err(error);
                }
            }
        } else {
            match row {
                Some(row) if !self.decide_sent(&row, decision, &reason, &request_id)? => {
                    Decided::NotPaused
                }
                _ => Decided::Taken(vec![]),
            }
        };
        match decided {
            Decided::Taken(_) => {}
            Decided::NotPaused => bail!(
                "item {id} is {state}; only a task that is Paused with its turn over is resumed or done"
            ),
            Decided::NotYet => bail!(
                "item {id} can't be decided yet (its reply is being published, or this host's task queue is full); retry in a moment"
            ),
        }
        let me = self.work_host().atem_device_id;
        collab::view(self.work.store.as_ref().unwrap(), &id, &me, caller)?
            .ok_or_else(|| anyhow!("not found: {id}"))
    }
}

/// Why nothing is addressed while the committed device list isn't loaded.
const NO_LIST: &str = "the device list isn't loaded yet; see `atem status`";

#[cfg(test)]
mod publication_tests {
    /// A `--vault` naming Atem's directory of repo names is refused for
    /// good, never retried (review of #312, M3).
    #[test]
    fn the_directory_as_context_is_refused_not_retried() {
        let refused = |detail: &str| super::publication_refused(&anyhow::anyhow!("{detail}"));
        assert!(refused(crate::memory::repo_directory::NOT_CONTEXT));
        assert!(!refused("relay unreachable"));
    }
}
