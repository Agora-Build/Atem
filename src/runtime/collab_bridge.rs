//! What `atem message` does (designs/messages-and-tasks.md): tasks sent from
//! this host to an address, on this host or another, their replies, and the
//! delivery of those replies into the sessions that sent them.
use super::delegated_send_pass::{OUTBOX_UNAVAILABLE, SEAL_UNAVAILABLE, STORE_UNAVAILABLE};
use super::*;
use crate::runtime::collab::results::{
    self, Binding, Origin, Reply, ReplyState, ResultRow, ReturnGrant, Submission,
};
use crate::runtime::collab::{
    self, Directory, DirectoryAgent, DirectoryProject, ForGood, ItemView, SendRequest, Sent,
    state_name,
};
use crate::runtime::collab_context::{self, ContextSpec, VaultRef};
use crate::runtime::delegated::{host_senders, send_plan};
use crate::runtime::protocol::RemoteStop;
use anyhow::{Result, anyhow, bail};
use atem_client::session::items::Address;
use rusqlite::OptionalExtension;

/// A submitted task's detail once the runtime saw its prompt accepted and
/// stored the turn it became.
pub(super) const IN_TURN: &str = "in the agent's turn";

/// A local task awaiting its result whose return grant ended early, its
/// sender gone: it still takes a reply, kept and never delivered; it expires
/// at its deadline otherwise.
pub(super) const SENDER_GONE: &str = "sender gone; reply kept, not delivered";

/// A reply's text fits the task that carries it to its sender.
const MAX_REPLY_TEXT: usize = atem_client::session::host_work::MAX_REPLY_TEXT_BYTES;

/// The return grants a pass looks at, at most (`collab_result_pass`): after
/// an input changed, thousands may be due at once.
const GRANTS_PER_PASS: i64 = 256;

/// What a task's reply does to it (designs/messages-and-tasks.md §8,
/// designs/task-results.md §1.4, §1.8), whoever sent the task. In its turn
/// the detail says how the reply stands, and the turn's end completes the
/// task. Once its turn ended, its submitted reply completes it: from the
/// publishing window (`awaiting_result`) and from an unknown outcome (a
/// reply proves the prompt ran; an explicit reply takes precedence, and is
/// final), its result the snapshot naming the reply. A settled task (one
/// resolved `failed` among them, design I.4.6) stays as it is. A task of
/// unknown outcome past its deadline is moved by no reply: it stays
/// `outcome_unknown` until it is resolved (design I.4.6, host-work-v1
/// §11.3). One that stays `outcome_unknown` keeps its reason as its detail
/// (`agent exited`, …, or the deadline's), the one its alert names (§11.6
/// Details; PR 7 review I1): a reply publishing or refused shows in
/// `reply_query`, not there.
pub(super) fn apply_reply(task: &mut WorkRecord, reply: &ResultRow) {
    if reply.state == ReplyState::Submitted
        && (task.status.state == WorkState::AwaitingResult
            || task.status.state == WorkState::OutcomeUnknown && !task.deadline_passed)
    {
        task.status.state = WorkState::Completed;
        task.status.result = Some(
            atem_client::session::host_work::ContextSnapshot::naming_reply(
                &task.task.task_id,
                Some(&reply.digest),
            ),
        );
        task.status.detail = crate::runtime::turn_results::REPLY_IS_THE_RESULT.into();
        return;
    }
    if matches!(
        task.status.state,
        WorkState::Submitted | WorkState::AwaitingResult
    ) {
        task.status.detail = reply.task_detail();
    }
}

/// Whether `task` takes its agent's reply (spec section 10): in its turn,
/// awaiting its result or of unknown outcome; and one resolved `failed` (design
/// I.4.6: the reply is stored, the task stays `failed`).
fn takes_reply(task: &WorkRecord) -> bool {
    matches!(
        task.status.state,
        WorkState::Submitted | WorkState::AwaitingResult | WorkState::OutcomeUnknown
    ) || (task.status.state == WorkState::Failed && task.status.resolved.is_some())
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
        Some(problem) => Err(ForGood(problem.into()).into()),
        None => Ok(()),
    }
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
        let receipt = task.status.receipt_id.as_str();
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
            .user_message_of(&task.status.receipt_id)
            .map(str::to_string)
    }

    /// `atem message reply`: the calling session's reply to a task sent to it,
    /// by any sender, while the task is in its turn, awaits its result or its
    /// outcome is unknown (spec section 10), or once it was resolved `failed`
    /// (`takes_reply`; design I.4.6: stored, the task stays `failed`). The
    /// reply is committed, bound to the task, session, process and the task's
    /// own turn, before this returns; its context is published, and it is
    /// delivered to a local sender, later and only outside a pause. A pause
    /// refuses new sends, never a reply.
    pub fn collab_reply(
        &mut self,
        from: &SessionId,
        request: collab::ReplyRequest,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<ResultRow> {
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
        let mut task = store
            .work(&id)?
            .ok_or_else(|| anyhow!("task {id} isn't on this host"))?;
        if task.session_id() != from.as_str() || task.process_gen() != session.process_gen {
            bail!("mismatch: task {id} was not sent to this session");
        }
        if results::delivered_by(&store.db, &id)?.is_some()
            || crate::runtime::delegated::results_back::delivery_of(&store.db, &id)?.is_some()
            || task.atem_line
        {
            bail!("task {id} delivers a result as data; it takes no reply");
        }
        // An identical retry returns the reply recorded, whatever happened
        // to the task since.
        if let Some(old) = results::load(&store.db, &id)?
            && old.digest == digest
        {
            return Ok(old);
        }
        if !takes_reply(&task) {
            let why = match task.status.state {
                WorkState::Failed | WorkState::Expired | WorkState::Cancelled => {
                    format!(" ({})", task.status.detail)
                }
                _ => String::new(),
            };
            bail!(
                "task {id} is {}{why}; a reply needs it in its turn or awaiting its result",
                state_name(task.status.state)
            );
        }
        let now = host_now().wall_ms;
        if self.reply_past_deadline(&task, now, &mut None) {
            bail!("task {id} expired");
        }
        let Some(turn) = self.collab_task_turn(&task, sessions) else {
            if task.status.state == WorkState::Submitted {
                bail!("the turn of task {id} is not known yet; retry in a moment");
            }
            bail!("the runtime never saw task {id}'s prompt accepted; no turn binds a reply");
        };
        reply.binding.task_id = id.clone();
        reply.binding.turn_id = turn.clone();
        // What is known now (a memory's text) must fit the task that would
        // carry the reply; a vault entry is checked once it is read.
        let known = reply
            .references
            .iter()
            .filter_map(ContextSpec::known_snapshot)
            .collect();
        self.collab_reply_fits(&task, &reply, known)?;
        let row = ResultRow::new(reply, now);
        let tx = store.db.unchecked_transaction()?;
        let row = match results::submit(&tx, &row)? {
            Submission::Recorded(row) => row,
            Submission::Stored(row) => {
                task.turn_id = Some(turn);
                apply_reply(&mut task, &row);
                store.save_work(&task)?;
                row
            }
        };
        tx.commit()?;
        Ok(row)
    }

    /// Whether the task carrying `reply` (with `context`) to its sender could
    /// be dispatched: the same bounds for every sender. A task with no local
    /// sender is measured against its own agent.
    fn collab_reply_fits(
        &self,
        task: &WorkRecord,
        reply: &Reply,
        context: Vec<atem_client::session::host_work::ContextSnapshot>,
    ) -> Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let to = results::grant(store, &task.task.task_id)?
            .map(|grant| grant.origin.target)
            .or_else(|| task.agent.clone())
            .ok_or_else(|| anyhow!("no agent took task {}", task.task.task_id))?;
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
    /// sender's task only while hosting is (`work_pass` doesn't run then).
    pub(super) fn collab_reply_pass(
        &mut self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<()> {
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
                self.work.context_jobs.remove(&row.result_id);
                self.collab_reply_refused(&task_id, results::EXPIRED, sessions)?;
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
                    let row = results::published(&tx, &task_id, snapshots, now)?;
                    if let Some(mut task) = store.work(&task_id)? {
                        apply_reply(&mut task, &row);
                        store.save_work(&task)?;
                    }
                    tx.commit()?;
                }
                Err(error) if publication_refused(&error) => {
                    self.collab_reply_refused(&task_id, &error.to_string(), sessions)?;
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

    /// A reply's publication was refused for good; its task says so, and a
    /// corrected reply may replace it while the task has not expired. A
    /// task in its publishing window (designs/task-results.md §1.8: its
    /// turn ended while the reply's context was publishing) completes with
    /// its turn's final answer instead, read now from its session's
    /// history in `sessions` and written with the refusal (the capture
    /// waits, `submitted`, while that history settles); refused at its
    /// deadline, it expires as any task awaiting its result.
    pub(super) fn collab_reply_refused(
        &self,
        task_id: &str,
        detail: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction()?;
        results::refuse(&tx, task_id, detail)?;
        if let (Some(mut task), Some(row)) = (store.work(task_id)?, results::load(&tx, task_id)?) {
            apply_reply(&mut task, &row);
            let replaced =
                task.status.state == WorkState::AwaitingResult && detail != results::EXPIRED;
            let ended = if replaced {
                self.reconcile_at(&mut task, Some(sessions))?
            } else {
                None
            };
            match ended {
                Some(ended) => store.write_completed(&tx, &task, ended.reply.as_ref())?,
                None => store.save_work(&task)?,
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Whether `task`'s deadline passed for a reply to it, at wall time
    /// `wall`: on the delegated clock `D` (step 4's clock rule; `d` keeps
    /// the reading taken for it, one a pass; without one, the wall clock,
    /// which `D` never trails), or once it was marked past it
    /// (`deadline_passed`). A reply then is refused, `expired`, whatever the
    /// task's state, so a task of unknown outcome past its deadline stays
    /// so until it is resolved (design I.4.4, I.4.6).
    pub(super) fn reply_past_deadline(
        &self,
        task: &WorkRecord,
        wall: u64,
        d: &mut Option<u64>,
    ) -> bool {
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
        task.deadline_passed || now >= task.task.expires_at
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
    /// as data into the originating session (spec section 10). Deliveries
    /// count against no limit; a full queue only delays one. A reply that
    /// can't be carried (checked when it was submitted and published, so
    /// this shouldn't happen) uses up the grant with a trace: the reply's
    /// and the task's detail say why it wasn't delivered. Whether it used
    /// up the grant (not with a full queue).
    fn collab_deliver(&self, grant: &ReturnGrant, row: &ResultRow) -> Result<bool> {
        let store = self.work.store.as_ref().unwrap();
        let task = results::delivery_task(
            &grant.workflow_id,
            &grant.origin.target,
            grant.expires_at,
            &row.reply.text,
            row.reply.context.clone(),
        )?;
        let tx = store.db.unchecked_transaction()?;
        if let Some(problem) = collab::task_problem(&task) {
            let trace = format!("{}{problem}", results::UNDELIVERED);
            tx.execute(
                "UPDATE results SET detail=?2 WHERE task_id=?1",
                rusqlite::params![grant.task_id, trace],
            )?;
            if let (Some(mut original), Some(row)) = (
                store.work(&grant.task_id)?,
                results::load(&tx, &grant.task_id)?,
            ) {
                apply_reply(&mut original, &row);
                store.save_work(&original)?;
            }
        } else {
            if !store.has_room()? {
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
            let mut record = self.new_work_record(&Sender::Local, admission, digest, &task);
            record.status.detail = "reply submitted; waiting for the originating agent".into();
            store.enqueue(&record)?;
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
        if !store.has_room()? {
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
            other.map(|(task_id, host_id, _)| collab::Delivered::HostResult {
                task_id,
                sender: atem_client::host_principal::host_principal(&host_id),
            }),
        )
    }

    /// The reply to `task_id`, if any.
    pub(super) fn collab_reply_of(&self, task_id: &str) -> Option<ResultRow> {
        let store = self.work.store.as_ref()?;
        results::load(&store.db, task_id).ok().flatten()
    }

    /// The return grants (spec section 10) due for a look (`grant_dues`: a
    /// write to their task, a new grant, a deadline),
    /// through an index, at most `GRANTS_PER_PASS` a pass: a pass where
    /// nothing happened reads none. With `full` (what a grant's liveness
    /// depends on changed: `work_inputs`), every grant still open or
    /// consumed and every ended one whose task waits for its result is due
    /// at once first.
    ///
    /// One that is no longer live ends, and nothing is delivered under it any
    /// more (a delivery still queued is cancelled). An early end (its sender's
    /// process ended) ends only the grant: the task goes on through the queue
    /// and its agent may still reply, stored and readable, never delivered
    /// (`collab_early_end`). A grant that ran out ends with its task, which
    /// expires at its deadline (`Store::settle_due`). An open, live grant
    /// permits the one delivery of a submitted reply, its turn's answer
    /// included. A grant is written only when its state changes
    /// (when it is looked at next is kept beside it). Runs only outside a
    /// pause.
    fn collab_result_pass(
        &mut self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        full: bool,
    ) -> Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let now = host_now().wall_ms;
        if full {
            // Each part through an index: open and consumed grants by their
            // state, ended ones by their waiting task (`grant_state`,
            // `work_waits`).
            store.db.execute(
                "INSERT OR REPLACE INTO grant_dues(task_id,due_ms)
                SELECT g.task_id,0 FROM return_grants g WHERE g.state IN ('open','consumed')
                UNION ALL
                SELECT g.task_id,0 FROM work_waits w CROSS JOIN return_grants g ON g.task_id=w.id
                WHERE g.state='ended'",
                [],
            )?;
        }
        // The due ones first, through `grant_due` alone; then each by its
        // key (no sort ever holds a record).
        let due: Vec<(String, u64)> = store
            .db
            .prepare(
                "SELECT task_id,due_ms FROM grant_dues WHERE due_ms<=?1 ORDER BY due_ms LIMIT ?2",
            )?
            .query_map(rusqlite::params![now, GRANTS_PER_PASS], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?
            .collect::<std::result::Result<_, _>>()?;
        let mut pending = Vec::new();
        for (task_id, due) in due {
            let row = store
                .db
                .query_row(
                    "SELECT w.record,g.record,g.state FROM return_grants g
                    CROSS JOIN work w ON w.id=g.task_id WHERE g.task_id=?1",
                    [&task_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                        ))
                    },
                )
                .optional()?;
            match row {
                Some((task, grant, state)) => {
                    pending.push((task_id, task, grant, state, Some(due)))
                }
                // No grant or task (any more): nothing to look at.
                None => {
                    store
                        .db
                        .execute("DELETE FROM grant_dues WHERE task_id=?1", [&task_id])?;
                }
            }
        }
        let mut next_dues = Vec::new();
        for (task_id, task, grant, state, due) in pending {
            let Ok(task) = serde_json::from_str::<WorkRecord>(&task) else {
                // Its task can't be read: settled and closed, its grant
                // ended, nothing more to look at.
                self.work
                    .store
                    .as_ref()
                    .unwrap()
                    .fail_unreadable(&task_id)?;
                continue;
            };
            let grant: ReturnGrant = serde_json::from_str(&grant)?;
            let next = self.collab_grant_step(task, &grant, &state, sessions, now)?;
            if next != due {
                next_dues.push((grant.task_id, next));
            }
        }
        // When each is looked at next, beside the grant (the grant itself is
        // written only when its state changes), in one transaction.
        let db = &self.work.store.as_ref().unwrap().db;
        let tx = db.unchecked_transaction()?;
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
    /// only a write to its task makes it due again).
    fn collab_grant_step(
        &mut self,
        mut task: WorkRecord,
        grant: &ReturnGrant,
        state: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        now: u64,
    ) -> Result<Option<u64>> {
        let store = self.work.store.as_ref().unwrap();
        if state == "ended" {
            // Ended before its deadline, and now awaiting a result.
            if now < grant.expires_at && self.collab_early_end(&mut task)? {
                store.save_work(&task)?;
            }
            return Ok(None);
        }
        let live = grant.live(now, task.status.state);
        if !live || !self.collab_origin_live(&grant.origin, sessions) {
            // An early end is recorded: the grant's task goes on, and `local`
            // still has the authority it was sent under, so its sender is
            // gone.
            let ended = ReturnGrant {
                sender_gone: live && self.host.control_gen("local") == grant.origin.control_gen,
                ..grant.clone()
            };
            let tx = store.db.unchecked_transaction()?;
            tx.execute(
                "UPDATE return_grants SET state='ended',record=?2
                WHERE task_id=?1 AND state IN ('open','consumed')",
                rusqlite::params![grant.task_id, serde_json::to_string(&ended)?],
            )?;
            self.collab_undelivered(&task.task.task_id)?;
            if now < grant.expires_at && self.collab_early_end(&mut task)? {
                store.save_work(&task)?;
            }
            tx.commit()?;
            return Ok(None);
        }
        // Live: looked at again by its deadline at the latest.
        let deadline = Some(grant.expires_at);
        if state != "open" {
            return Ok(deadline);
        }
        // The one delivery of its reply (an explicit one, or its turn's
        // answer), once submitted.
        if let Some(row) = results::load(&store.db, &grant.task_id)?
            && row.state == ReplyState::Submitted
            && row.work_id.is_none()
            && !self.collab_deliver(grant, &row)?
        {
            // The queue is full: tried again in a second.
            return Ok(Some(now.saturating_add(1_000)));
        }
        Ok(deadline)
    }

    /// A local task awaiting its result whose sender is gone says so (spec
    /// section 10, "Ending early"; recorded when its return grant ended). It
    /// is no cancellation: the task stays as it is and takes a reply, kept
    /// and never delivered; it expires at its deadline. One of unknown
    /// outcome keeps saying why it is unknown. Whether its detail changed.
    pub(super) fn collab_early_end(&self, task: &mut WorkRecord) -> Result<bool> {
        if task.status.state != WorkState::AwaitingResult {
            return Ok(false);
        }
        let Some(store) = self.work.store.as_ref() else {
            return Ok(false);
        };
        let grant: Option<String> = store
            .db
            .query_row(
                "SELECT record FROM return_grants WHERE task_id=?1 AND state='ended'",
                [&task.task.task_id],
                |r| r.get(0),
            )
            .optional()?;
        let gone = grant
            .map(|g| serde_json::from_str::<ReturnGrant>(&g))
            .transpose()?
            .is_some_and(|g| g.sender_gone);
        if !gone || task.status.detail == SENDER_GONE {
            return Ok(false);
        }
        task.status.detail = SENDER_GONE.into();
        Ok(true)
    }

    /// The return grant of `task_id` ended: a delivery of its reply still
    /// waiting to be prompted never is.
    fn collab_undelivered(&self, task_id: &str) -> Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let delivery = results::load(&store.db, task_id)?
            .and_then(|row| row.work_id)
            .map(|id| store.work(&id))
            .transpose()?
            .flatten();
        if let Some(mut delivery) = delivery
            && matches!(
                delivery.status.state,
                WorkState::Queued | WorkState::Blocked
            )
        {
            delivery.status.state = WorkState::Cancelled;
            delivery.status.detail = "not delivered: its return grant ended".into();
            store.save_work(&delivery)?;
        }
        Ok(())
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
                    (Some(document), _) => Some(document.repos().to_vec()),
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

    /// The workflow of the task `from` is working on, if any; else a new
    /// one. Only open tasks are read: one closed (a day past its deadline)
    /// is in no running turn.
    fn collab_workflow(&self, from: &BrokerSession) -> Result<String> {
        let turn = from.chat.current_turn_id();
        for task in self.work.store.as_ref().unwrap().open_tasks()? {
            if task.session_id() != from.id.as_str() || task.process_gen() != from.process_gen {
                continue;
            }
            let bound = from.chat.current_request_id() == Some(task.status.receipt_id.as_str())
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
            let starting = matches!(
                task.status.state,
                WorkState::Submitting | WorkState::Submitted
            ) && self.task_receipt(&task).is_some_and(|r| r.result.is_none());
            if bound || starting {
                return Ok(task.task.workflow_id);
            }
        }
        Ok(uuid::Uuid::new_v4().to_string())
    }

    /// `atem message send --task`: from the session `from`, or from the
    /// owner's terminal (none). The address is resolved once, here
    /// ([`send_plan::plan`]). Accepted at once, or once its context is
    /// published (`collab_pass`). The item's id.
    pub fn collab_send(
        &mut self,
        from: Option<&SessionId>,
        request: SendRequest,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<String> {
        self.collab_ready()?;
        let address = match Address::parse(&request.to) {
            Ok(Address::Project(address)) => address,
            Ok(Address::Astation) => bail!("a task goes to an agent, not to {}", request.to),
            Err(why) => bail!("invalid address {}: {why}", request.to),
        };
        if request.text.trim().is_empty() {
            bail!("a task needs text");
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
        let list = self.send_list().ok_or_else(|| anyhow!(NO_LIST))?;
        let me = send_plan::Me {
            host_id: &host.atem_device_id,
            host_trust_gen: host.host_trust_gen,
        };
        let plan = send_plan::plan(&list, self.documents.held(), me, &address)
            .map_err(|why| anyhow!(why))?;
        if plan.host.host_id != host.atem_device_id && self.mail_store().is_none() {
            bail!(STORE_UNAVAILABLE);
        }
        let now = host_now().wall_ms;
        let sent = Sent {
            task_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: match origin {
                Some(session) => self.collab_workflow(session)?,
                None => uuid::Uuid::new_v4().to_string(),
            },
            project_id: plan.project_id,
            host_id: plan.host.host_id,
            host_trust_gen: plan.host.host_trust_gen,
            repo: plan.repo,
            session: plan.session,
            origin: origin.map(|session| self.collab_origin(session)),
            created_at: now,
            expires_at: now.saturating_add(request.expires_ms),
            text: request.text,
            // What is known now (a memory's text) must already fit a task; a
            // vault entry is checked once it is read back.
            context: specs
                .iter()
                .filter_map(ContextSpec::known_snapshot)
                .collect(),
            specs,
        };
        fits(&sent.task(&host.account_id)?)?;
        if sent.specs.is_empty() {
            self.collab_accept(&sent, false, sessions)?;
        } else {
            let store = self.work.store.as_ref().unwrap();
            if let Some(from) = sent.sender_session() {
                collab::check_send(store, &collab::LIMITS, from, &sent.workflow_id, now)?;
            }
            let tx = store.db.unchecked_transaction()?;
            collab::record(&tx, &sent, "publishing", "publishing its context")?;
            tx.commit()?;
        }
        Ok(sent.task_id)
    }

    /// Accepts `sent`, its context frozen, in one transaction: counted (one a
    /// session sends), and a task of this host, or an envelope to its own. An
    /// item whose session ended while its context was `published` goes on;
    /// its return grant is ended from the start, so its reply is kept, never
    /// delivered.
    pub(super) fn collab_accept(
        &self,
        sent: &Sent,
        published: bool,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<()> {
        let host = self.work_host();
        let task = sent.task(&host.account_id)?;
        fits(&task)?;
        // Judged when it was addressed too; its context may have taken a
        // while.
        let list = self.send_list().ok_or_else(|| anyhow!(SEAL_UNAVAILABLE))?;
        if !host_senders::messages(&list, &sent.project_id, &host.atem_device_id, &sent.host_id) {
            let why = "its project no longer has messaging on and holds both hosts";
            return Err(ForGood(why.into()).into());
        }
        let own = sent.host_id == host.atem_device_id;
        let store = self.work.store.as_ref().unwrap();
        let tx = store.db.unchecked_transaction()?;
        if let Some(from) = sent.sender_session() {
            let now = sent.created_at;
            collab::count_send(&tx, &collab::LIMITS, from, &sent.workflow_id, now)?;
        }
        if own {
            let admission = self
                .admission(&Sender::Local)
                .map_err(|_| anyhow!("the device list isn't open"))?;
            store.enqueue(&WorkRecord::new(
                admission,
                Sender::Local.owner(),
                sent.sender_session().map(str::to_owned),
                task,
                hw::digest(&serde_json::to_vec(sent)?),
                "waiting for a ready agent",
            ))?;
            if let Some(origin) = &sent.origin {
                let gone = !self.collab_origin_live(origin, sessions);
                results::save_grant(
                    &tx,
                    &ReturnGrant {
                        task_id: sent.task_id.clone(),
                        workflow_id: sent.workflow_id.clone(),
                        origin: origin.clone(),
                        expires_at: sent.expires_at,
                        sender_gone: gone,
                    },
                )?;
                if gone {
                    tx.execute(
                        "UPDATE return_grants SET state='ended' WHERE task_id=?1",
                        [&sent.task_id],
                    )?;
                }
            }
        } else {
            self.remote_seal(&tx, sent)?;
        }
        if published {
            collab::published(&tx, sent, "")?;
        } else {
            collab::record(&tx, sent, "accepted", "")?;
        }
        tx.commit()?;
        // Debug builds: the runtime is killed here, the item and its envelope
        // committed, none put yet.
        #[cfg(not(test))]
        if !own {
            crate::runtime::test_hooks::crash_point(
                "crash_after_outbox_commit",
                "after an item's envelope to another host was committed, before any put",
            );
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
        store.db.execute(
            "UPDATE outbox SET state='expired',detail='expired before context publication'
            WHERE state='publishing' AND json_extract(record,'$.expires_at')<=?1",
            [now],
        )?;
        // Jobs of sends and of replies still publishing are kept (each of
        // the two at most looked up by its key).
        let mut gone = Vec::new();
        for id in self.work.context_jobs.keys() {
            let publishing: bool = store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE id=?1 AND state='publishing')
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
            let store = self.work.store.as_ref().unwrap();
            // An accepted send goes on whether or not its session still runs
            // (`collab_accept`), but never under an authority `local` no
            // longer has.
            if sent
                .origin
                .as_ref()
                .is_some_and(|o| self.host.control_gen("local") != o.control_gen)
            {
                self.work.context_jobs.remove(&id);
                collab::publication_failed(store, &id, details::AUTHORITY_CHANGED, None)?;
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
                self.collab_accept(&sent, true, cx.sessions)
            });
            let Err(error) = result else {
                continue;
            };
            let store = self.work.store.as_ref().unwrap();
            let detail = error.to_string();
            if publication_refused(&error) {
                collab::publication_failed(store, &id, &detail, None)?;
                continue;
            }
            let delay = 1_000u64
                .saturating_mul(1u64 << attempts.min(9))
                .min(300_000);
            // The outbox's own reason, or the relay's.
            let why = if detail == SEAL_UNAVAILABLE {
                OUTBOX_UNAVAILABLE
            } else {
                "relay unreachable; publication will retry"
            };
            collab::publication_failed(store, &id, why, Some(now.saturating_add(delay)))?;
        }
        Ok(true)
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
        // Whether this host's puts may go: rows waiting for the Station's
        // `heads` say so.
        let announced = self
            .station
            .as_ref()
            .is_some_and(|station| station.puts.announced());
        let id = collab::item_id(&store.db, id)?;
        let scope = caller.map(SessionId::as_str);
        collab::view(store, &id, &host.atem_device_id, scope, announced)
    }

    /// `atem message cancel`: inside a session (`caller`), an item it sent;
    /// from outside any session, any item sent from this host. Under the
    /// host's current authority with the store readable, as a reply
    /// (`collab_store_ready`); a task here and its return grant end in one
    /// transaction, and a write that fails stops hosting until a restart
    /// (`work_fail`), as a pass's does. One on another host gets a sealed
    /// `cancel` ([`HostBridge::remote_cancel`]). Its id, and what became of
    /// that cancel.
    pub fn collab_cancel(
        &mut self,
        caller: Option<&SessionId>,
        id: &str,
    ) -> Result<(String, Option<RemoteStop>)> {
        self.collab_store_ready()?;
        let store = self.work.store.as_ref().unwrap();
        let id = collab::item_id(&store.db, id)?;
        let Some((sent, state, _)) = collab::sent(&store.db, &id)? else {
            bail!("item {id} wasn't sent from this host");
        };
        if caller.is_some_and(|c| sent.sender_session() != Some(c.as_str())) {
            bail!(
                "item {id} wasn't sent by this session; only the session that sent it (or the owner, outside any session) cancels it"
            );
        }
        match state.as_str() {
            "accepted" => {}
            // Never sent: its context stops publishing (`collab_pass`).
            "publishing" => {
                store.db.execute(
                    "UPDATE outbox SET state='cancelled',detail='cancelled before it was sent'
                    WHERE id=?1",
                    [&id],
                )?;
                return Ok((id, None));
            }
            _ => bail!("item {id} is {state}"),
        }
        let Some(mut task) = store.work(&id)? else {
            return self.remote_cancel(&sent).map(|stop| (id, Some(stop)));
        };
        if !matches!(task.status.state, WorkState::Queued | WorkState::Blocked) {
            bail!("only queued or blocked tasks can be cancelled");
        }
        task.status.state = WorkState::Cancelled;
        task.status.detail = "cancelled locally before submission".into();
        let written = (|| -> Result<()> {
            let tx = store.db.unchecked_transaction()?;
            store.save_work(&task)?;
            tx.execute(
                "UPDATE return_grants SET state='ended' WHERE task_id=?1 AND state IN ('open','consumed')",
                [&id],
            )?;
            tx.commit()?;
            Ok(())
        })();
        if written.is_err() {
            self.work_fail();
        }
        written.map(|()| (id, None))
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
