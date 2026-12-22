//! Same-runtime collaboration, using the host's ordinary receipt scheduler.
use super::delegated_remote_stops::Stop;
use super::delegated_send_pass::{OUTBOX_UNAVAILABLE, SEAL_UNAVAILABLE};
use super::workspace_bridge::LaunchWorkspaceError;
use super::*;
use crate::runtime::collab::results::{
    self, Binding, EarlyEnd, Origin, OriginRoute, Reply, ReplyState, ResultRow, ReturnGrant,
    Submission,
};
use crate::runtime::collab::{self, Candidate, DirectoryRow, MessageView, SendRequest};
use crate::runtime::collab_context::{self, ContextSpec, VaultRef};
use crate::runtime::delegated::remote_send::RemotePart;
use crate::runtime::host_work::MessageRecord;
use crate::runtime::protocol::RemoteStop;
use anyhow::{Result, anyhow, bail};
use atem_client::session::messages::{
    Delivery, Destination, Message, MessageKind, MessageReceipt, Recipient, RecipientReceipt,
};
use atem_client::session::select::{AgentLabels, MAX_AGENTS, Selector, selectors_problem};
use rusqlite::OptionalExtension;

/// A submitted task's detail once the runtime saw its prompt accepted and
/// stored the turn it became.
pub(super) const IN_TURN: &str = "in the agent's turn";

/// A local task awaiting its result (or of unknown outcome) whose return
/// grant ended early, its sender gone: it still takes a reply, kept and
/// never delivered, and the owner may complete it; it expires at its
/// deadline otherwise.
pub(super) const SENDER_GONE: &str = "sender gone; reply kept, not delivered";

/// The same, its sending session still running but its route no longer
/// taking the result: that session may complete it too.
pub(super) const SENDER_ROUTE_CHANGED: &str = "sender's route changed; reply kept, not delivered";

/// The silent-turn report: the turn ended and no reply came within the
/// result timeout.
const SILENT: &str = "turn ended without a reply";

/// The silent-turn report of a turn that ended interrupted: both facts.
const SILENT_INTERRUPTED: &str = "turn interrupted without a reply";

// A task whose target route or profile approval changed since it was
// accepted: it can never be dispatched, or its result delivered, under it
// (host-work-v1's text; §11.6 names it too, so it has one definition).
pub(super) use crate::runtime::delegated::details::ROUTE_CHANGED;

/// A reply's text fits the task that carries it to its sender.
const MAX_REPLY_TEXT: usize = atem_client::session::host_work::MAX_REPLY_TEXT_BYTES;

/// The return grants a pass looks at, at most (`collab_result_pass`): after
/// an input changed, thousands may be due at once.
const GRANTS_PER_PASS: i64 = 256;

/// What a task's reply does to it: a submitted reply proves its prompt
/// arrived (an unknown outcome becomes awaiting its result), and the detail
/// says how the reply stands. A reply never completes its task, and a
/// settled task (a delegated one resolved `failed` among them, design
/// I.4.6) stays as it is. A delegated task of unknown outcome past its
/// deadline is moved by no reply: it stays `outcome_unknown` until it is
/// resolved (design I.4.6, host-work-v1 §11.3; an `awaiting_result` past
/// its deadline would only expire). A delegated task that stays
/// `outcome_unknown` keeps its reason as its detail (`agent exited`, …, or
/// the deadline's), the one its alert names (§11.6 Details; PR 7 review
/// I1): a reply publishing or refused shows in `reply_query`, not there. A
/// v1 task's detail says how its reply stands, as before.
///
/// A `work_enqueue` task (designs/task-results.md §1.4, §1.8) is
/// completed by its submitted reply once its turn ended: from the
/// publishing window (`awaiting_result`) and from an unknown outcome (a
/// reply proves the prompt ran; an explicit reply takes precedence, and is
/// final), its result the snapshot naming the reply; never a delegated
/// task past its deadline unresolved, as above. In its turn its detail
/// says how the reply stands, and its turn's end completes it.
pub(super) fn apply_reply(task: &mut WorkRecord, reply: &ResultRow) {
    if task.is_task()
        && reply.state == ReplyState::Submitted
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
    if reply.state == ReplyState::Submitted
        && task.status.state == WorkState::OutcomeUnknown
        && !task.deadline_passed
    {
        task.status.state = WorkState::AwaitingResult;
    }
    let keeps_reason = task.delegated.is_some() && task.status.state == WorkState::OutcomeUnknown;
    if matches!(
        task.status.state,
        WorkState::Submitted | WorkState::AwaitingResult | WorkState::OutcomeUnknown
    ) && !keeps_reason
    {
        task.status.detail = reply.task_detail();
    }
}

/// Whether `task` takes its agent's reply (spec section 10): in its turn,
/// awaiting its result or of unknown outcome; and a delegated task resolved
/// `failed` (design I.4.6: the reply is stored, the task stays `failed`),
/// named with `--task` as its prompt says (a reply without it goes to a
/// task still waiting for one, `collab_reply_task`).
fn takes_reply(task: &WorkRecord) -> bool {
    matches!(
        task.status.state,
        WorkState::Submitted | WorkState::AwaitingResult | WorkState::OutcomeUnknown
    ) || (task.status.state == WorkState::Failed
        && task.delegated.is_some()
        && task.status.resolved.is_some())
}

/// A task state as `atem message status` names it.
fn state_name(state: WorkState) -> String {
    serde_json::to_value(state)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// A context publication that failed for good (never retried).
fn publication_refused(detail: &str) -> bool {
    matches!(
        detail,
        "context changed"
            | "invalid context snapshot"
            | "context profile changed"
            | "invalid message content"
            | "context publication refused"
            | "request_id_reused"
            | collab_context::VAULT_NEEDS_E2E
            | collab_context::VAULT_CREDENTIAL
            | crate::memory::project_directory::NOT_CONTEXT
    ) || collab::TASK_PROBLEMS.contains(&detail)
        || detail == super::delegated_send_pass::SENDERS_OFF
        || detail.starts_with("ambiguous vault reference")
        || detail.starts_with("limit:")
}

/// What a send waiting for its launch's workspace (its project being read
/// off the pass, ruling R7) shows while it waits, as a publication with
/// nothing to publish if it had none.
pub(super) const WORKSPACE_WAIT: &str = "reading the launch's workspace; the send waits";
/// How soon a send waiting for its launch's workspace is tried again.
const WORKSPACE_RETRY_MS: u64 = 2_000;

impl HostBridge {
    fn collab_origin(
        &self,
        session: &BrokerSession,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Origin {
        let mut candidates = self.collab_candidates(sessions);
        candidates.retain(|c| c.session_id == session.id.as_str());
        candidates.sort_by_key(|c| {
            (
                !self.work.config.route(&c.route_id).unwrap().results,
                c.route_id.clone(),
            )
        });
        let route = candidates.first().map(|c| {
            let r = self.work.config.route(&c.route_id).unwrap();
            let p = self.work.config.profile(&r.profile_id).unwrap();
            OriginRoute {
                id: r.id.clone(),
                revision: r.revision,
                profile_id: p.id.clone(),
                profile_revision: p.revision,
                // Its workspace's, fixed at launch (a candidate's is known;
                // `""`: none).
                project: self.session_task_project(session.id.as_str()),
                results: r.results,
            }
        });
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
            route,
        }
    }

    pub(super) fn collab_origin_live(
        &self,
        origin: &Origin,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> bool {
        let Some(session) =
            SessionId::parse(&origin.target.session_id).and_then(|s| sessions.get(&s))
        else {
            return false;
        };
        if !session.is_live()
            || session.process_gen != origin.target.process_gen
            || self.host.control_gen("local") != origin.control_gen
            || !self.work_host().contains(&origin.target)
        {
            return false;
        }
        origin.route.as_ref().is_none_or(|approved| {
            let Some(route) = self.work.config.route(&approved.id).filter(|r| {
                r.revision == approved.revision
                    && r.profile_id == approved.profile_id
                    && r.results == approved.results
                    && r.principals.iter().any(|p| p == "local")
            }) else {
                return false;
            };
            self.work
                .config
                .profile(&approved.profile_id)
                .is_some_and(|p| {
                    p.revision == approved.profile_revision
                        && self.session_project_is(session.id.as_str(), &approved.project)
                        && self.session_matches(session, route, p)
                })
        })
    }

    /// Whether `origin`'s route can't be checked yet, which is no change:
    /// its session's launch record isn't read yet (a broker that just
    /// started reads each session's on its first passes), or it runs, live,
    /// in a workspace whose spot isn't noted yet (the records weren't open
    /// when it was adopted, or the configured roots changed and the next
    /// pass notes the spots again, `note_workspaces`). Its return grant
    /// waits meanwhile, never ends for it.
    pub(super) fn origin_unchecked(
        &self,
        origin: &Origin,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> bool {
        let sid = origin.target.session_id.as_str();
        origin.route.is_some()
            && (self.project_unread.contains_key(sid)
                || SessionId::parse(sid)
                    .and_then(|id| sessions.get(&id))
                    .is_some_and(|s| {
                        s.is_live()
                            && s.workspace_id
                                .as_ref()
                                .is_some_and(|id| !self.work.spots.contains_key(id))
                    }))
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
        let session = SessionId::parse(&task.task.target.session_id)
            .and_then(|s| sessions.get(&s))
            .filter(|s| s.process_gen == task.task.target.process_gen)?;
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
        SessionId::parse(&task.task.target.session_id)
            .and_then(|s| sessions.get(&s))
            .filter(|s| s.process_gen == task.task.target.process_gen)?
            .chat
            .user_message_of(&task.status.receipt_id)
            .map(str::to_string)
    }

    /// `atem message reply`: the calling session's reply to a task sent to
    /// it, by any sender, while the task is in its turn, awaits its result
    /// or its outcome is unknown (spec section 10), or, a delegated
    /// sender's, once it was resolved `failed` (`takes_reply`; design
    /// I.4.6: stored, the task stays `failed`). The reply is committed,
    /// bound to the task, session, process and the task's own turn, before
    /// this returns; its context is published, and it is delivered to a
    /// local sender, later and only outside a pause. A pause refuses new
    /// sends, never a reply.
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
        let mut task = match &request.task_id {
            Some(id) => store
                .work(id)?
                .ok_or_else(|| anyhow!("no task {id} in this runtime"))?,
            None => self.collab_reply_task(from, session, &digest)?,
        };
        let id = task.task.task_id.clone();
        if task.task.target.session_id != from.as_str()
            || task.task.target.process_gen != session.process_gen
        {
            bail!("mismatch: task {id} was not sent to this session");
        }
        if results::delivered_by(&store.db, &id)?.is_some()
            || crate::runtime::delegated::results_back::delivery_of(&store.db, &id)?.is_some()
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
        if let Some(problem) = self.collab_reply_problem(&task, &reply, known) {
            bail!("{problem}");
        }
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

    /// The one task of the calling session a reply without `--task` is for:
    /// in its turn or awaiting its result, with no reply yet (or a refused
    /// one). With none, an identical retry finds the task it answered, and
    /// a different reply finds the one task whose reply is publishing or
    /// submitted, so it is refused as with `--task` (`request_id_reused`).
    /// It reads the open tasks (a task in its turn or awaiting its result is
    /// open) and the tasks whose reply has this digest, closed or not.
    fn collab_reply_task(
        &self,
        from: &SessionId,
        session: &BrokerSession,
        digest: &str,
    ) -> Result<WorkRecord> {
        let store = self.work.store.as_ref().unwrap();
        let mut tasks = store.open_tasks()?;
        for id in results::replied_with(&store.db, digest)? {
            if !tasks.iter().any(|t| t.task.task_id == id)
                && let Some(task) = store.work(&id)?
            {
                tasks.push(task);
            }
        }
        let (mut open, mut identical, mut held) = (Vec::new(), Vec::new(), Vec::new());
        for task in tasks {
            if task.task.target.session_id != from.as_str()
                || task.task.target.process_gen != session.process_gen
                || results::delivered_by(&store.db, &task.task.task_id)?.is_some()
                || crate::runtime::delegated::results_back::delivery_of(
                    &store.db,
                    &task.task.task_id,
                )?
                .is_some()
            {
                continue;
            }
            let reply = results::load(&store.db, &task.task.task_id)?;
            if reply.as_ref().is_some_and(|r| r.digest == digest) {
                identical.push(task);
            } else if matches!(
                task.status.state,
                WorkState::Submitted | WorkState::AwaitingResult | WorkState::OutcomeUnknown
            ) {
                match reply {
                    Some(r) if r.state != ReplyState::Refused => held.push(task),
                    _ => open.push(task),
                }
            }
        }
        match (open.len(), identical.len(), held.len()) {
            (1, _, _) => Ok(open.remove(0)),
            (0, 1, _) => Ok(identical.remove(0)),
            (0, 0, 1) => Ok(held.remove(0)),
            (0, 0, 0) => {
                bail!("no task of this session is in its turn or awaits a reply; use --task <id>")
            }
            (0, i, h) => bail!(
                "{} tasks of this session already have a reply; use --task <id>",
                i + h
            ),
            (n, _, _) => bail!("{n} tasks of this session await a reply; use --task <id>"),
        }
    }

    /// Why the task carrying `reply` (with `context`) to its sender could
    /// never be dispatched: the same bounds for every sender. A task with no
    /// local sender is measured against its own target.
    fn collab_reply_problem(
        &self,
        task: &WorkRecord,
        reply: &Reply,
        context: Vec<atem_client::session::host_work::ContextSnapshot>,
    ) -> Option<&'static str> {
        let store = self.work.store.as_ref()?;
        let (target, workflow) = match results::grant(store, &task.task.task_id) {
            Ok(Some(grant)) => (grant.origin.target, grant.workflow_id),
            _ => (task.task.target.clone(), task.task.workflow_id.clone()),
        };
        let carrier = results::delivery_task(
            &task.task.task_id,
            &workflow,
            target,
            task.task.expires_at,
            reply,
            context,
        );
        collab::task_problem(&carrier, &self.work_host())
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
        // The delegated clock's `D`, read once a pass if a delegated task's
        // reply needs it.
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
                match self.collab_reply_problem(&task, &row.reply, snapshots.clone()) {
                    Some(problem) => Err(anyhow!("{problem}")),
                    None => Ok(snapshots),
                }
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
                Err(error) if publication_refused(&error.to_string()) => {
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
            let replaced = task.is_task()
                && task.status.state == WorkState::AwaitingResult
                && detail != results::EXPIRED;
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
    /// `wall`: a v1 task's on the wall clock, as always; a delegated
    /// sender's on the delegated clock `D` (step 4's clock rule; `d` keeps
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
        if task.delegated.is_none() {
            return wall >= task.task.expires_at;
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
    fn collab_deliver(
        &self,
        grant: &ReturnGrant,
        route: &OriginRoute,
        row: &ResultRow,
    ) -> Result<bool> {
        let store = self.work.store.as_ref().unwrap();
        let task = results::delivery_task(
            &grant.task_id,
            &grant.workflow_id,
            grant.origin.target.clone(),
            grant.expires_at,
            &row.reply,
            row.reply.context.clone(),
        );
        let tx = store.db.unchecked_transaction()?;
        if let Some(problem) = collab::task_problem(&task, &self.work_host()) {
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
            store.enqueue(&WorkRecord {
                delegated: None,
                deadline_passed: false,
                cancel_id: None,
                list_stop: None,
                rollback_of: None,
                principal: "local".into(),
                attachment_owner: Sender::Local.owner(),
                control_gen: grant.origin.control_gen,
                route_id: route.id.clone(),
                route_revision: route.revision,
                profile_id: route.profile_id.clone(),
                profile_revision: route.profile_revision,
                project: route.project.clone(),
                digest: hw::digest(&serde_json::to_vec(&(&row.result_id, &row.digest))?),
                status: WorkStatus {
                    task_id: task.task_id.clone(),
                    receipt_id: uuid::Uuid::new_v4().to_string(),
                    state: WorkState::Queued,
                    detail: "reply submitted; waiting for the originating agent".into(),
                    result: None,
                    resolved: None,
                },
                task,
                turn_id: None,
                user_message_id: None,
                authorization_expires_at: None,
                message: None,
            })?;
            tx.execute(
                "UPDATE results SET work_id=?2 WHERE task_id=?1",
                rusqlite::params![grant.task_id, results::delivery_id(&grant.task_id)],
            )?;
        }
        tx.execute(
            "UPDATE return_grants SET state='consumed' WHERE task_id=?1 AND state='open'",
            [&grant.task_id],
        )?;
        tx.commit()?;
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

    /// Atem's lines around a local task's text (`collab::Frame`), from its
    /// records: a result delivery's from the reply it carries, a local
    /// message's from the message and the session that sent it. None for
    /// any other task: a remote sender's prompt is rendered as it came.
    pub(super) fn collab_frame(&self, record: &WorkRecord) -> Result<Option<collab::Frame>> {
        if record.principal != "local" {
            return Ok(None);
        }
        if let Some((_, row)) = self.collab_result_delivery(record)? {
            return Ok(Some(results::delivery_frame(row.task_id(), &row.reply)));
        }
        if let Some(store) = self.work.store.as_ref()
            && let Some((task_id, host_id, _)) =
                crate::runtime::delegated::results_back::delivery_of(
                    &store.db,
                    &record.task.task_id,
                )?
        {
            return Ok(Some(collab::Frame::HostResult {
                task_id,
                sender: atem_client::host_principal::host_principal(&host_id),
            }));
        }
        match self.work.store.as_ref() {
            Some(store) => collab::message_frame(store, &record.task.task_id),
            None => Ok(None),
        }
    }

    /// The reply to `task_id`, if any.
    pub(super) fn collab_reply_of(&self, task_id: &str) -> Option<ResultRow> {
        let store = self.work.store.as_ref()?;
        results::load(&store.db, task_id).ok().flatten()
    }

    /// `atem message complete`: a local task is completed by its sender,
    /// with its submitted reply as the result, if any (spec section 10).
    /// Inside a session only the task's sending session may; from outside
    /// any session, the owner. A remote sender completes its tasks with
    /// `work_complete`. A task on another host this host's message reached
    /// (host senders, with `host.senders` on) gets a sealed `complete`
    /// ([`HostBridge::remote_stop`]): `Some(its host)`.
    pub fn collab_complete(
        &mut self,
        caller: Option<&SessionId>,
        task_id: &str,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<Option<RemoteStop>> {
        self.collab_store_ready()?;
        let store = self.work.store.as_ref().unwrap();
        let Some(mut task) = store.work(task_id)? else {
            return match self.remote_stop(caller, task_id, Stop::Complete, Some(sessions))? {
                Some(stop) => Ok(Some(stop)),
                None => bail!("no task {task_id} in this runtime"),
            };
        };
        if task.principal != "local" {
            bail!(
                "task {task_id} was sent by {}; its sender completes it with work_complete",
                task.principal
            );
        }
        let grant = results::grant(store, task_id)?
            .ok_or_else(|| anyhow!("task {task_id} delivers a result; it completes by itself"))?;
        if let Some(caller) = caller
            && (grant.origin.target.session_id != caller.as_str()
                || sessions
                    .get(caller)
                    .is_none_or(|s| s.process_gen != grant.origin.target.process_gen))
        {
            bail!("only the task's sending session completes it");
        }
        if task.status.state == WorkState::Completed {
            return Ok(None);
        }
        if !matches!(
            task.status.state,
            WorkState::AwaitingResult | WorkState::OutcomeUnknown
        ) {
            bail!(
                "task {task_id} is {}; only a task awaiting its result can be completed",
                state_name(task.status.state)
            );
        }
        let reply = results::load(&store.db, task_id)?;
        if reply
            .as_ref()
            .is_some_and(|r| r.state == ReplyState::Publishing)
        {
            bail!(
                "the reply to task {task_id} is still publishing its context; complete it once it is submitted"
            );
        }
        let reply = reply.filter(|r| r.state == ReplyState::Submitted);
        task.status.state = WorkState::Completed;
        task.status.result = reply.as_ref().map(ResultRow::snapshot);
        task.status.detail = if reply.is_some() {
            "completed by its sender with the reply"
        } else {
            "completed by its sender without a reply"
        }
        .into();
        let tx = store.db.unchecked_transaction()?;
        store.save_work(&task)?;
        // Completed: no delivery is queued, or prompted, from now on.
        tx.execute(
            "UPDATE return_grants SET state='ended' WHERE task_id=?1 AND state IN ('open','consumed')",
            [task_id],
        )?;
        let delivery = reply
            .as_ref()
            .and_then(|r| r.work_id.as_deref())
            .map(|id| store.work(id))
            .transpose()?
            .flatten();
        if let Some(mut delivery) = delivery
            && matches!(
                delivery.status.state,
                WorkState::Queued | WorkState::Blocked
            )
        {
            delivery.status.state = WorkState::Cancelled;
            delivery.status.detail = collab::COMPLETED_BY_SENDER.into();
            store.save_work(&delivery)?;
        }
        tx.commit()?;
        Ok(None)
    }

    /// The return grants (spec section 10) due for a look (`grant_dues`: a
    /// write to their task, a new grant, a silent turn's timer, a deadline),
    /// through an index, at most `GRANTS_PER_PASS` a pass: a pass where
    /// nothing happened reads none. With `full` (what a grant's liveness
    /// depends on changed: `work_inputs`), every grant still open or
    /// consumed and every ended one whose task waits for its result is due
    /// at once first.
    ///
    /// One that is no longer live ends, and nothing is delivered under it
    /// any more (a delivery still queued is cancelled). An early end (its
    /// sender's process ended, the sender's route changed) ends only the
    /// grant, its reason recorded: the task goes on through the queue and
    /// its agent may still reply, stored and readable, never delivered
    /// (`collab_early_end`). The sender's lost authority, or a change of the
    /// task's own route, fails the task (`work_lost`, in `schedule_work`). A
    /// grant that ran out ends with its task, which expires at its deadline
    /// (`Store::settle_due`). An open, live grant permits the one delivery
    /// of a submitted reply (where the origin route opts in), or a report on
    /// a silent turn. A grant is written only when its state changes (when
    /// it is looked at next is kept beside it). Runs only outside a pause.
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
                    "SELECT w.record,g.record,g.state,g.awaiting_since_ms FROM return_grants g
                    CROSS JOIN work w ON w.id=g.task_id WHERE g.task_id=?1",
                    [&task_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, Option<u64>>(3)?,
                        ))
                    },
                )
                .optional()?;
            match row {
                Some((task, grant, state, since)) => {
                    pending.push((task_id, task, grant, state, since, Some(due)))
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
        for (task_id, task, grant, state, since, due) in pending {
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
            let next = self.collab_grant_step(task, &grant, &state, since, sessions, now)?;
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
        since: Option<u64>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        now: u64,
    ) -> Result<Option<u64>> {
        let store = self.work.store.as_ref().unwrap();
        if state == "ended" {
            // Ended before its deadline, and now awaiting a result (or of
            // unknown outcome).
            if now < grant.expires_at && self.collab_early_end(&mut task)? {
                store.save_work(&task)?;
            }
            return Ok(None);
        }
        // Until the sender's route can be checked (its launch record read,
        // its workspace's spot noted), which is no change: looked at again
        // in a second, by its deadline at the latest.
        if now < grant.expires_at && self.origin_unchecked(&grant.origin, sessions) {
            return Ok(Some(now.saturating_add(1_000).min(grant.expires_at)));
        }
        let route_valid = self.work_route_allowed(&task, &Sender::Local);
        let live = self.collab_origin_live(&grant.origin, sessions)
            && grant.live(
                now,
                task.status.state,
                &grant.origin.target,
                self.host.control_gen("local"),
                route_valid,
            );
        if !live {
            // Why is recorded for an early end only: before the grant's
            // deadline, its task going on (not settled, its own route
            // and authority unchanged).
            let goes_on = now < grant.expires_at
                && route_valid
                && !matches!(
                    task.status.state,
                    WorkState::Cancelled | WorkState::Expired | WorkState::Failed
                );
            let ended = ReturnGrant {
                ended: goes_on
                    .then(|| self.collab_origin_end(&grant.origin, sessions))
                    .flatten(),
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
        let reply = results::load(&store.db, &grant.task_id)?;
        if let Some(row) = &reply
            && row.state == ReplyState::Submitted
            && row.work_id.is_none()
        {
            if let Some(route) = grant.origin.route.as_ref().filter(|r| r.results)
                && !self.collab_deliver(grant, route, row)?
            {
                // The queue is full: tried again in a second.
                return Ok(Some(now.saturating_add(1_000)));
            }
            return Ok(deadline);
        }
        if reply.is_some_and(|r| r.state != ReplyState::Refused) {
            return Ok(deadline);
        }
        let since = match since {
            Some(since) => since,
            None if self
                .host
                .receipt(&task.status.receipt_id)
                .is_some_and(|r| r.result.is_some()) =>
            {
                store.db.execute(
                    "UPDATE return_grants SET awaiting_since_ms=?2 WHERE task_id=?1",
                    rusqlite::params![grant.task_id, now],
                )?;
                now
            }
            // Its turn hasn't ended: its task's next write makes it due.
            None => return Ok(deadline),
        };
        let report_at = since.saturating_add(self.work.config.collab.result_timeout_ms());
        // A turn that ended interrupted keeps saying so.
        let reported = task.status.detail.starts_with(SILENT)
            || task.status.detail.starts_with(SILENT_INTERRUPTED);
        if task.status.state != WorkState::AwaitingResult || reported {
            return Ok(deadline);
        }
        if now < report_at {
            return Ok(Some(report_at.min(grant.expires_at)));
        }
        task.status.detail = if self.work_interrupted(&task) {
            SILENT_INTERRUPTED
        } else {
            SILENT
        }
        .into();
        if self
            .work
            .config
            .route(&task.route_id)
            .is_some_and(|r| r.auto_report == crate::runtime::host_work::AutoReport::FinalMessage)
            && let Some(session) =
                SessionId::parse(&task.task.target.session_id).and_then(|s| sessions.get(&s))
        {
            let text = session
                .chat
                .retained()
                .filter(|m| {
                    m.role == crate::chat::session::Role::Assistant
                        && Some(m.turn_id.as_str()) == task.turn_id.as_deref()
                })
                .filter_map(|m| {
                    let text = m
                        .parts
                        .iter()
                        .filter_map(|p| {
                            if let crate::chat::adapter::Part::Text { markdown, .. } = p {
                                Some(markdown.as_str())
                            } else {
                                None
                            }
                        })
                        .collect::<Vec<_>>()
                        .join("\n");
                    (!text.is_empty()).then_some(text)
                })
                .last();
            if let Some(text) = text {
                // A remote sender reads the detail: the redactor chat-v1
                // applies (the chat redacted it already).
                task.status.detail.push_str(": ");
                task.status.detail.extend(
                    crate::chat::session::redact(&text)
                        .chars()
                        .filter(|c| !c.is_control() || *c == '\n' || *c == '\t')
                        .take(200),
                );
            }
        }
        store.save_work(&task)?;
        Ok(deadline)
    }

    /// Why `origin` no longer takes the result of a task it sent, recorded
    /// when its return grant ends early: its session is gone (ended, or its
    /// process replaced), or it runs but its route no longer takes results.
    /// None while it takes them, and when `local`'s authority changed (the
    /// task then fails, `work_lost`).
    pub(super) fn collab_origin_end(
        &self,
        origin: &Origin,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Option<EarlyEnd> {
        if self.collab_origin_live(origin, sessions)
            || self.host.control_gen("local") != origin.control_gen
        {
            return None;
        }
        let runs = SessionId::parse(&origin.target.session_id)
            .and_then(|s| sessions.get(&s))
            .is_some_and(|s| s.is_live() && s.process_gen == origin.target.process_gen);
        Some(if runs {
            EarlyEnd::SenderRouteChanged
        } else {
            EarlyEnd::SenderGone
        })
    }

    /// A local task awaiting its result (or of unknown outcome) whose return
    /// grant ended early says why (spec section 10, "Ending early"; the
    /// reason recorded when the grant ended): its sender gone, or its
    /// sender's route changed. Neither is a cancellation: the task stays as
    /// it is, takes a reply, kept and never delivered, and the owner (or the
    /// sending session, while it runs) may complete it; it expires at its
    /// deadline. Whether its detail changed.
    pub(super) fn collab_early_end(&self, task: &mut WorkRecord) -> Result<bool> {
        if !matches!(
            task.status.state,
            WorkState::AwaitingResult | WorkState::OutcomeUnknown
        ) {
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
        let ended = grant
            .map(|g| serde_json::from_str::<ReturnGrant>(&g))
            .transpose()?
            .and_then(|g| g.ended);
        let detail = match ended {
            None => return Ok(false),
            Some(EarlyEnd::SenderGone) => SENDER_GONE,
            Some(EarlyEnd::SenderRouteChanged) => SENDER_ROUTE_CHANGED,
        };
        if task.status.detail == detail {
            return Ok(false);
        }
        task.status.detail = detail.into();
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

    /// What pauses local collaboration, in the owner's words: `runtime.toml`
    /// not loading, hosting switched off, the receipt database failed. A
    /// pause only waits (spec section 9): queued local tasks, replies and
    /// their deliveries wait, nothing is fenced (but a launch not yet started
    /// when the database fails, `work_fail`: that lasts until a restart), and
    /// everything resumes once these are gone. Empty exactly when the pause is over (`local_healthy`
    /// adds the authority checks). `[collab] send = false` is no pause: the
    /// owner's setting refuses new sends only (`collab_unavailable`).
    pub(super) fn collab_paused(&self) -> Vec<String> {
        if let Some(problem) = &self.work.config_problem {
            return vec![format!(
                "runtime.toml is not valid ({problem}); fix it, then see `atem runtime check`"
            )];
        }
        let mut paused = Vec::new();
        if !self.work.config.enabled {
            paused.push("set `enabled = true` in runtime.toml".to_string());
        }
        if self.work.error {
            paused.push("agent hosting records are unavailable; run `atem runtime restart`".into());
        }
        paused
    }

    /// What keeps a new send from going out, in the owner's words: the
    /// pauses (`collab_paused`), sending switched off, the pairing and the
    /// device list.
    fn collab_unavailable(&self) -> Vec<String> {
        let mut missing = self.collab_paused();
        if self.work.config_problem.is_some() {
            return missing;
        }
        if !self.work.config.collab.send {
            missing.push("set `[collab] send = true` in runtime.toml".to_string());
        }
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
            missing.push("collaboration needs a pinned device list: run `atem pair verify`".into());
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
                    "see `atem runtime check` and `atem status`".to_string()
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

    /// Why a task made from this message could never be dispatched. The
    /// target is a placeholder: only the content decides.
    pub(super) fn collab_content_problem(&self, message: &Message) -> Option<&'static str> {
        let host = self.work_host();
        let target = wire::Target {
            account_id: host.account_id.clone(),
            atem_device_id: host.atem_device_id.clone(),
            host_trust_gen: host.host_trust_gen,
            session_id: SessionId::new().to_string(),
            process_gen: uuid::Uuid::new_v4().to_string(),
        };
        let task = local_task(message, &uuid::Uuid::new_v4().to_string(), target);
        collab::task_problem(&task, &host)
    }

    pub(super) fn collab_candidates(
        &self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Vec<Candidate> {
        self.candidates_where(sessions, |route| {
            route.principals.iter().any(|p| p == "local")
        })
    }

    /// The agents a selector may match on the routes `take` keeps: each
    /// route's profile's live sessions, with this host's labels, the
    /// route's and their own tags (`local`'s routes for stage 1, the
    /// routes consenting to a host sender for its `select`).
    pub(super) fn candidates_where(
        &self,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        take: impl Fn(&crate::runtime::host_work::Route) -> bool,
    ) -> Vec<Candidate> {
        let mut candidates = Vec::new();
        for route in &self.work.config.routes {
            if !take(route) {
                continue;
            }
            let Some(profile) = self.work.config.profile(&route.profile_id) else {
                continue;
            };
            for session in sessions
                .values()
                .filter(|s| s.is_live() && self.session_matches(s, route, profile))
            {
                let labels = self
                    .work
                    .config
                    .instance
                    .labels
                    .iter()
                    .chain(&route.labels)
                    .chain(session.self_tags())
                    .filter_map(|s| s.parse().ok())
                    .collect();
                candidates.push(Candidate {
                    route_id: route.id.clone(),
                    route_revision: route.revision,
                    session_id: session.id.to_string(),
                    process_gen: session.process_gen.clone(),
                    started_ms: session.created_at_ms,
                    labels,
                });
            }
        }
        candidates
    }

    pub fn collab_directory(
        &mut self,
        atem_id: &str,
        selector: Option<&str>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<Vec<DirectoryRow>> {
        self.work_config();
        let selector: Option<Selector> = selector
            .map(str::parse)
            .transpose()
            .map_err(|e| anyhow!("{e}"))?;
        let atem_id = atem_id.to_string();
        let mut rows = Vec::new();
        for route in &self.work.config.routes {
            let profile = self
                .work
                .config
                .profile(&route.profile_id)
                .ok_or_else(|| anyhow!("missing route profile"))?;
            let matched: Vec<_> = sessions
                .values()
                .filter(|s| s.is_live() && self.session_matches(s, route, profile))
                .collect();
            for session in matched
                .iter()
                .map(Some)
                .chain(matched.is_empty().then_some(None))
            {
                let labels = self
                    .work
                    .config
                    .instance
                    .labels
                    .iter()
                    .chain(&route.labels)
                    .chain(session.into_iter().flat_map(|s| s.self_tags()))
                    .filter_map(|s| s.parse().ok())
                    .collect();
                if selector.as_ref().is_some_and(|s| {
                    !s.matches(&AgentLabels {
                        atem_id: &atem_id,
                        route_id: &route.id,
                        labels: &labels,
                    })
                }) {
                    continue;
                }
                rows.push(DirectoryRow {
                    atem_id: atem_id.clone(),
                    route_id: route.id.clone(),
                    labels: labels.iter().map(|s| s.as_str().into()).collect(),
                    session_id: session.map(|s| s.id.to_string()),
                    local_consent: route.principals.iter().any(|p| p == "local"),
                });
            }
        }
        rows.sort_by(|a, b| (&a.route_id, &a.session_id).cmp(&(&b.route_id, &b.session_id)));
        Ok(rows)
    }

    /// The workflow of the task `from` is working on, if any; else a new
    /// one. Only open tasks are read: one closed (a day past its deadline)
    /// is in no running turn.
    fn collab_workflow(&self, from: &BrokerSession) -> Result<String> {
        let turn = from.chat.current_turn_id();
        for task in self.work.store.as_ref().unwrap().open_tasks()? {
            if task.task.target.session_id != from.id.as_str()
                || task.task.target.process_gen != from.process_gen
            {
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

    pub fn collab_send(
        &mut self,
        atem_id: &str,
        from: &SessionId,
        request: SendRequest,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<String> {
        self.collab_ready()?;
        if let Some(problem) = selectors_problem(&request.to, MAX_AGENTS) {
            bail!("{problem}");
        }
        if !(1_000..=hw::MAX_LIFETIME_MS).contains(&request.expires_ms) {
            bail!("expiry must be between 1s and 24h");
        }
        let specs = crate::runtime::collab_context::capture(
            &self.work.dir,
            &self.work_host().account_id,
            &request.memory,
            &request.vault,
        )?;
        // Where `--launch` starts its agent: only with `--launch`, and of
        // its form; resolved when the message is accepted.
        if let Some(workspace) = &request.workspace {
            if !request.launch {
                bail!("--workspace, --path and --create go with --launch");
            }
            if let Some(problem) = workspace.problem() {
                bail!("{problem}");
            }
            if matches!(workspace, collab::SendWorkspace::Create { .. }) {
                bail!("{}", super::workspace_bridge::LOCAL_CREATE_NOT_YET);
            }
        }
        // Other hosts (host senders, with `host.senders` on): the plan
        // checks `--launch` itself; without one, stage 1's rule.
        let remote = self.remote_plan(atem_id, &request.to, request.launch)?;
        if remote.is_none()
            && request.launch
            && !request.to.iter().any(|s| {
                s.parse::<Selector>().is_ok_and(|s| {
                    matches!(s,
            Selector::Instance { atem_id: id, route_id: Some(_) } if id == atem_id)
                })
            })
        {
            bail!(
                "use --launch with atem:<atem_id>/<route_id>; the route must allow launch = on_message"
            );
        }
        // One budget of 32 across the local part and the other hosts'; a
        // send to other hosts only has no local part.
        let (budget, remote) = match remote {
            Some((budget, part)) => (budget, Some(part)),
            None => (Some(MAX_AGENTS), None),
        };
        let origin = sessions
            .get(from)
            .filter(|s| s.is_live())
            .ok_or_else(|| anyhow!("originating session ended"))?;
        let source = self.collab_origin(origin, sessions);
        let now = host_now().wall_ms;
        let message = Message {
            message_id: uuid::Uuid::new_v4().to_string(),
            workflow_id: self.collab_workflow(origin)?,
            sender: "local".into(),
            kind: MessageKind::Request,
            reply_to: None,
            from_session: Some(from.to_string()),
            created_at: now,
            expires_at: now.saturating_add(request.expires_ms),
            recipients: budget
                .map(|budget| Recipient {
                    recipient_id: uuid::Uuid::new_v4().to_string(),
                    host: self.work_host(),
                    destination: Destination::Select {
                        selectors: request.to.clone(),
                        budget,
                        launch: false,
                    },
                })
                .into_iter()
                .collect(),
            text: request.text,
            context: vec![],
            mark: None,
        };
        let mut probe = message.clone();
        if probe.text.trim().is_empty() && !specs.is_empty() {
            probe.text = "pending context".into();
        }
        // Each part valid: the local one (if any) as stage 1's, the other
        // hosts' as a host sender's Message.
        let host_id = self.work_host().atem_device_id;
        let remote_valid = remote.as_ref().is_none_or(|part| {
            part.recipients.is_empty() || part.message(&probe, &host_id).valid_from_host(&host_id)
        });
        if !(probe.recipients.is_empty() || probe.valid_local()) || !remote_valid {
            bail!("invalid message content");
        }
        // What is known now (a memory's text) must already fit a task; a
        // vault entry is checked once it is read back.
        probe.context = specs
            .iter()
            .filter_map(ContextSpec::known_snapshot)
            .collect();
        if let Some(problem) = self.collab_content_problem(&probe) {
            bail!("{problem}");
        }
        if !specs.is_empty() {
            collab::reserve_context(
                self.work.store.as_ref().unwrap(),
                &self.work.config.collab,
                &message,
                &collab::Publication {
                    atem_id: atem_id.into(),
                    origin: source.clone(),
                    launch: request.launch,
                    workspace: request.workspace,
                    context: specs,
                    remote,
                },
            )?;
        } else {
            let accepted = self.collab_accept(
                atem_id,
                &message,
                &source,
                collab_launch_bridge::LaunchAsk {
                    launch: request.launch,
                    workspace: request.workspace.as_ref(),
                },
                sessions,
                remote.as_ref(),
            );
            match accepted {
                // Its launch's workspace is being read off the pass: the
                // send waits as a publication with nothing to publish,
                // accepted on a later pass (never failed back for it).
                Err(error)
                    if matches!(
                        error.downcast_ref::<LaunchWorkspaceError>(),
                        Some(LaunchWorkspaceError::Reading)
                    ) =>
                {
                    let store = self.work.store.as_ref().unwrap();
                    collab::reserve_context(
                        store,
                        &self.work.config.collab,
                        &message,
                        &collab::Publication {
                            atem_id: atem_id.into(),
                            origin: source.clone(),
                            launch: request.launch,
                            workspace: request.workspace.clone(),
                            context: Vec::new(),
                            remote,
                        },
                    )?;
                    collab::publication_state(
                        store,
                        &message.message_id,
                        "publishing",
                        WORKSPACE_WAIT,
                        host_now().wall_ms.saturating_add(WORKSPACE_RETRY_MS),
                    )?;
                }
                other => other?,
            }
        }
        Ok(message.message_id)
    }

    /// Accepts `message`: resolves its selectors once, then writes the
    /// message, its tasks, grants and reserved launches in one transaction.
    /// `launch` is the sender's `--launch` and the workspace it names: only
    /// then may a route with `launch = "on_message"` and no agent start one
    /// (spec section 5), in that workspace or the route's own. A
    /// send whose session ended while its context was published still makes
    /// its tasks, with their return grants ended from the start: their
    /// replies are kept, never delivered. `remote`: its part for other
    /// hosts (host senders), whose envelopes are sealed and enqueued in the
    /// same transaction.
    pub(super) fn collab_accept(
        &mut self,
        atem_id: &str,
        message: &Message,
        origin: &Origin,
        ask: collab_launch_bridge::LaunchAsk<'_>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
        remote: Option<&RemotePart>,
    ) -> Result<()> {
        // Replies are result rows (`collab_reply`), never messages.
        if message.kind != MessageKind::Request {
            bail!("invalid message content");
        }
        // A send to other hosts only: no local part.
        if message.recipients.is_empty() {
            return self.remote_only_accept(atem_id, message, origin, remote);
        }
        if let Some(old) = self
            .work
            .store
            .as_ref()
            .unwrap()
            .message(&message.message_id)?
        {
            // The digest stays when the message's text is dropped.
            if old.receipt.digest != message.digest() {
                bail!("request_id_reused");
            }
            return Ok(());
        }
        if !message.valid_local() {
            bail!("invalid message content");
        }
        // Every task of a message has this prompt and context, so one that
        // could never dispatch refuses the message before it is counted.
        if let Some(problem) = self.collab_content_problem(message) {
            bail!("{problem}");
        }
        let from = message.from_session.as_deref().unwrap();
        let early = self.collab_origin_end(origin, sessions);
        let plan = self.collab_resolve(atem_id, message, ask, sessions)?;
        let resolved = &plan.tasks;
        let mut work = Vec::new();
        for r in resolved {
            let project = self.resolved_project(&plan, r)?;
            let route = self.work.config.route(&r.route_id).unwrap();
            let profile = self.work.config.profile(&route.profile_id).unwrap();
            let target = wire::Target {
                account_id: self.work_host().account_id.clone(),
                atem_device_id: self.work_host().atem_device_id.clone(),
                host_trust_gen: self.work_host().host_trust_gen,
                session_id: r.session_id.clone(),
                process_gen: r.process_gen.clone(),
            };
            let task = local_task(message, &r.task_id, target);
            let record = WorkRecord {
                delegated: None,
                deadline_passed: false,
                cancel_id: None,
                list_stop: None,
                rollback_of: None,
                principal: "local".into(),
                attachment_owner: Sender::Local.owner(),
                control_gen: self.host.control_gen("local"),
                route_id: route.id.clone(),
                route_revision: route.revision,
                profile_id: profile.id.clone(),
                profile_revision: profile.revision,
                project,
                digest: hw::digest(&serde_json::to_vec(&(&message, &r.task_id))?),
                task,
                status: WorkStatus {
                    task_id: r.task_id.clone(),
                    receipt_id: uuid::Uuid::new_v4().to_string(),
                    state: WorkState::Queued,
                    detail: "waiting for a ready agent".into(),
                    result: None,
                    resolved: None,
                },
                turn_id: None,
                user_message_id: None,
                authorization_expires_at: None,
                message: None,
            };
            if !(self.work_allowed(&record, &Sender::Local, sessions)
                || r.launch_request_id.is_some()
                    && self.work_route_allowed(&record, &Sender::Local))
            {
                bail!("route {} no longer permits local work", route.id);
            }
            work.push(record);
        }
        let record = MessageRecord {
            sender_key: json!("local"),
            message: message.clone(),
            receipt: MessageReceipt {
                message_id: message.message_id.clone(),
                digest: message.digest(),
                sender: "local".into(),
                recipients: work
                    .iter()
                    .map(|r| RecipientReceipt {
                        recipient_id: r.task.task_id.clone(),
                        delivery: Delivery::Work {
                            work: (&r.status).into(),
                        },
                    })
                    .collect(),
            },
        };
        self.work
            .store
            .as_ref()
            .unwrap()
            .accept_message_with(&record, &work, |tx| {
                // One message, once under `send:` and once under `receive:`,
                // however many agents it reaches.
                collab::count_send(
                    tx,
                    &self.work.config.collab,
                    from,
                    &message.workflow_id,
                    message.created_at,
                )?;
                collab::count_received(
                    tx,
                    &self.work.config.collab,
                    &message.workflow_id,
                    message.created_at,
                )?;
                tx.execute(
                    "INSERT INTO origins(message_id,record) VALUES(?1,?2)",
                    rusqlite::params![message.message_id, serde_json::to_string(origin)?],
                )?;
                for task in &work {
                    results::save_grant(
                        tx,
                        &ReturnGrant {
                            task_id: task.task.task_id.clone(),
                            message_id: message.message_id.clone(),
                            workflow_id: message.workflow_id.clone(),
                            origin: origin.clone(),
                            recipient: task.task.target.clone(),
                            expires_at: message.expires_at,
                            ended: early,
                        },
                    )?;
                    if early.is_some() {
                        tx.execute(
                            "UPDATE return_grants SET state='ended' WHERE task_id=?1",
                            [&task.task.task_id],
                        )?;
                    }
                }
                self.collab_reserve_launches(tx, &plan)?;
                if let Some(part) = remote {
                    self.remote_seal(tx, atem_id, message, part)?;
                }
                collab::persist(tx, message, resolved)
            })?;
        // Debug builds: the runtime is killed here, the message and its
        // envelopes committed, none put yet.
        #[cfg(not(test))]
        if remote.is_some() {
            crate::runtime::test_hooks::crash_point(
                "crash_after_outbox_commit",
                "after a message's envelopes to other hosts were committed, before any put",
            );
        }
        self.collab_start_launches(plan, message.expires_at);
        Ok(())
    }

    /// One pass of local collaboration; `full`: what return grants depend
    /// on changed (`collab_result_pass`). Whether the grants had their look.
    pub(super) fn collab_pass(&mut self, cx: &mut Cx, full: bool) -> Result<bool> {
        if !self.local_healthy() {
            return Ok(false);
        }
        let local = self.local_attachment().to_string();
        let idle: Vec<_> = cx
            .sessions
            .values()
            .filter(|s| {
                self.host.lease_holder(s.id.as_str()) == Some(local.as_str())
                    && !self.prompts.values().any(|id| id == s.id.as_str())
            })
            .map(|s| s.id.to_string())
            .collect();
        for sid in idle {
            let host = self.work_host();
            let target = self.host.descriptor_of(&sid).map(|d| wire::Target {
                account_id: host.account_id,
                atem_device_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
                session_id: d.session_id,
                process_gen: d.process_gen,
            });
            if let Some(target) = target
                && let Some((binding, _)) = self.host.binding_for_work(&local, &target)
            {
                // A finished local prompt gives up its lease before the next
                // FIFO task. Other controllers keep their leases unchanged.
                let effects = self.host.receive(
                    &local,
                    json!({"type":"session","data":{"v":1,"op":"release",
                    "id":uuid::Uuid::new_v4().to_string(),"binding":binding}})
                    .to_string()
                    .as_bytes(),
                    self.clock.now(),
                );
                self.exec(effects, cx);
            }
        }
        self.collab_result_pass(cx.sessions, full)?;
        let now = host_now().wall_ms;
        let store = self.work.store.as_ref().unwrap();
        store.db.execute(
            "UPDATE outbox SET state='expired',detail='expired before context publication'
            WHERE state='publishing' AND json_extract(envelope,'$.expires_at')<=?1",
            [now],
        )?;
        // Jobs of sends and of replies still publishing are kept (each of
        // the two at most looked up by its key).
        let mut gone = Vec::new();
        for id in self.work.context_jobs.keys() {
            let publishing: bool = store.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM outbox WHERE message_id=?1 AND state='publishing')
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
        let pending = collab::context_due(store, now)?;
        for (mut message, publication, attempts) in pending {
            let id = message.message_id.clone();
            let store = self.work.store.as_ref().unwrap();
            // An accepted send goes on whether or not its session still runs
            // (`collab_accept` ends the grants of one that left), but never
            // under an authority `local` no longer has.
            if self.host.control_gen("local") != publication.origin.control_gen {
                self.work.context_jobs.remove(&id);
                collab::publication_state(store, &id, "refused", AUTHORITY_CHANGED, 0)?;
                continue;
            }
            if let Some(job) = self.work.context_jobs.get_mut(&id) {
                let result = match job.try_recv() {
                    Ok(r) => r,
                    Err(tokio::sync::oneshot::error::TryRecvError::Empty) => continue,
                    Err(_) => Err(anyhow!("relay unreachable")),
                };
                self.work.context_jobs.remove(&id);
                let result = result.and_then(|snapshots| {
                    message.context = snapshots;
                    self.collab_accept(
                        &publication.atem_id,
                        &message,
                        &publication.origin,
                        collab_launch_bridge::LaunchAsk {
                            launch: publication.launch,
                            workspace: publication.workspace.as_ref(),
                        },
                        cx.sessions,
                        publication.remote.as_ref(),
                    )
                });
                if let Err(error) = result {
                    let detail = error.to_string();
                    let store = self.work.store.as_ref().unwrap();
                    // Its launch's workspace, by kind: refused for good,
                    // waiting for its project to be read (soon again, no
                    // backoff counted), or unavailable for now (the usual
                    // backoff, its own words).
                    let workspace = error.downcast_ref::<LaunchWorkspaceError>();
                    if let Some(LaunchWorkspaceError::Refused(why)) = workspace {
                        collab::publication_state(store, &id, "refused", why, 0)?;
                    } else if let Some(LaunchWorkspaceError::Reading) = workspace {
                        collab::publication_state(
                            store,
                            &id,
                            "publishing",
                            WORKSPACE_WAIT,
                            now.saturating_add(WORKSPACE_RETRY_MS),
                        )?;
                    } else if publication_refused(&detail) {
                        collab::publication_state(store, &id, "refused", &detail, 0)?;
                    } else {
                        let delay = 1_000u64
                            .saturating_mul(1u64 << attempts.min(9))
                            .min(300_000);
                        store.db.execute(
                            "UPDATE publications SET attempts=attempts+1 WHERE message_id=?1",
                            [&id],
                        )?;
                        // The outbox's own reason, the launch's
                        // workspace's, or the relay's.
                        let retry = if detail == SEAL_UNAVAILABLE {
                            OUTBOX_UNAVAILABLE.to_string()
                        } else if workspace.is_some() {
                            format!("{detail}; the send will retry")
                        } else {
                            "relay unreachable; publication will retry".to_string()
                        };
                        collab::publication_state(
                            store,
                            &id,
                            "publishing",
                            &retry,
                            now.saturating_add(delay),
                        )?;
                    }
                }
            } else if self.work.context_jobs.len() < 2 {
                self.collab_publish_job(id, publication.context);
            }
        }
        Ok(true)
    }

    /// `atem message status`: inside a session (`caller`), the messages it
    /// sent and the tasks sent to it; from outside any session, everything
    /// (spec section 10, "Who sees what").
    pub fn collab_status(
        &mut self,
        caller: Option<&SessionId>,
        id: Option<&str>,
    ) -> Result<Vec<MessageView>> {
        self.work_config();
        if self.work.store.is_some() && !self.work_store_ready(&self.work_host()) {
            bail!("collaboration receipt store unavailable");
        }
        let Some(store) = self.work.store.as_ref() else {
            return Ok(vec![]);
        };
        // Whether this host's puts may go (host senders): rows waiting for
        // the Station's `heads` say so.
        let announced = self
            .station
            .as_ref()
            .is_some_and(|station| station.puts.announced());
        collab::views(store, id, caller.map(SessionId::as_str), announced)
    }

    /// `atem message cancel`: inside a session (`caller`), a task of a
    /// message it sent; from outside any session, any local task. Under the
    /// host's current authority with the store readable, as a reply or a
    /// completion (`collab_store_ready`); the task and its return grant end
    /// in one transaction, and a write that fails stops hosting until a
    /// restart (`work_fail`), as a pass's does. A task on another host
    /// this host's message reached (host senders, behind the debug-only
    /// hook) gets a sealed `cancel` ([`HostBridge::remote_stop`]):
    /// `Some(its host)`.
    pub fn collab_cancel(
        &mut self,
        caller: Option<&SessionId>,
        id: &str,
    ) -> Result<Option<RemoteStop>> {
        self.collab_store_ready()?;
        let store = self.work.store.as_ref().unwrap();
        let Some(mut task) = store.work(id)?.filter(|r| r.principal == "local") else {
            return match self.remote_stop(caller, id, Stop::Cancel, None)? {
                Some(stop) => Ok(Some(stop)),
                None => bail!("no local collaboration task"),
            };
        };
        if let Some(caller) = caller
            && collab::sender_of(store, id)?.as_deref() != Some(caller.as_str())
        {
            bail!(
                "task {id} is not one of this session's messages; only the session that sent it (or the owner, outside any session) cancels it"
            );
        }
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
                [id],
            )?;
            tx.commit()?;
            Ok(())
        })();
        if written.is_err() {
            self.work_fail();
        }
        written.map(|()| None)
    }
}

/// The task one recipient of a local request gets: the sender's text and
/// context. Who sent it and how to answer (`Frame::Message`) are rendered
/// when it is dispatched.
fn local_task(message: &Message, task_id: &str, target: wire::Target) -> hw::WorkTask {
    hw::WorkTask {
        task_id: task_id.into(),
        workflow_id: message.workflow_id.clone(),
        target,
        expires_at: message.expires_at,
        prompt: message.text.clone(),
        context: message.context.clone(),
        attachments: vec![],
    }
}

#[cfg(test)]
mod publication_tests {
    /// A `--vault` naming Atem's project-name directory is refused for
    /// good, never retried (review of #312, M3).
    #[test]
    fn the_directory_as_context_is_refused_not_retried() {
        assert!(super::publication_refused(
            crate::memory::project_directory::NOT_CONTEXT
        ));
        assert!(!super::publication_refused("relay unreachable"));
    }
}
