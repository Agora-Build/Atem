//! Dispatch (design I.4.2, I.4.3, I.6.4; host-work-v1 §11.6; session-v1
//! R9.14): every task's prompt goes in under the session host's `host-work`
//! principal, never on the sender's channel.
//!
//! In each scheduling pass, a task, and a message on each of its agents
//! (`message_agents.rs`, `target.rs`: ahead of every queued task but a
//! rollback task):
//!
//! - **with a live attempt** is settled from the session host's receipt of
//!   it (`attempt_receipt`: only host-work's request for that task): still
//!   `accepted`, it waits for its turn and holds its session, unless what
//!   ends it applies (a revocation, a removal, a narrowing off the target):
//!   then it is withdrawn first and the task is Cancelled once the
//!   withdrawal is confirmed (I.5.5); while the worker hasn't answered the
//!   prompt's write, it stays live and the task Delivered; its prompt
//!   written, the attempts are over and the task follows that receipt;
//!   withdrawn, never admitted or never written, the attempt ends with that
//!   proof and the task waits on with its start check's reason or its
//!   agent's, for a fresh attempt;
//! - **waiting** (Delivered), sent to an address, first gets its
//!   agent (`target.rs`), then an attempt when conditions 1 to
//!   6 hold (the deadline on the delegated clock): one `BEGIN IMMEDIATE`
//!   transaction makes the attempt, it commits,
//!   then the attempt's prompt is submitted (only the task's live attempt,
//!   checked after the commit), with its provenance, in the same
//!   synchronous step, after the session host's clock moved. It goes
//!   through the normal dispatch, so its turn is journaled.
//! - **waiting on its sender or on the host** (`sender on hold`, `host not
//!   ready`) doesn't hold its session (§11.6), so later tasks of other
//!   senders may pass it; the sender's own later tasks there wait behind it,
//!   so one sender's tasks keep their order. Its reason is its agent's while
//!   that one waits too ([`before_the_host`]). A rollback that waits for the
//!   host keeps its place before its session's chat messages
//!   ([`Waits::rollbacks`]).
//!
//! The events of design I.3.3 reach a task through the start check's
//! conditions (`may_start`): its sender's grant expiring and its control
//! generation moving end nothing; a narrowing ends only an unstarted task
//! the grant no longer covers. What a device-list entry or a control record
//! does to a running turn is `effects`' and `host_senders`'.
use super::delegated_target::Placed;
use super::*;
use crate::runtime::delegated::attempts::{Attempt, AttemptEnd};
use crate::runtime::delegated::start::{StartTask, may_start};
use crate::runtime::delegated::wire_sender;
use crate::session_protocol::host::{Immutable, Provenance, Withdrawal};
use crate::session_protocol::wire::ErrorCode;

/// What a scheduling pass's tasks share with each other.
#[derive(Default)]
pub(super) struct Waits {
    /// (sender, session) → the reason of the sender's earliest task there
    /// that waits without holding the session: its later tasks there wait
    /// behind it.
    by_sender: HashMap<(String, String), Reason>,
    /// The sessions whose chat messages wait for a rollback task: also while that
    /// waits for the host, not while its sender is held.
    pub rollbacks: HashSet<String>,
}

impl Waits {
    /// Whether an earlier item of `principal`'s on session `sid` waits without
    /// holding the session: another of theirs there would wait behind it.
    pub(super) fn holds(&self, principal: &str, sid: &str) -> bool {
        let order = (principal.to_owned(), sid.to_owned());
        self.by_sender.contains_key(&order)
    }

    /// `r` waits; if it is a rollback, its session's chat messages wait for it.
    fn rollback(&mut self, r: &WorkRecord) {
        if r.rolls_back_next() {
            self.rollbacks.insert(r.session_id().to_owned());
        }
    }
}

impl HostBridge {
    /// One task `r` in a scheduling pass (see the module doc):
    /// the session it holds goes into `occupied`; `now_d` is the delegated
    /// clock's reading of the pass (none: no clock, or a damaged record:
    /// work waits).
    pub(super) fn schedule_delegated(
        &mut self,
        r: &mut WorkRecord,
        occupied: &mut HashSet<String>,
        waits: &mut Waits,
        now_d: Option<u64>,
        cx: &mut Cx,
    ) -> anyhow::Result<()> {
        let sid = r.session_id().to_owned();
        // Its expiry (design I.4.4): Cancelled at once while it waits, else
        // once its attempt or its turn has stopped (the pass carries the
        // stop out after this loop).
        if r.ending.is_none() && now_d.is_some_and(|d| d >= r.task.expires_at) {
            self.stop_task(r, Reason::Expired)?;
        }
        let live = self
            .work
            .store
            .as_ref()
            .unwrap()
            .live_attempt(&r.task.task_id)?;
        if let Some(attempt) = live
            && self.settle_attempt(r, &attempt, now_d, cx)?
        {
            occupied.insert(sid);
            return Ok(());
        }
        if r.state.in_turn() {
            // Its last attempt started: the task follows that receipt.
            self.follow_receipt(r, cx)?;
            self.note_task_turn(r, cx);
            if r.state.in_turn() && !self.awaits_its_reply(r)? {
                occupied.insert(sid);
            }
            Ok(())
        } else if r.state.status == Status::Delivered {
            self.dispatch_delegated(r, occupied, waits, now_d, cx)
        } else {
            Ok(())
        }
    }

    /// `r`'s last attempt started: the task follows that receipt (the turn
    /// its prompt became and its user message, stored once known), written
    /// when it changed; a task whose turn ended reads its answer from its
    /// session's history and is written with it (designs/task-results.md
    /// §1.3, §1.4).
    pub(super) fn follow_receipt(&mut self, r: &mut WorkRecord, cx: &Cx) -> anyhow::Result<()> {
        let before = (
            r.state.clone(),
            r.turn_id.clone(),
            r.user_message_id.clone(),
        );
        if r.turn_id.is_none() {
            r.turn_id = self.collab_task_turn(r, cx.sessions);
        }
        if r.user_message_id.is_none() {
            r.user_message_id = self.collab_task_user_message(r, cx.sessions);
        }
        let ended = self.reconcile(r, cx.sessions)?;
        self.save_turn_end(r, ended, &before)
    }

    /// A waiting task: an attempt when conditions 1 to 6 hold.
    fn dispatch_delegated(
        &mut self,
        r: &mut WorkRecord,
        occupied: &mut HashSet<String>,
        waits: &mut Waits,
        now_d: Option<u64>,
        cx: &mut Cx,
    ) -> anyhow::Result<()> {
        // No reading of the delegated clock: nothing is compared with a
        // deadline, so nothing starts.
        let Some(now_d) = now_d else {
            if self.delegated_session_blocker(r, cx) != Some(Reason::NoAgentRunning) {
                waits.rollback(r);
            }
            return self.give(r, Reason::HostNotReady);
        };
        let placed = self.place(r, cx.sessions);
        let Some(target) = r.agent.clone() else {
            // Its sender's standing and its deadline end it first. Several
            // agents matching end it at once, also while it would wait: the
            // set is fixed the first time it isn't empty. With none it waits.
            let checked = may_start(&self.start_view(), &StartTask::of(r), Some(now_d));
            let reason = match (checked, placed) {
                (Err(reason), _) if ends(&reason) => reason,
                (_, Placed::Several(reason)) => reason,
                (Err(reason), _) => before_the_host(reason, Some(Reason::NoAgentRunning)),
                (Ok(()), _) => Reason::NoAgentRunning,
            };
            return self.give(r, reason);
        };
        let sid = target.session_id.clone();
        if placed == Placed::Now {
            self.work.store.as_ref().unwrap().save_work(r)?;
        }
        let order = (r.principal.clone(), sid.clone());
        let task = StartTask::of(r);
        // Conditions 1 (the deadline) and 2 to 5. The view's lock is let go
        // before anything calls into the session host.
        let checked = may_start(&self.start_view(), &task, Some(now_d));
        // It waits for its sender or its host, or behind an earlier task of
        // its sender's there that does (one sender's tasks keep their
        // order): it lets the session go.
        let held = match checked {
            Err(reason) if ends(&reason) => return self.give(r, reason),
            Err(reason) => Some(waits.by_sender.entry(order).or_insert(reason).clone()),
            Ok(()) => waits.by_sender.get(&order).cloned(),
        };
        // Condition 1, no earlier task of its session holds it (one that is
        // gone, none holds), then condition 6.
        let blocker = match self.delegated_session_blocker(r, cx) {
            Some(Reason::NoAgentRunning) => Some(Reason::NoAgentRunning),
            _ if occupied.contains(&sid) => Some(Reason::AgentWorking),
            blocker => blocker,
        };
        let runs = blocker != Some(Reason::NoAgentRunning);
        if runs && held.as_ref().is_none_or(|h| *h == Reason::HostNotReady) {
            waits.rollback(r);
        }
        if let Some(reason) = held {
            return self.give(r, before_the_host(reason, blocker));
        }
        if runs {
            occupied.insert(sid.clone());
        }
        if let Some(reason) = blocker {
            return self.give(r, reason);
        }
        // A message's text is in its own record, not its agents'.
        let store = self.work.store.as_ref().unwrap();
        let Some(item) = store.content_of(r)? else {
            return self.give(r, Reason::NotAccepted);
        };
        let paths = store.attachment_paths(&item.attachment_owner, &item.task.screenshots());
        let Ok(paths) = paths else {
            return self.give(r, Reason::WaitingForAttachments);
        };
        // The `host-work` principal's attachment: it exists once the
        // session host welcomed it (a halted journal welcomes none).
        let Some(att) = self.host_work_attachment().map(str::to_string) else {
            return Ok(());
        };
        let Some((binding, _)) = self.host.binding_for_work(&att, &target) else {
            return self.give(r, Reason::NoAgentRunning);
        };
        // A journal that halted earlier in this pass (the view's halt is the
        // pass's): no attempt it would only refuse (Task 19 review M4).
        if self.host.journal_halted() {
            return self.give(r, Reason::HostNotReady);
        }
        // A fresh tag for this attempt, drawn after its input is fixed.
        let Some((prompt, tag)) = self.render_task_prompt(&item, &paths)? else {
            return self.give(r, Reason::NotAccepted);
        };
        // A message, or what only hands the session something: no task's turn.
        let delivers = r.state.kind == Kind::Message
            || (self.work.store.as_ref().unwrap()).delivers(&r.task.task_id)?;
        // One `BEGIN IMMEDIATE` transaction: the task still waits, and its
        // attempt (no earlier one live); committed before the submit.
        let attempt = {
            let store = self.work.store.as_ref().unwrap();
            let tx = store.immediate()?;
            let Some(mut fresh) = store.work(&r.task.task_id)? else {
                return Ok(());
            };
            let made = store.new_attempt(&tx, &mut fresh);
            let attempt = match made {
                Ok(attempt) => attempt,
                // Refused (one is live, it no longer waits): nothing made.
                Err(e) if e.is::<crate::runtime::delegated::attempts::AttemptRefused>() => {
                    *r = fresh;
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            tx.commit()?;
            *r = fresh;
            attempt
        };
        // Debug builds: the runtime is killed here, the attempt committed
        // and not submitted (VII.A test 7's first crash point).
        #[cfg(not(test))]
        if crate::runtime::test_hooks::crash_after_attempt_commit() {
            eprintln!(
                "atem runtime: test hook: killed after an attempt's commit, before its submit"
            );
            // SAFETY: signals this process; nothing after it runs.
            unsafe { libc::kill(libc::getpid(), libc::SIGKILL) };
        }
        // The start check may be asked about it from here on.
        self.start_view().register(&attempt.attempt_id, task);
        if let Err((detail, error)) =
            self.record_prompt_pause(&sid, &attempt.attempt_id, &tag, delivers)
        {
            eprintln!("atem runtime: {sid}: {detail}: {error}");
            // Never submitted: the attempt ends, never admitted.
            let wait = Some(Reason::AgentNotReady);
            return self.end_attempt(r, &attempt, AttemptEnd::NotStarted, wait);
        }
        // Only the task's live attempt, as committed.
        if !self
            .work
            .store
            .as_ref()
            .unwrap()
            .may_submit(&r.task.task_id, &attempt.attempt_id)?
        {
            return Ok(());
        }
        // The session host's clock first (leases and timers due by now),
        // then the submit, which acquires the lease with the prompt.
        let effects = self.host.advance(self.clock.now());
        self.exec(effects, cx);
        let id = uuid::Uuid::new_v4().to_string();
        let data = json!({"v": 1, "op": "submit", "id": id, "binding": binding,
            "request_id": attempt.attempt_id, "kind": "prompt", "payload": {"text": prompt},
            "acquire": true});
        let effects = self.host.submit_host_work(&att, data, self.provenance(r));
        // Its user message carries the task's mark (designs/task-results.md
        // §3.2): only once admitted.
        self.note_task_prompt(&attempt.attempt_id, &item);
        let refused = effects.iter().find_map(|e| match e {
            Effect::Send {
                attachment,
                message: Envelope::Session(m),
            } if *attachment == att && m.re.as_deref() == Some(id.as_str()) => match &m.op {
                wire::Op::Error { code, .. } => Some(*code),
                _ => None,
            },
            _ => None,
        });
        self.exec(effects, cx);
        match refused {
            // Refused before anything was recorded: never admitted (or its
            // id another submitter's). A request the session host can never
            // take is Paused, `failed` (one that only `delivers`, which no
            // command shows, Cancelled); any other is tried again with a
            // fresh id.
            Some(code)
                if self
                    .host
                    .attempt_receipt(&attempt.attempt_id, r.item_id())
                    .is_none() =>
            {
                let reason = match code {
                    ErrorCode::InvalidRequest if delivers => Reason::NotAccepted,
                    ErrorCode::InvalidRequest => Reason::Failed,
                    _ => Reason::AgentNotReady,
                };
                self.end_attempt(r, &attempt, AttemptEnd::NotStarted, Some(reason))
            }
            _ => self
                .settle_attempt(r, &attempt, Some(now_d), cx)
                .map(|_| ()),
        }
    }

    /// Settles the live attempt `a` of `r` from the session host's receipt
    /// of it (design I.6.3, I.6.4): true while it is still live, holding its
    /// session (`accepted`: it waits for its turn; or its prompt's write has
    /// no answer yet). Started, its end is `started` and the task follows the
    /// receipt; with a proof of no effect, it ends with it and the task waits
    /// again, for the reason its start was refused for or its agent's; one a
    /// person stopped meanwhile (an intent) isn't tried again.
    pub(super) fn settle_attempt(
        &mut self,
        r: &mut WorkRecord,
        a: &Attempt,
        now_d: Option<u64>,
        cx: &mut Cx,
    ) -> anyhow::Result<bool> {
        let receipt = self.host.attempt_receipt(&a.attempt_id, r.item_id());
        if self.prompt_unanswered(&a.attempt_id) {
            return Ok(true);
        }
        let Some(end) = AttemptEnd::of(receipt.map(|rc| rc.state)) else {
            // `accepted`, and what ends the task applies now: the attempt is
            // withdrawn first, and the task ends with the withdrawal (design
            // I.5.5, I.5.6).
            if self.withdraw_for_event(r, a, now_d, cx)? {
                return Ok(false);
            }
            // `accepted`: live, another request goes first, or the journal
            // halted and takes nothing on until the restart.
            let reason = match self.host.journal_halted() {
                true => Reason::HostNotReady,
                false => Reason::AgentWorking,
            };
            self.give(r, reason)?;
            return Ok(true);
        };
        if end == AttemptEnd::Started {
            self.end_started(r, a, cx)?;
            return Ok(false);
        }
        let store = self.work.store.as_ref().unwrap();
        let next = if store.intent_of(&a.attempt_id)?.is_some() {
            Some(Reason::Interrupted)
        } else {
            let refused = self.start_view().refused(&a.attempt_id);
            let refused =
                refused.or_else(|| may_start(&self.start_view(), &StartTask::of(r), now_d).err());
            let blocker = self.delegated_session_blocker(r, cx);
            match refused {
                Some(reason) => Some(before_the_host(reason, blocker)),
                None => blocker,
            }
        };
        self.end_attempt(r, a, end, next)?;
        Ok(false)
    }

    /// The live attempt `a` of `r` started (its prompt written, or its
    /// receipt past `executing`): the task's attempts are over, and it
    /// follows that receipt. One `BEGIN IMMEDIATE` transaction writes the
    /// reconciled task and ends the attempt `started`. What ends the task
    /// found it started: its intent interrupts the turn.
    pub(super) fn end_started(
        &mut self,
        r: &mut WorkRecord,
        a: &Attempt,
        cx: &Cx,
    ) -> anyhow::Result<()> {
        // Consumed: an attempt that started is the task's turn, whatever its
        // receipt says since.
        let mut next = r.clone();
        next.state.enter(Status::Consumed);
        let ended = self.reconcile(&mut next, cx.sessions)?;
        let store = self.work.store.as_ref().unwrap();
        let tx = store.immediate()?;
        match ended {
            Some(ended) => store.write_completed(&tx, &mut next, ended.reply.as_ref())?,
            None => store.save_work(&mut next)?,
        }
        store.end_attempt(&tx, &r.task.task_id, &a.attempt_id, AttemptEnd::Started)?;
        tx.commit()?;
        *r = next;
        self.start_view().forget(&a.attempt_id);
        Ok(())
    }

    /// The live attempt `a` of `r` waits `accepted` (unstarted, design
    /// I.3.2): when what ends the task applies now (`may_start`'s Cancelled
    /// reasons: the sender revoked or removed, its grant narrowed off the
    /// target), the attempt is withdrawn in the session host and, once that
    /// is confirmed, ended, the task Cancelled (design I.3.3, I.5.5, I.5.6;
    /// VII.A test 6). True when it did. A withdrawal that found the attempt
    /// started leaves it to its receipt; one that couldn't be confirmed (the
    /// journal halted) leaves it as it is: nothing becomes `executing` until
    /// the restart, which withdraws it.
    fn withdraw_for_event(
        &mut self,
        r: &mut WorkRecord,
        a: &Attempt,
        now_d: Option<u64>,
        cx: &mut Cx,
    ) -> anyhow::Result<bool> {
        if self.host.journal_halted() {
            return Ok(false);
        }
        let checked = may_start(&self.start_view(), &StartTask::of(r), now_d);
        match checked {
            Err(reason) if ends(&reason) => self.withdraw_attempt(r, a, Some(reason), cx),
            _ => Ok(false),
        }
    }

    /// Withdraws the live attempt `a` of `r`, which waits `accepted`, in the
    /// session host, and ends it with the task's reason `next`: whether it
    /// did. False when it started, or the journal halted.
    pub(super) fn withdraw_attempt(
        &mut self,
        r: &mut WorkRecord,
        a: &Attempt,
        next: Option<Reason>,
        cx: &mut Cx,
    ) -> anyhow::Result<bool> {
        // The request is in the journal, so the withdrawal finds it by its
        // id: these values go nowhere.
        let immutable = Immutable {
            target: r.attempted_at()?,
            payload_digest: String::new(),
            provenance: self.provenance(r),
        };
        let withdrawal = self.host.withdraw(&a.attempt_id, &immutable);
        let effects = self.host.take_effects();
        self.exec(effects, cx);
        if matches!(withdrawal, Withdrawal::Started | Withdrawal::Halted) {
            return Ok(false);
        }
        self.end_attempt(r, a, AttemptEnd::NotStarted, next)?;
        Ok(true)
    }

    /// What the receipts of `r`'s attempts say of it: its id and its sender
    /// ([`wire_sender`]).
    pub(super) fn provenance(&self, r: &WorkRecord) -> Provenance {
        Provenance {
            task_id: r.item_id().to_owned(),
            sender: wire_sender(&r.principal, &self.host.context().atem_device_id),
        }
    }

    /// Ends attempt `a` of `r` with `end`, the task taking `next` (none: it
    /// waits on as it is), or what ends it ([`WorkRecord::ending`]), in one
    /// `BEGIN IMMEDIATE` transaction. A task that finished meanwhile keeps its
    /// status: only the attempt ends. Never pasted: its terminal pause goes.
    pub(super) fn end_attempt(
        &mut self,
        r: &mut WorkRecord,
        a: &Attempt,
        end: AttemptEnd,
        next: Option<Reason>,
    ) -> anyhow::Result<()> {
        {
            let store = self.work.store.as_ref().unwrap();
            let tx = store.immediate()?;
            let mut record = store
                .work(&r.task.task_id)?
                .ok_or_else(|| anyhow::anyhow!("no task {}", r.task.task_id))?;
            if let Some(next) = record.ending.clone().or(next)
                && !record.state.finished()
            {
                record.state.set(next);
                store.save_work(&mut record)?;
            }
            store.end_attempt(&tx, &r.task.task_id, &a.attempt_id, end)?;
            tx.commit()?;
            *r = record;
        }
        self.start_view().forget(&a.attempt_id);
        self.drop_prompt_pause(r.session_id(), &a.attempt_id);
        Ok(())
    }

    /// `r` gets `reason`, with its status (written only when it changes).
    pub(super) fn give(&self, r: &mut WorkRecord, reason: Reason) -> anyhow::Result<()> {
        if r.state.reason.as_ref() == Some(&reason) {
            return Ok(());
        }
        r.state.set(reason);
        self.work.store.as_ref().unwrap().save_work(r)
    }

    /// Condition 6 (design I.4.3): the session is live, with chat, `ready`, no
    /// draft, no lease held, no approval open that its agent waits for, and is the
    /// one the task was admitted to (its process and its launch repo: `""` matches
    /// a session recorded with none, ruling R10, only for a task admitted under no
    /// `groups` scope; a scoped sender's task never reaches such a session).
    /// What it waits for, if it waits.
    pub(super) fn delegated_session_blocker(&self, r: &WorkRecord, cx: &Cx) -> Option<Reason> {
        let sid = r.session_id();
        let Some(s) = SessionId::parse(sid)
            .and_then(|id| cx.sessions.get(&id))
            .filter(|s| s.is_live() && s.process_gen == r.process_gen())
            .filter(|_| self.session_repo_is(sid, &r.repo))
        else {
            return Some(Reason::NoAgentRunning);
        };
        self.agent_blocker(s, r.rollback_of.is_some())
    }

    /// What session `s`'s agent waits for before it takes a prompt, a
    /// rollback's or another, if it does: [`Self::delegated_session_blocker`]
    /// of a live session, whatever the item.
    pub(super) fn agent_blocker(&self, s: &BrokerSession, rollback: bool) -> Option<Reason> {
        let sid = s.id.as_str();
        if !s.chat_v1 {
            return Some(Reason::AgentNotReady);
        }
        // Another item's prompt is on its way in: its turn isn't known yet.
        // (Host-work's lease outlives its request to the next pass: it says
        // nothing.)
        if self.host.has_open_request(wire::HOST_WORK_PRINCIPAL, sid) {
            return Some(Reason::AgentWorking);
        }
        // Working too while it is to take another prompt.
        match s.chat.status().state {
            ChatState::Ready if s.chat.takes_prompt() => {}
            ChatState::Ready | ChatState::Working | ChatState::Waiting => {
                return Some(Reason::AgentWorking);
            }
            _ => return Some(Reason::AgentNotReady),
        }
        // An approval its agent waits for, an answer on its way in, the dialog on
        // the agent's screen, or a menu that a command opened.
        let answered = |p: &OpenApproval| p.sid == sid && p.receipt.is_some();
        if self.host.waits_for_an_answer(sid)
            || self.approvals.values().any(answered)
            || s.menu()
            || s.held == Some(crate::runtime::worker_protocol::Held::Approval)
        {
            return Some(Reason::AgentWorking);
        }
        // Typed input, a question on the screen, chat messages that wait (they
        // go first, but after a rollback), a controller at its terminal.
        let held = super::super::wait_reason(s, false, false).is_some()
            || (!rollback && !self.host.kept(sid).is_empty())
            || self.device_has_control(sid);
        held.then_some(Reason::AgentNotReady)
    }
}

/// The reason a task that waits with `reason` shows: what its agent waits for
/// goes before `host not ready`, which comes and goes with every object the
/// host still has to read. (Each change of a reason is a receipt, itself such
/// an object for its reader: two hosts with a waiting task of each other's
/// would never stop.)
pub(super) fn before_the_host(reason: Reason, agent: Option<Reason>) -> Reason {
    match reason {
        Reason::HostNotReady => agent.unwrap_or(reason),
        _ => reason,
    }
}

/// Whether `reason` ends an item: a Cancelled one's.
pub(super) fn ends(reason: &Reason) -> bool {
    reason.status() == Some(Status::Cancelled)
}
