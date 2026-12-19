//! The bridge's side of interrupt intents (design I.4.4, I.5.7, I.6.2 step
//! 3; session-v1 R9.14 item 5): the deadline's intent is written, and every
//! pending intent's decision ([`intents_pass`]) is carried out through the
//! bridge's own entries, so the chat's half of the turn check always runs
//! (Task 15's rulings T15a, T15c).
//!
//! - **The deadline** (I.4.4): a delegated task whose attempt waits to start
//!   or runs (`submitting`, `submitted`) when the delegated clock's `D`
//!   reaches its deadline gets an intent with reason `deadline` for its
//!   current attempt, committed in its own `BEGIN IMMEDIATE` transaction
//!   before the pass carries it out.
//! - **Each scheduling pass** (after the task loop, so the records it acts
//!   on are fresh) and the start's recovery, step 3, carry out the pending
//!   intents, after the session host's `advance` (a lease past its deadline
//!   ends `expired`, not `revoked`) and after the start's reconciliation of
//!   host-work's prompts (`reconcile_host_work`, which runs earlier in the
//!   same tick):
//!   - `Deliver`: the bridge's `host_interrupt` (the whole turn check, the
//!     input epoch, another controller's lease revoked, the Esc); a write
//!     is remembered until its report comes;
//!   - `RevokeOnly`: `host_interrupt_revoke_lease`, nothing written;
//!   - `Withdraw`: the attempt is withdrawn in the session host (`accepted`)
//!     or ended from its receipt (`rejected`) or its absence (never
//!     admitted), and the task takes the intent's state (`expired before
//!     submission`, or `sender revoked`) in one `BEGIN IMMEDIATE`
//!     transaction with the attempt's end; a withdrawal that found it
//!     started, or couldn't be recorded (the journal halted), leaves the
//!     intent pending;
//!   - `Done`: `done_ms` written; `Wait`: nothing.
//! - **While hosting is paused** (`runtime.toml` doesn't load, or `enabled
//!   = false`; ruling T26a): the stops still run (`paused_stops`), on the
//!   scheduling pass's 100 ms cadence, once the store was recovered and
//!   with no receipt-database fault. Each such pass takes a fresh `D`,
//!   writes the deadline's intents and carries every pending intent out. A
//!   deadline interrupt only takes execution away (a stop always wins,
//!   ruling T4d), and the turn's own lease goes on renewing meanwhile.
//!   Nothing else of the scheduling pass runs: nothing is dispatched,
//!   reconciled, settled or launched, so host-work starts nothing new. The
//!   one record a stop changes: an attempt still waiting `accepted` at its
//!   deadline is withdrawn and its task expires (`expired before
//!   submission`), paused or not. An attempt already `accepted` behind
//!   another turn follows the session host's queue and its start check,
//!   which doesn't read the pause (PR 8 review n2). The requests
//!   served meanwhile are `work_interrupt`, a stop too (ruling T27a,
//!   `stops_while_paused`), and a delegated task's `work_cancel`, a stop
//!   that starts nothing (the ruling of 2026-12-18, Atem's reading for
//!   Astation's agreement; a v1 task's, whose rule reads its route, and
//!   `work_complete` stay `busy`); so are the native mailbox's stops that
//!   start nothing, a plain `interrupt` and a `cancel`, decided before the
//!   intents are carried out (the owner's decision of 2026-12-18,
//!   `admit_native_stops`). Host senders' mailbox stops wait. Two
//!   residuals:
//!   - a **receipt-database fault** holds the intents in that database
//!     until the restart it asks for (`atem runtime restart`); recovery's
//!     step 3 and the first pass's deadline sweep carry them out then;
//!   - a **runtime started while paused** opens and recovers its store
//!     only once hosting is on: its pending intents (step 3) and deadlines
//!     wait for that.
//! - **The reports** of host interrupt writes are taken at the start of
//!   every scheduling pass (`take_interrupt_reports`, so a turn the Esc
//!   ended reads `interrupted at deadline` in the pass that reconciles it),
//!   again by `carry_out_intents`, and by `work_interrupt` before it
//!   decides (Task 27 review m3): the stream never grows. The drive
//!   hook reads a copy of its own (Task 16b review m7).
//! - **`work_interrupt`** (feature `host.delegated`; design I.4.5;
//!   host-work-v1 §11.2): the task's sender holding `interrupt`, or the
//!   owner, interrupts a delegated task's turn while it is the session's
//!   current turn, through the same entries and the same record of this
//!   run's writes (`Runs`), so a turn gets one Esc from it and a pending
//!   intent together (ruling T27a: one Esc per attempt and turn, from any
//!   source). A one-shot request: no intent, nothing repeated, and the
//!   turn it ends reads `turn interrupted`. A stop, so it is served while
//!   hosting is paused too (`stops_while_paused`), except after a
//!   receipt-database fault or with the session journal halted (`busy`).
//! - **`work_interrupt` with `rollback`** (feature `host.interrupt_rollback`;
//!   owner decision 2026-12-15, for Astation's agreement; host-work-v1
//!   §11.2): a task that started gets, besides the Esc of a turn still
//!   running, a rollback task queued to its session behind the stopped turn
//!   (`rollback_task`), its prompt Atem's instruction and the task's own
//!   prompt as data (`framing::rollback_prompt`, rendered at dispatch). The
//!   agent does any rollback: the host touches no file. A task that never
//!   started gets nothing. The rollback task's record is the request's: the
//!   same request again gets the answer it holds, with nothing written or
//!   queued again (`rollback_again`).
//! - **A native's `interrupt` from its native mailbox**
//!   (designs/offline-tasks.md §3.5) takes the same path: the same checks
//!   (`interrupt_plan`), the same rollback task and stop intent
//!   (`store_stop`, in the inbox row's own transaction), the same Esc
//!   (`interrupt_now`, once that commits). A plain one of a turn not shown
//!   running yet gets that durable stop intent too (`InterruptPlan::stop`):
//!   a mailbox object can't be asked again. Its answer goes nowhere
//!   (`admit_native.rs`).
use super::*;
use crate::runtime::delegated::attempts::{AttemptEnd, SessionAnswer, attempt_end};
use crate::runtime::delegated::authority::interrupter;
use crate::runtime::delegated::intents::{
    AttemptNow, Decision, Intent, IntentReason, intents_pass,
};
use crate::session_protocol::host::{HostInterrupt, Immutable, Provenance, Withdrawal};

/// Design I.4.4: the delegated task `r` waits to start or runs
/// (`submitting`, `submitted`: an attempt `accepted`, or its turn) at its
/// deadline on `D` (`now_d`; none: no reading, nothing compared).
pub(super) fn past_deadline(r: &WorkRecord, now_d: Option<u64>) -> bool {
    r.delegated.is_some()
        && matches!(r.status.state, WorkState::Submitting | WorkState::Submitted)
        && now_d.is_some_and(|d| d >= r.task.expires_at)
}

/// Host-work-v1 §11.2: a `work_interrupt` that found the task's turn not
/// the session's current turn answers the task's status as it is, `detail`
/// `not running` in this one result (never stored).
fn not_running(status: WorkStatus) -> ResultBody {
    ResultBody::Work {
        work: not_running_status(status),
    }
}

/// [`not_running`]'s status.
fn not_running_status(mut status: WorkStatus) -> WorkStatus {
    status.detail = details::NOT_RUNNING.into();
    status
}

/// Why a rollback task found no room: the open records' capacity or the
/// unfinished tasks' bound (`busy`).
const HOST_WORK_FULL: &str = "the task queue is full";

/// A refusal of a `work_interrupt` with `rollback` for its rollback part
/// (a rollback of a rollback task, a second rollback task, hosting paused,
/// or `work_enqueue`'s checks of the rollback task): the whole request is
/// refused, nothing written, no Esc; its detail says so, `rollback task
/// refused: <why>` (the check's own detail, else its code), so the client
/// knows to send the stop alone. The prefix and the reasons the host names
/// itself are the shared core's contract texts (`hw::rollback_refusal`;
/// agreed with Astation, #120 7808168877).
fn rollback_refused(e: HostWorkError) -> HostWorkError {
    let why = e.detail.unwrap_or(std::borrow::Cow::Borrowed(e.code));
    HostWorkError {
        code: e.code,
        detail: Some(hw::rollback_refusal(&why).into()),
    }
}

/// [`rollback_refused`] for one of the reasons the host names itself.
fn rollback_refused_for(code: &'static str, why: &'static str) -> HostWorkError {
    rollback_refused(HostWorkError {
        code,
        detail: Some(why.into()),
    })
}

/// What `work_interrupt`'s checks decided ([`HostBridge::interrupt_plan`]).
// The plan carries the rollback task's whole record: it lives only until
// the request is carried out.
#[allow(clippy::large_enum_variant)]
pub(super) enum Interrupt {
    /// Nothing to do: the task's status, answered `not running` (with
    /// `rollback`, a task that never started).
    NotRunning(WorkStatus),
    /// Carried out as [`InterruptPlan`] says.
    Go(InterruptPlan),
}

/// Why `work_interrupt`'s checks refused ([`HostBridge::interrupt_plan`]):
/// the error its channel answers, and whether it can clear on its own. A
/// fault is no verdict: a store that can't be read (a `busy` with nothing
/// more to say), a caller rule that can't be decided yet, a device list not
/// serving, a rollback task's session whose project isn't read yet (after a
/// restart). A channel answers either the same way; a native's mailbox
/// `interrupt` waits on a fault and is tried again, and only a verdict
/// refuses it (designs/offline-tasks.md §3.5; row 6 review, M1).
pub(super) struct PlanRefused {
    pub(super) error: HostWorkError,
    pub(super) transient: bool,
}

impl From<HostWorkError> for PlanRefused {
    /// A `busy` with nothing more to say is a fault; anything else a
    /// verdict.
    fn from(error: HostWorkError) -> Self {
        let transient = error.code == "busy" && error.detail.is_none();
        PlanRefused { error, transient }
    }
}

impl From<&'static str> for PlanRefused {
    fn from(code: &'static str) -> Self {
        HostWorkError::from(code).into()
    }
}

/// A `work_interrupt` its checks passed, nothing written yet.
pub(super) struct InterruptPlan {
    pub(super) task_id: String,
    /// The task's current attempt and status, as read.
    pub(super) attempt: String,
    pub(super) status: WorkStatus,
    /// The attempt now, and its session (its receipt's).
    pub(super) now: AttemptNow,
    pub(super) sid: Option<String>,
    /// The rollback task to store.
    pub(super) rollback: Option<WorkRecord>,
    /// Whether the durable stop intent ([`IntentReason::Stop`]) is stored
    /// with it ([`HostBridge::store_stop`]): a rollback's while its attempt
    /// executes, and a native's plain mailbox `interrupt` of a turn not
    /// shown running yet (its caller sets it, `admit_native.rs`).
    pub(super) stop: bool,
}

/// What a `work_interrupt` with `rollback` digests (its own request,
/// whatever its exchange `id`): the host, the interrupted task and the
/// rollback, as `work_enqueue` digests its request; a different request
/// naming the same rollback id is `request_id_reused`.
fn rollback_digest(host: &HostTarget, task_id: &str, rollback: &hw::Rollback) -> String {
    hw::digest(
        &serde_json::to_vec(&(host, "work_interrupt", task_id, rollback))
            .expect("strings and an integer"),
    )
}

impl HostBridge {
    /// The reports of host interrupt writes since the last call, taken into
    /// this run's intents (a delivery's turn stored as `delivered_turn`)
    /// before the scheduling pass reconciles any receipt, so a turn the
    /// deadline's Esc ended is known as the deadline's in that pass (Task 26
    /// review M1). With nothing delegated possible they are dropped.
    pub(super) fn take_interrupt_reports(&mut self) -> anyhow::Result<()> {
        let reports = self.host_interrupt_reports();
        if reports.is_empty() || !self.may_hold_delegated() {
            return Ok(());
        }
        let now = self.clock.now();
        let work = &mut self.work;
        let Some(store) = work.store.as_ref() else {
            return Ok(());
        };
        work.intents.reported(store, &reports, now)
    }

    /// Whether a stop requested while hosting is paused (`work_interrupt`,
    /// ruling T27a; `work_cancel`, the ruling of 2026-12-18) is served
    /// now: `host.delegated` on, the store open, recovered and without a
    /// receipt-database fault, on a paired host. The r9 engine takes them
    /// while paused only then (`R9Host::enable_host_work_stops`), and the
    /// paused pass hands them to the bridge; everything else stays `busy`
    /// until hosting is back.
    pub(super) fn stops_while_paused(&self, identity: &HostTarget) -> bool {
        self.features.delegated
            && identity.account_id != UNPAIRED
            && !self.work.error
            && self.work.recovered
            && self.work.store.is_some()
    }

    /// Ruling T26a: hosting is paused (`runtime.toml` doesn't load, or
    /// `enabled = false`), and the stops still run (see the module doc): a
    /// fresh `D`, the deadline's intents of tasks past it, every pending
    /// intent carried out. Only once the store was recovered, with no
    /// receipt-database fault, and where a delegated task may exist; on the
    /// scheduling pass's cadence, whose time the caller took.
    pub(super) fn paused_stops(&mut self, cx: &mut Cx) {
        if self.work.error
            || !self.work.recovered
            || self.work.store.is_none()
            || !self.may_hold_delegated()
            // Debug builds: held by the test (`hold_host_work`).
            || crate::runtime::test_hooks::host_work_held()
        {
            return;
        }
        #[cfg(debug_assertions)]
        {
            self.work.passes += 1;
        }
        let now_d = self.take_reading();
        let stopped = (|| -> anyhow::Result<()> {
            for r in self.work.store.as_ref().unwrap().active_tasks()? {
                if past_deadline(&r, now_d) {
                    self.deadline_intent(&r)?;
                }
            }
            self.carry_out_intents(cx).map(|_| ())
        })();
        if stopped.is_err() {
            self.work_fail();
        }
    }

    /// Design I.4.4: the delegated task `r`, unstarted or running
    /// (`submitting`, `submitted`), reached its deadline on `D`: an
    /// interrupt intent with reason `deadline` for its current attempt
    /// (`receipt_id`), committed before anything acts on it. Once per
    /// attempt (a read first, so a pass after it writes nothing).
    pub(super) fn deadline_intent(&self, r: &WorkRecord) -> anyhow::Result<()> {
        let store = self.work.store.as_ref().unwrap();
        let (task, attempt) = (&r.task.task_id, &r.status.receipt_id);
        if store.has_intent(task, attempt, &IntentReason::Deadline)? {
            return Ok(());
        }
        let tx = store.immediate()?;
        store.write_intent(&tx, task, attempt, IntentReason::Deadline)?;
        tx.commit()?;
        Ok(())
    }

    /// One pass of the pending interrupt intents (see the module doc): the
    /// task ids of the intents it looked at, oldest first. The reports of
    /// host interrupt writes are taken whatever the store holds; with
    /// nothing delegated possible (`may_hold_delegated`) nothing else is
    /// read, as on main.
    pub(super) fn carry_out_intents(&mut self, cx: &mut Cx) -> anyhow::Result<Vec<String>> {
        let reports = self.host_interrupt_reports();
        if !self.may_hold_delegated() {
            return Ok(Vec::new());
        }
        let now = self.clock.now();
        let mut runs = std::mem::take(&mut self.work.intents);
        let decided = {
            let store = self.work.store.as_ref().unwrap();
            let mut failed = None;
            let decided = intents_pass(
                store,
                &mut |i| match self.attempt_now(i, cx) {
                    Ok(now) => now,
                    Err(e) => {
                        failed.get_or_insert(e);
                        AttemptNow::NotShown
                    }
                },
                &reports,
                &mut runs,
                now,
            );
            match (decided, failed) {
                (Ok(decided), None) => Ok(decided),
                (Err(e), _) | (_, Some(e)) => Err(e),
            }
        };
        let decided = match decided {
            Ok(decided) => decided,
            Err(e) => {
                self.work.intents = runs;
                return Err(e);
            }
        };
        // What acts on the session host runs after its `advance` (Task 15
        // review M6: a lease past its deadline ends `expired`, not
        // `revoked`); each action checks the turn again itself.
        if decided.iter().any(|(_, d)| {
            matches!(
                d,
                Decision::Deliver { .. } | Decision::RevokeOnly | Decision::Withdraw
            )
        }) {
            let effects = self.host.advance(self.clock.now());
            self.exec(effects, cx);
        }
        let mut looked = Vec::new();
        let mut result = Ok(());
        for (intent, decision) in decided {
            looked.push(intent.task_id.clone());
            if let Err(e) = self.carry_out(&intent, decision, &mut runs, cx) {
                result = Err(e);
                break;
            }
        }
        // `work_interrupt`'s record of a turn goes once its attempt no
        // longer executes (ruling T27a: one Esc per attempt and turn).
        runs.prune(&mut |task, attempt| {
            self.host
                .attempt_receipt(attempt, task)
                .is_some_and(|rc| rc.state == ReceiptState::Executing)
        });
        self.work.intents = runs;
        result.map(|()| looked)
    }

    /// Carries out `decision` for `intent`.
    fn carry_out(
        &mut self,
        intent: &Intent,
        decision: Decision,
        runs: &mut crate::runtime::delegated::intents::Runs,
        cx: &mut Cx,
    ) -> anyhow::Result<()> {
        let attempt = intent.attempt_id.as_str();
        match decision {
            Decision::Wait => {}
            Decision::Done => {
                self.work.store.as_ref().unwrap().intent_done(intent.id)?;
                runs.forget(attempt);
            }
            Decision::Deliver { turn } => {
                if let Some(sid) = self.intent_session(intent)
                    && self.host_interrupt(&sid, attempt, cx) == Interrupted::Written
                {
                    runs.written(attempt, &turn, intent.id);
                }
            }
            Decision::RevokeOnly => {
                if let Some(sid) = self.intent_session(intent) {
                    let _ = self.host_interrupt_revoke_lease(&sid, attempt, cx);
                }
            }
            Decision::Withdraw => {
                if self.withdraw_for_intent(intent, cx)? {
                    self.work.store.as_ref().unwrap().intent_done(intent.id)?;
                    runs.forget(attempt);
                }
            }
        }
        Ok(())
    }

    /// The session of `intent`'s attempt, as its receipt names it.
    fn intent_session(&self, intent: &Intent) -> Option<String> {
        self.host
            .attempt_receipt(&intent.attempt_id, &intent.task_id)
            .map(|r| r.target.session_id)
    }

    /// What `intent`'s attempt is now ([`HostBridge::attempt_state`]).
    fn attempt_now(&self, intent: &Intent, cx: &mut Cx) -> anyhow::Result<AttemptNow> {
        self.attempt_state(&intent.task_id, &intent.attempt_id, cx)
    }

    /// What attempt `attempt` of `task` is now: its receipt (host-work's
    /// request for that task only), its row's end, and, while it executes,
    /// the start's reconciliation and the chat's half of the turn check
    /// (`running_request`: today's Esc rule and the chat's current request).
    fn attempt_state(&self, task: &str, attempt: &str, cx: &mut Cx) -> anyhow::Result<AttemptNow> {
        let store = self.work.store.as_ref().unwrap();
        let Some(receipt) = self.host.attempt_receipt(attempt, task) else {
            return Ok(AttemptNow::Absent {
                live: store.may_submit(task, attempt)?,
            });
        };
        Ok(match receipt.state {
            ReceiptState::Accepted => AttemptNow::Unstarted,
            ReceiptState::Rejected => AttemptNow::Rejected {
                live: store.may_submit(task, attempt)?,
            },
            ReceiptState::Completed | ReceiptState::OutcomeUnknown => AttemptNow::Ended,
            ReceiptState::Executing if self.host_work_reconciling(attempt) => {
                AttemptNow::Reconciling
            }
            ReceiptState::Executing => {
                let sid = receipt.target.session_id.as_str();
                let shown = running_request(cx, sid).as_deref() == Some(attempt);
                // Shown running: the chat's current turn is the attempt's.
                // A chat that names no turn (unreachable: the request is
                // the turn's) shows nothing, so it never gets a second Esc
                // under another name (Task 26 review M3).
                match session_of(cx, sid)
                    .filter(|_| shown)
                    .and_then(|s| s.chat.current_turn_id().map(str::to_string))
                {
                    Some(turn) => AttemptNow::Running { turn },
                    None => AttemptNow::NotShown,
                }
            }
        })
    }

    /// `work_interrupt` of `task_id` from `a` (feature `host.delegated`;
    /// design I.4.5; host-work-v1 §11.2; session-v1 R9.14 item 5). Only with
    /// `host.delegated` on (off: `busy`, as before the hook,
    /// [`crate::runtime::delegated::request`]). Only a delegated task, and
    /// only its sender holding `interrupt` with current authority or the
    /// owner ([`interrupter`]): anything else is `forbidden` (a v1 task,
    /// one the host doesn't have, `local`), or `busy` while the rule can't
    /// be decided yet (a service while the control state doesn't read,
    /// ruling T32b; a `projects` comparison not made yet, its launch
    /// project registered first, ruling T20c), as for the task's other
    /// requests.
    ///
    /// When the task's current attempt (`receipt_id`) runs the session's
    /// current turn (`attempt_state`'s `Running`: executing, rebound, and
    /// shown running by the chat), the turn is interrupted with host
    /// authority after the session host's `advance`: the bridge's
    /// `host_interrupt`, whose turn check runs again. The result is the
    /// task's status as it stood before (§11.2). One Esc per attempt and
    /// turn, from host-work's own sources (`work_interrupt` and the
    /// intents; ruling T27a): the write goes into this run's
    /// record (`Runs::requested`), shared with the intents, and when that
    /// record says the turn already got its interrupt, or one is in flight
    /// (`Runs::running`, after the reports that came since the last pass
    /// are taken in: Task 27 review m3), nothing is written: only another
    /// controller's lease is revoked, once, and the result is the task's
    /// status as it is (its own detail: the turn is current, so not `not
    /// running`). A report that can't be taken in is a receipt-database
    /// fault: `busy`. An Esc host-work didn't write isn't counted: a
    /// principal holding `control` (a takeover, then its own session-v1
    /// `interrupt`) or the person at the terminal can still send its own, as
    /// the session host allows today.
    ///
    /// Served while hosting is paused too, as a stop (ruling T27a, like
    /// T26a's deadline step): see `stops_while_paused`.
    ///
    /// Otherwise (queued, an attempt not executing, its turn not shown
    /// running or still being reconciled after a restart, or ended) nothing
    /// happens: the status as it is, with `detail` `not running` in this
    /// result only, never stored. A halted session journal is `busy`: the
    /// turn may be current, and nothing passes until the restart. So is a
    /// receipt-database fault, before anything is read.
    ///
    /// With `rollback` (`host.interrupt_rollback`; owner decision
    /// 2026-12-15, for Astation's agreement), after the same checks. The
    /// answer is always what the same request without `rollback` answers;
    /// it doesn't say whether a rollback task was queued (the client asks
    /// `work_query` of its id). Every refusal of the rollback part alone
    /// has the detail `rollback task refused: <why>` (the shared core's
    /// contract texts, agreed with Astation, #120 7808168877), which tells
    /// the client the stop alone would be served:
    /// - **A rollback task can't be rolled back** (`forbidden`, `rollback
    ///   task refused: a rollback task can't be rolled back`), so none stays
    ///   ahead of its session's queue.
    /// - **One rollback task per task:** a request naming another rollback
    ///   id for a task that has one is `forbidden`, `rollback task refused:
    ///   the task already has a rollback task` (the store's
    ///   `rollback_task_of`).
    /// - **The same request again** (a rollback task of that id, from the
    ///   same requester, for this task, of this request's digest) is a
    ///   plain `work_interrupt`: the Esc if the turn runs and hasn't had one
    ///   in this run (`Runs`), never a second task; its answer the task's
    ///   current status, as `work_enqueue`'s retry answers. Any other
    ///   request naming that id is `request_id_reused`, nothing written.
    /// - **A task that never started** (no attempt of it reached
    ///   `executing`: queued, blocked, an attempt waiting `accepted`) gets
    ///   nothing: `not running`, as without `rollback`; no task is stored.
    /// - **A task that started** gets a rollback task, which runs next on
    ///   its session, after the stopped turn and ahead of the tasks queued
    ///   there (`schedule_work`'s order): checked first as a `work_enqueue`
    ///   of the requester ([`HostBridge::rollback_task`]; any refusal
    ///   refuses the whole request before anything is written, `rollback
    ///   task refused: <why>`), then the Esc of a turn shown running, as
    ///   above, then stored in one transaction with, while its attempt
    ///   executes, a durable interrupt intent ([`IntentReason::Stop`]): the
    ///   stop lands even when the turn isn't shown yet (its prompt just
    ///   pasted) or is being rebound after a restart, and is written again
    ///   if an Esc wrote nothing.
    /// - **While hosting is paused** it is `busy`, `rollback task refused:
    ///   hosting is paused`, once the stop's own checks passed: a stop alone
    ///   is served then, and the rollback is a new task.
    pub(super) fn work_interrupt(
        &mut self,
        a: &Sender,
        req: &hw::Request,
        task_id: &str,
        rollback: Option<&hw::Rollback>,
        wall: u64,
        cx: &mut Cx,
    ) -> Result<ResultBody, HostWorkError> {
        if !self.features.delegated {
            return crate::runtime::delegated::request(self.features, req);
        }
        // A receipt-database fault (§11.2, "Still `busy`"), also one earlier
        // in the request batch: a report it lost could make this a second
        // Esc (Task 27 re-review N2).
        if self.work.error {
            return Err("busy".into());
        }
        // A UUID v5: a host sender's selector task, the owner's alone.
        self.selector_task_named(a, task_id)?;
        let r = self
            .work
            .store
            .as_ref()
            .ok_or("busy")?
            .work(task_id)
            .map_err(crate::runtime::store_busy::store_busy("work"))?
            .ok_or("forbidden")?;
        if r.delegated.is_none() {
            return Err("forbidden".into());
        }
        // As every request about the task (PR 11): its launch project
        // registered first (ruling T20c).
        self.keep_task_project(&r);
        let plan = match self
            .interrupt_plan(a, req.host(), r, rollback, wall, cx)
            .map_err(|refused| refused.error)?
        {
            Interrupt::NotRunning(status) => return Ok(not_running(status)),
            Interrupt::Go(plan) => plan,
        };
        let answer = self.interrupt_now(&plan, cx)?;
        if let Some(record) = &plan.rollback {
            let store = self.work.store.as_ref().ok_or("busy")?;
            let stored = (|| -> anyhow::Result<()> {
                let tx = store.immediate()?;
                self.store_stop(&tx, &plan)?;
                tx.commit()?;
                Ok(())
            })();
            stored.map_err(crate::runtime::store_busy::store_busy("rollback task"))?;
            // It may have taken a native's early stop: a held one gets its
            // place on the next admission pass.
            self.work.native_held_due = true;
            self.new_task_kept(record, a);
        }
        Ok(ResultBody::Work { work: answer })
    }

    /// `work_interrupt`'s checks of `a`'s request about the delegated task
    /// `r` (its launch project already kept, `keep_task_project`), with
    /// `rollback` asked of `host` (the request's), each as
    /// [`HostBridge::work_interrupt`] makes them, before anything is
    /// written: the rule (`interrupter`'s code, `busy` while it can't be
    /// decided yet, ruling T32b), a rollback while hosting is paused (a
    /// refusal that can clear: a mailbox row waits), a rollback of a
    /// rollback task, the same request again (a plain interrupt then), one
    /// rollback task per task,
    /// the attempt now, a task that never started (answered `not running`,
    /// nothing done: [`Interrupt::NotRunning`]), and the rollback task
    /// checked as a `work_enqueue` of `a` ([`HostBridge::rollback_task`])
    /// with room for it. Shared by a channel's `work_interrupt` and a
    /// native's `interrupt` from its native mailbox (designs/offline-tasks.md
    /// §3.5), which differ only in their order: a channel's Esc goes first
    /// and its rollback task is stored after; a mailbox's rollback task is
    /// stored with the row's removal, and its Esc goes after that commits.
    pub(super) fn interrupt_plan(
        &mut self,
        a: &Sender,
        host: &HostTarget,
        r: WorkRecord,
        rollback: Option<&hw::Rollback>,
        wall: u64,
        cx: &mut Cx,
    ) -> Result<Interrupt, PlanRefused> {
        use crate::runtime::delegated::authority::Refused;
        let task_id = r.task.task_id.clone();
        let adm = r.delegated.as_ref().ok_or("forbidden")?;
        // The rule's own code, `busy` while it can't be decided yet (ruling
        // T32b); with no list serving, a fault too.
        self.delegated_caller_by(a, &r, adm, interrupter)
            .map_err(|refused| PlanRefused {
                error: refused.code().into(),
                transient: matches!(
                    refused,
                    Refused::Unchecked | Refused::ProjectPending | Refused::NoList
                ),
            })?;
        // A rollback is a new task: none while hosting is paused, when the
        // stop alone is served (its own checks above passed, so the prefix
        // tells the client so). It can clear.
        if rollback.is_some() && !self.hosting_enabled() {
            return Err(PlanRefused {
                error: rollback_refused_for("busy", hw::ROLLBACK_HOSTING_PAUSED),
                transient: true,
            });
        }
        // A rollback of a rollback task would keep it ahead of its
        // session's queue for ever.
        if rollback.is_some() && r.rollback_of.is_some() {
            return Err(rollback_refused_for("forbidden", hw::ROLLBACK_OF_A_ROLLBACK).into());
        }
        // The same request again is a plain `work_interrupt`; another
        // rollback of a task that has one is refused (one per task).
        let rollback = match rollback {
            Some(rb) => {
                let digest = rollback_digest(host, &task_id, rb);
                if self.rollback_again(a, &task_id, rb, &digest)? {
                    None
                } else {
                    let store = self.work.store.as_ref().ok_or("busy")?;
                    let existing = store
                        .rollback_task_of(&task_id)
                        .map_err(crate::runtime::store_busy::store_busy("rollback task"))?;
                    if existing.is_some() {
                        return Err(
                            rollback_refused_for("forbidden", hw::ALREADY_ROLLED_BACK).into()
                        );
                    }
                    Some((rb, digest))
                }
            }
            None => None,
        };
        let status = r.status.clone();
        let attempt = status.receipt_id.clone();
        let now = self
            .attempt_state(&task_id, &attempt, cx)
            .map_err(crate::runtime::store_busy::store_busy("attempt state"))?;
        // With `rollback`, a task that started gets its rollback task
        // (checked now, stored with its stop); one that never started gets
        // nothing.
        let planned = match rollback {
            Some((rb, digest)) => {
                if !self.task_started(&task_id, &now)? {
                    return Ok(Interrupt::NotRunning(status));
                }
                // Refused, it is the rollback's (`rollback task refused:
                // <why>`); a fault of the check (a store that can't be
                // read), or its session's project not read yet, can clear.
                let record = self
                    .rollback_task(a, &r, rb, digest, wall, cx.sessions)
                    .map_err(|e| PlanRefused {
                        transient: (e.code == "busy" && e.detail.is_none())
                            || self.project_unread(&r.task.target, cx.sessions),
                        error: rollback_refused(e),
                    })?;
                // Room for it, before anything acts.
                let room = self.work.store.as_ref().ok_or("busy")?.work_room();
                match room {
                    Ok(true) => {}
                    Ok(false) => {
                        return Err(rollback_refused(HostWorkError {
                            code: "busy",
                            detail: Some(HOST_WORK_FULL.into()),
                        })
                        .into());
                    }
                    Err(_) => {
                        self.work_fail();
                        return Err("busy".into());
                    }
                }
                // Its stop, durable, while its attempt executes (a turn
                // shown running or not, or being rebound).
                let stop = matches!(
                    now,
                    AttemptNow::Running { .. } | AttemptNow::NotShown | AttemptNow::Reconciling
                );
                Some((record, stop))
            }
            None => None,
        };
        let (rollback, stop) = match planned {
            Some((record, stop)) => (Some(record), stop),
            None => (None, false),
        };
        let sid = self
            .host
            .attempt_receipt(&attempt, &task_id)
            .map(|rc| rc.target.session_id);
        Ok(Interrupt::Go(InterruptPlan {
            task_id,
            attempt,
            status,
            now,
            sid,
            rollback,
            stop,
        }))
    }

    /// Whether `target`'s session runs at its process generation with its
    /// launch project not read yet (after a restart, its worker record not
    /// read): a task to it can't be checked now, but will be.
    pub(super) fn project_unread(
        &self,
        target: &wire::Target,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> bool {
        SessionId::parse(&target.session_id)
            .and_then(|id| sessions.get(&id))
            .is_some_and(|s| {
                s.process_gen == target.process_gen
                    && s.state == crate::runtime::broker::SessionState::Running
                    && self.projects.project_of(s.id.as_str()).is_none()
            })
    }

    /// `plan`'s Esc, when its turn runs as the session's current turn
    /// ([`HostBridge::interrupt_turn`]); else nothing: the task's status,
    /// `not running` in this answer only.
    pub(super) fn interrupt_now(
        &mut self,
        plan: &InterruptPlan,
        cx: &mut Cx,
    ) -> Result<WorkStatus, HostWorkError> {
        match (&plan.now, &plan.sid) {
            (AttemptNow::Running { turn }, Some(sid)) => self.interrupt_turn(
                &plan.task_id,
                &plan.attempt,
                turn,
                sid,
                plan.status.clone(),
                cx,
            ),
            _ => Ok(not_running_status(plan.status.clone())),
        }
    }

    /// `plan`'s durable stop intent ([`IntentReason::Stop`], when
    /// `plan.stop`: its attempt executes) and its rollback task, if any,
    /// stored in `tx` with a native's early stops kept for it taken first
    /// (`take_native_stops`): nothing without either. The one writer of a stop
    /// intent, for a rollback (#265) and a native's plain mailbox
    /// `interrupt` of a turn not shown running yet.
    pub(super) fn store_stop(
        &self,
        tx: &rusqlite::Transaction,
        plan: &InterruptPlan,
    ) -> anyhow::Result<()> {
        if !plan.stop && plan.rollback.is_none() {
            return Ok(());
        }
        let store = self
            .work
            .store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no host-work store"))?;
        if plan.stop {
            store.write_intent(tx, &plan.task_id, &plan.attempt, IntentReason::Stop)?;
        }
        if let Some(record) = &plan.rollback {
            // A native's early stops kept for the rollback task's id (a
            // `cancel` of it put before the interrupt, or the interrupt
            // retried after it): taken as any new task of theirs takes them
            // (final review I1).
            let mut record = record.clone();
            if !self.take_native_stops(tx, &mut record)? {
                anyhow::bail!("early stops kept for the rollback task can't be judged now");
            }
            store.enqueue(&record)?;
        }
        Ok(())
    }

    /// The Esc of `task_id`'s running turn `turn` (its current attempt
    /// `attempt`, on session `sid`), as [`HostBridge::work_interrupt`]
    /// writes it: the reports since the last pass first, the session
    /// host's `advance`, then the write or, when this run's record says the
    /// turn had its interrupt or one is in flight, only the revocation of
    /// another controller's lease. The answer: `status` as it stood, or
    /// with `not running` when the turn check refused; `busy` with the
    /// journal halted or a report that can't be taken in.
    fn interrupt_turn(
        &mut self,
        task_id: &str,
        attempt: &str,
        turn: &str,
        sid: &str,
        status: WorkStatus,
        cx: &mut Cx,
    ) -> Result<WorkStatus, HostWorkError> {
        // The reports that came since the last pass first (Task 27 review
        // m3): a write that wrote nothing frees the turn now, so this
        // request isn't lost as a revoke-only answer.
        if self.take_interrupt_reports().is_err() {
            self.work_fail();
            return Err("busy".into());
        }
        // Task 15 review M6: a lease past its deadline ends `expired`.
        let effects = self.host.advance(self.clock.now());
        self.exec(effects, cx);
        let done = match self.work.intents.running(attempt, turn, self.clock.now()) {
            Decision::Deliver { .. } => self.host_interrupt(sid, attempt, cx),
            _ => self.host_interrupt_revoke_lease(sid, attempt, cx),
        };
        match done {
            Interrupted::Written => {
                self.work.intents.requested(task_id, attempt, turn);
                Ok(status)
            }
            Interrupted::Revoked => Ok(status),
            Interrupted::Refused(HostInterrupt::Halted) => Err("busy".into()),
            Interrupted::Refused(_) => Ok(not_running_status(status)),
        }
    }

    /// Whether a `work_interrupt` with `rollback` `rb` of `task_id` was
    /// asked before: true when the task of that id is this request's
    /// rollback task (`rollback_of` this task, from `a`, of `digest`);
    /// false when no task has the id yet; `request_id_reused` when one has
    /// it for anything else (another request, a `work_enqueue`, another
    /// requester), as `work_enqueue` answers a reused task id.
    fn rollback_again(
        &self,
        a: &Sender,
        task_id: &str,
        rb: &hw::Rollback,
        digest: &str,
    ) -> Result<bool, HostWorkError> {
        let store = self.work.store.as_ref().ok_or("busy")?;
        let Some(old) = store
            .work(&rb.task_id)
            .map_err(crate::runtime::store_busy::store_busy("work"))?
        else {
            return Ok(false);
        };
        let ours = old.rollback_of.is_some_and(|of| of.task_id == task_id)
            && old.principal == a.name()
            && old.digest == digest;
        if ours {
            Ok(true)
        } else {
            Err("request_id_reused".into())
        }
    }

    /// Whether `task_id` started: an attempt of it reached `executing`
    /// (its row ended `started`), or its current attempt is past
    /// `accepted` now (`now`: running, shown or not, reconciled after a
    /// restart, or its receipt ended). A queued or blocked task, and one
    /// whose attempt waits `accepted`, never did.
    fn task_started(&self, task_id: &str, now: &AttemptNow) -> Result<bool, HostWorkError> {
        if matches!(
            now,
            AttemptNow::Running { .. }
                | AttemptNow::NotShown
                | AttemptNow::Reconciling
                | AttemptNow::Ended
        ) {
            return Ok(true);
        }
        Ok(self
            .work
            .store
            .as_ref()
            .ok_or("busy")?
            .attempt_started(task_id)
            .map_err(crate::runtime::store_busy::store_busy("attempts"))?)
    }

    /// The rollback task `rb` of the started task `of`, from `a` (owner
    /// decision 2026-12-15, for Astation's agreement), checked as a
    /// `work_enqueue` of `a` to that session would be
    /// ([`HostBridge::admit_new_task`], among the live `sessions`), nothing
    /// stored: to the same session and process generation, in the same
    /// workflow, through the implied route `direct` for a native member
    /// holding `control` (designs/task-results.md §2.2), else the task's own
    /// route at its current revision; its deadline the longest a
    /// `work_enqueue` may ask for from `wall` (`MAX_LIFETIME_MS`: a
    /// rollback is never cut off half done by its own deadline); no context
    /// or attachments. Its stored prompt is Atem's instruction only
    /// (`framing::rollback_line`), the task's own prompt read at dispatch
    /// (`render_task_prompt`). Its refusal is the check's own: its caller
    /// says it is the rollback's ([`rollback_refused`]).
    fn rollback_task(
        &self,
        a: &Sender,
        of: &WorkRecord,
        rb: &hw::Rollback,
        digest: String,
        wall: u64,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Result<WorkRecord, HostWorkError> {
        let route = if direct_admits(a) {
            crate::runtime::host_work::TaskRoute::Direct
        } else {
            self.work
                .config
                .task_route(&of.route_id)
                .ok_or_else(|| HostWorkError::from("forbidden"))?
        };
        let task = hw::WorkTask {
            task_id: rb.task_id.clone(),
            workflow_id: of.task.workflow_id.clone(),
            target: of.task.target.clone(),
            expires_at: wall.saturating_add(hw::MAX_LIFETIME_MS),
            prompt: atem_client::session::framing::rollback_line(&of.task.task_id, false),
            context: vec![],
            attachments: vec![],
        };
        let mut record =
            self.new_work_record(a, route.id(), route.revision(), route, digest, &task);
        record.rollback_of = Some(crate::runtime::host_work::RollbackOf {
            task_id: of.task.task_id.clone(),
        });
        self.admit_new_task(&mut record, a, sessions, wall)?;
        Ok(record)
    }

    /// Withdraws `intent`'s unstarted attempt (design I.5.7): an `accepted`
    /// one in the session host (`withdrawn by the host`); a `rejected` one
    /// ends from its receipt; one absent from the recovered journal was
    /// never admitted. The task takes the intent's state with the attempt's
    /// end (`end_attempt`: one `BEGIN IMMEDIATE` transaction, the state
    /// first). True when the intent is done: the attempt ended (here or
    /// already); false when the withdrawal found it started (the next pass
    /// interrupts it) or couldn't be recorded (the journal halted: nothing
    /// starts until the restart, which withdraws it).
    fn withdraw_for_intent(&mut self, intent: &Intent, cx: &mut Cx) -> anyhow::Result<bool> {
        let store = self.work.store.as_ref().unwrap();
        let (task, attempt) = (intent.task_id.as_str(), intent.attempt_id.as_str());
        let Some(mut r) = store.work(task)? else {
            return Ok(true);
        };
        let Some(a) = store
            .live_attempt(task)?
            .filter(|a| a.attempt_id == attempt)
        else {
            return Ok(true);
        };
        let end = match self.host.attempt_receipt(attempt, task) {
            // Absent from the recovered journal: never admitted (I.6.3).
            None => AttemptEnd::NotAdmitted,
            Some(rc) if rc.state == ReceiptState::Rejected => attempt_end(
                SessionAnswer::Receipt(rc.state, rc.detail.as_deref()),
                false,
            )
            .unwrap_or(AttemptEnd::Rejected),
            Some(_) => {
                // In the journal (`accepted`): the withdrawal finds it by
                // its id, so these values go nowhere.
                let immutable = Immutable {
                    target: r.task.target.clone(),
                    payload_digest: String::new(),
                    provenance: Provenance {
                        task_id: task.to_string(),
                        sender: r.principal.clone(),
                    },
                };
                let withdrawal = self.host.withdraw(attempt, &immutable);
                let effects = self.host.take_effects();
                self.exec(effects, cx);
                match withdrawal {
                    Withdrawal::Started | Withdrawal::Halted => return Ok(false),
                    w => attempt_end(SessionAnswer::Withdrawal(w), false)
                        .unwrap_or(AttemptEnd::Withdrawn { counted: true }),
                }
            }
        };
        self.end_attempt(&mut r, &a, end, intent.reason.withdrawn())?;
        Ok(true)
    }
}
