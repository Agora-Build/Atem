//! (`impl HostBridge`) Admission of natives' objects on the receiving host
//! (designs/offline-tasks.md §3.3 to §3.5 and §3.8; host-work-v1 §11.5,
//! "Admission of natives' objects"), with `host.native_mail` on (with
//! `host.delegated`, in the on mode). What the native mailbox committed
//! (`native_mail_store`: an opened `task`, `cancel`, `interrupt` or
//! `complete`, or a refused task's `closed` row) becomes a decision here.
//!
//! - **When.** While hosting runs, gate open or not (an inbox row holds its
//!   own sender's starts, so admission never waits for the gate): on the
//!   pass after a page's commit or a re-judging decided an object, else on
//!   host work's 100 ms cadence. Each inbox row is decided in its own
//!   `BEGIN IMMEDIATE` transaction of the host-work store, with its removal,
//!   at most 128 a pass. A row that can't be decided now (a fault, never a
//!   verdict) stays and is tried again; one still failing after
//!   [`MAX_ADMIT_FAILURES`] tries in a row and [`SETTLE_AFTER_MS`] since its
//!   first failure is settled (refused `busy`, removed, a runtime.log line),
//!   as host senders' rows are. A fault inside a reused rule is no verdict
//!   either (row 6 review, M1): a store that can't be read, a caller rule
//!   not decidable yet, a list not serving, a rollback task's session whose
//!   project isn't read yet (`PlanRefused::transient`). A held row is
//!   decided again only when something it waits on changed or every
//!   [`HELD_EVERY_MS`] (M4).
//! - **While hosting is paused** (the owner's decision of 2026-12-18; a
//!   stop always wins, ruling T27a): the stops that start nothing are
//!   decided and carried out at once, as their channel twins
//!   `work_interrupt` and `work_cancel` are served then
//!   (`stops_while_paused`): a plain
//!   `interrupt` and a `cancel` ([`served_while_paused`]; a cancel of an
//!   unstarted task by the same principle: it starts nothing), on host
//!   work's paused cadence once the store was recovered, with no
//!   receipt-database fault ([`HostBridge::admit_native_stops`]). Every
//!   other row waits in the inbox, holding only its sender's starts as
//!   inbox rows do, and is admitted once hosting resumes: a task, a
//!   refused task's `closed` row, a `complete` (`work_complete` is `busy`
//!   while paused), and a stop-and-undo (an `interrupt` with `rollback`:
//!   its rollback task is a new task; a channel's stop-and-undo gets
//!   `busy`, `rollback task refused: hosting is paused`).
//! - **A `task`**, in `work_enqueue`'s order (§3.3), on the committed
//!   device list and the delegated clock's `D`:
//!   1. **Duplicate:** a record of its `task_id` with the same principal and
//!      digest (over `host`, `route_id`, `route_revision`, `task`, as
//!      `work_enqueue` digests its request) is nothing more, whichever
//!      transport brought the first (§1.6, §3.8); another is
//!      `request_id_reused`: a refusal row and a runtime.log line, no
//!      record.
//!   2. **The sender's standing** (`native_standing` at the committed head
//!      and every head since `signed_at_head.seq`): else a refusal row, no
//!      record, before any record (security review M1).
//!   3. **The deadline** (the envelope's `expires_at`) past on `D`, not
//!      under a clock anchor: a closed record, `expired`.
//!   4. **The route:** `direct` for a native holding `control`, or a
//!      configured route consenting to it, at the revision named (the
//!      channel's own check, `task_route_admits`): else closed, `not
//!      admitted: route changed`.
//!   5. **The target:** registered at the task's `process_gen` and
//!      `running`, its project known, matching the route
//!      (`task_session_matches`): else closed, `not admitted: target session
//!      ended`; its project still being read, the row waits.
//!   6. **Capacity:** the unresolved outcomes (`unresolved_capacity`), then
//!      the store's room (`Store::work_room`): closed, with the limit's
//!      text.
//!   7. **The record:** a delegated task with `Admission::for_native` and
//!      the mailbox provenance, `queued`; its early stops in the same
//!      transaction.
//!
//!   A closed record's deadline is the envelope's (§3.4) and its texts are
//!   [`details`]'s, compared with §3.4's table. A refused task's `closed`
//!   row becomes `not admitted: <reason>` after the same dedup (by a digest
//!   of what the row holds) and the standing.
//! - **Stops** (§3.5), each the sender's own delegated task's, after its
//!   standing (else a refusal row), an `outcome_unknown` task reconciled
//!   first as the channel's ops do: a `cancel` by `work_cancel`'s delegated
//!   rule (an attempt that hasn't started gets the durable cancel mark,
//!   `WorkRecord::cancel_id`, and its withdrawal after the commit) and a
//!   `complete` by `work_complete`'s, both through the rule host senders'
//!   admission uses (`mailbox_cancel`, `mailbox_complete`); an
//!   `interrupt` by `work_interrupt`'s own checks and effects
//!   (`HostBridge::interrupt_plan`, `store_stop`, `interrupt_now`),
//!   its `rollback` included: the rollback task and its durable stop are
//!   stored with the row's removal, and the Esc of a turn shown running
//!   goes once that commits; a rollback part refused refuses the whole
//!   stop. A plain `interrupt` of a turn not shown running yet (its prompt
//!   not taken, `AttemptNow::NotShown`) gets the same durable stop intent
//!   (#265's, `IntentReason::Stop`) with the row's removal, which settles
//!   it: the intent writes one Esc when the turn shows (one per attempt
//!   and turn) and ends with the attempt if it never does (a mailbox
//!   object can't be asked again). A plain `interrupt` of a turn shown
//!   running is at most once only across a crash between the row's commit
//!   and its Esc: the Esc goes after the commit, never twice (a second Esc
//!   could read as Claude Code's rewind);
//!   the reports of earlier Escs are read before the row is decided, and
//!   while the session journal is halted one of a running turn waits,
//!   uncounted (M3). Only a restart ends a halt, and the start's
//!   reconciliation then decides the row: while it still matches the turn
//!   to its adopted worker's chat (`AttemptNow::Reconciling`) a plain
//!   `interrupt` waits too, uncounted, as an intent does (a mailbox object
//!   can't be asked again, unlike a channel request; bounded by the
//!   reconciliation's own `RECONCILE_MS`); then the Esc goes when that turn
//!   was rebound, still running (its worker adopted), and a turn that
//!   ended or an agent gone (`outcome_unknown`) gets nothing, the row
//!   gone, so it never outlives the reconciliation. A stop of another
//!   principal's task,
//!   or of a task outside the delegated lifecycle, changes nothing. A
//!   stop's answer goes nowhere: the task's state shows it.
//! - **Early stops:** a stop whose task isn't here yet is kept (`native_stops`:
//!   its kind, expiry and signed head, no plaintext, M2), bound to its
//!   sender, until its object's expiry, at most 32 per sender
//!   (a 33rd stays in the inbox, held). The task's admission takes them in
//!   its own transaction, and so does a channel `work_enqueue` of that
//!   `task_id` by the same native ([`HostBridge::store_enqueued_task`]),
//!   and the storing of a rollback task of that id on either transport
//!   (`store_stop`, [`HostBridge::take_native_stops`]; final review I1):
//!   a `cancel` still in effect (its sender's standing at the head it
//!   signed at, unexpired) cancels the task; an `interrupt` or a `complete`
//!   finds a task just admitted neither running nor awaiting its result,
//!   so it changes nothing.
use super::delegated_admit_pass::{Completion, MAX_ADMIT_FAILURES, SETTLE_AFTER_MS};
use super::delegated_interrupts::{Interrupt, InterruptPlan};
use super::*;
use crate::runtime::delegated::authority::Refused;
use crate::runtime::delegated::effects::Followup;
use crate::runtime::delegated::intents::AttemptNow;
use crate::runtime::delegated::mailbox::MailboxKind;
use crate::runtime::delegated::native_mail_store::{
    self as inbox, ClosedRow, NativeRow, RowObject, kind,
};
use crate::runtime::delegated::start::{CANCELLED_BEFORE_SUBMISSION, Event};
use crate::runtime::delegated::{DelegatedSender, MailboxProvenance, native_authority};
use atem_client::host_mail::{NativePlain, native_standing};
use atem_client::membership::Membership;
use rusqlite::Transaction;
use std::sync::atomic::AtomicU64;

/// The reason a refusal row names for a task id another record has here
/// (host-work's code: no native mailbox check gives it).
const REQUEST_ID_REUSED: &str = "request_id_reused";

/// Inbox rows decided per pass, at most (the inbox holds 128).
const ROWS_PER_PASS: usize = 128;

/// How often held rows (stops waiting for room among their sender's early
/// stops) are decided again when nothing they wait on changed (row 6
/// review, M4): a stop taken or pruned, or a task stored, decides them on
/// the next pass; this cadence catches the rest (the device list moving, an
/// expiry).
const HELD_EVERY_MS: u64 = 10_000;

static UNADMITTED: AtomicU64 = AtomicU64::new(0);

/// What admission reads a native's objects on: the committed device list
/// (what the native mailbox opened them with), the delegated clock's `D`,
/// whether a forward jump's anchor is pending (nothing is judged expired
/// then), and the host's wall clock (a rollback task's deadline is
/// `work_enqueue`'s).
struct NativeAt {
    list: Arc<Membership>,
    now_d: u64,
    anchored: bool,
    wall: u64,
}

/// What admission decided of a native inbox row, from what it read before
/// the row's transaction; written in it ([`HostBridge::native_write`]).
// A task's record or an interrupt's plan: a decision lives only while its
// row is decided.
#[allow(clippy::large_enum_variant)]
enum Decision {
    /// Nothing written or counted: it waits in the inbox (its target's
    /// project still being read).
    Waits,
    /// Removed, nothing more: a duplicate, or a stop that changes nothing.
    Nothing,
    /// Refused whole, no record: a refusal row with `reason`, and a
    /// runtime.log line saying `why`.
    Refused { reason: String, why: String },
    /// A closed record (§3.4).
    Closed(WorkRecord),
    /// The task admitted (§3.3 step 7), with its sender's authority.
    Task(WorkRecord, Sender),
    /// A stop of a task not here yet: kept as an early stop, or held.
    Early { task_id: String, kind: &'static str },
    /// A cancel of the sender's own task (its current authority checked),
    /// by `work_cancel`'s delegated rule in the row's transaction
    /// (`mailbox_cancel`, host senders' too).
    Cancel(WorkRecord),
    /// A complete of the sender's own task, by `work_complete`'s rule
    /// (`mailbox_complete`, host senders' too).
    Complete(WorkRecord, hw::ContextSnapshot),
    /// An interrupt, as `work_interrupt` carries one out, by its sender.
    Interrupt(InterruptPlan, Sender),
}

/// What follows a row's commit.
#[derive(Default)]
struct After {
    /// A cancel's withdrawal of an attempt waiting `accepted`.
    followups: Vec<Followup>,
    /// A task stored (admitted, or a rollback task) and its sender.
    kept: Option<(WorkRecord, Sender)>,
    /// An interrupt whose Esc goes now, when its turn runs.
    interrupt: Option<InterruptPlan>,
    /// A refusal's runtime.log line.
    line: Option<String>,
}

/// §3.5 step 5's answer about a task's target session.
enum Target {
    Ok,
    Ended,
    /// Running, its project still being read: the row waits.
    Reading,
}

/// The mailbox provenance of a task from `row` (§3.3 step 7).
fn provenance(row: &NativeRow) -> MailboxProvenance {
    MailboxProvenance {
        object_id: row.object_id.clone(),
        signed_seq: row.signed_seq,
    }
}

/// The digest a refused task's closed record is kept under (no `work_enqueue`
/// digest can be made of a task that failed its checks): what its row
/// holds, so the same refusal again is a duplicate, and a channel's task of
/// that id `request_id_reused`.
fn closed_digest(closed: &ClosedRow) -> anyhow::Result<String> {
    Ok(hw::digest(&serde_json::to_vec(&(
        "native-closed",
        &closed.task_id,
        &closed.workflow_id,
        closed.expires_at,
        &closed.reason,
    ))?))
}

/// The early stops native `device` kept for `record`'s task, taken in `tx`
/// (§3.5): a `cancel` still in effect (`native_standing` at the head it was
/// signed at, on `list`, and unexpired on `now_d` unless a clock anchor is
/// pending) cancels the task before it is stored; an `interrupt` or a
/// `complete` finds it neither running nor awaiting its result, so it
/// changes nothing. Each is taken either way.
fn take_early_stops(
    tx: &Transaction,
    record: &mut WorkRecord,
    device: &str,
    list: &Membership,
    now_d: Option<u64>,
    anchored: bool,
) -> anyhow::Result<()> {
    for stop in inbox::take_stops(tx, device, &record.task.task_id)? {
        let current = native_standing(list, device, stop.signed_seq).is_ok()
            && (anchored || now_d.is_none_or(|d| stop.expires_at > d));
        if current && stop.kind == kind::CANCEL && !record.status.state.terminal() {
            record.status.state = WorkState::Cancelled;
            record.status.detail = CANCELLED_BEFORE_SUBMISSION.into();
        }
    }
    Ok(())
}

/// Whether `row` is decided while hosting is paused (the owner's decision
/// of 2026-12-18; the module docs): a stop that starts nothing, a `cancel`
/// or a plain `interrupt`. A task, a `closed` row, a `complete`, a
/// stop-and-undo (`interrupt` with `rollback`) and a row whose plaintext no
/// longer reads wait for hosting to resume; so does a held stop (one
/// waiting for room among its sender's early stops: review M2).
fn served_while_paused(row: &NativeRow) -> bool {
    matches!(
        row.object,
        Some(RowObject::Plain(
            NativePlain::Cancel { .. } | NativePlain::Interrupt { rollback: None, .. }
        ))
    )
}

impl HostBridge {
    /// Each pass while hosting runs, with `host.native_mail` on (and the
    /// store this identity's, the native mailbox's tables made): every
    /// native inbox row decided (the module docs). The natives whose starts
    /// the inbox holds follow it as it now stands. Debug builds: held while
    /// a test says (`<pty faults>/hold_admission`).
    pub(super) fn admit_native(&mut self, cx: &mut Cx) {
        self.admit_native_rows(cx, false);
    }

    /// While hosting is paused (the owner's decision of 2026-12-18; the
    /// module docs), on host work's paused cadence: the native inbox's
    /// stops that start nothing decided and carried out, each as while
    /// hosting runs ([`served_while_paused`]); every other row waits. Only
    /// once the store was recovered, with no receipt-database fault, as
    /// `work_interrupt` is served then (`stops_while_paused`).
    pub(super) fn admit_native_stops(&mut self, cx: &mut Cx) {
        if self.work.error || !self.work.recovered || self.work.store.is_none() {
            return;
        }
        self.admit_native_rows(cx, true);
    }

    /// [`HostBridge::admit_native`], or while `paused` only the rows
    /// [`served_while_paused`].
    fn admit_native_rows(&mut self, cx: &mut Cx, paused: bool) {
        if !self.mailbox_runs(MailboxKind::Native) || crate::runtime::test_hooks::admission_held() {
            return;
        }
        let Some(at) = self.native_at() else {
            return;
        };
        let rows = match self.native_inbox() {
            Ok(Some(rows)) => rows,
            Ok(None) => return,
            Err(error) => {
                super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                    format!("atem runtime: natives' mail not admitted ({error:#}); tried again")
                });
                return;
            }
        };
        let mut decided = false;
        let mut failed = Vec::new();
        // Held rows only when something they wait on may have changed, or
        // at their own slower cadence (M4). While paused held rows wait
        // too, and the trigger and cadence are left for hosting's resumption
        // (review M2).
        let now = self.clock.now();
        let held_due = !paused
            && (std::mem::take(&mut self.work.native_held_due)
                || self
                    .work
                    .native_held_at
                    .is_none_or(|at| now.saturating_sub(at) >= HELD_EVERY_MS));
        if held_due {
            self.work.native_held_at = Some(now);
        }
        // The rows this pass leaves alone keep their failure counts (review
        // M2): a pause never restarts a failing row's settle bound.
        let mut skipped = std::collections::HashSet::new();
        for row in rows {
            // A receipt-database fault meanwhile pauses hosting until the
            // restart: the rest wait.
            if self.work.error {
                break;
            }
            if (row.held && !held_due) || (paused && !served_while_paused(&row)) {
                skipped.insert(row.n);
                continue;
            }
            // A row that can't be decided now stays, holding its sender's
            // starts (fail closed), through a restart too; the rows after
            // it, another native's included, are decided all the same.
            match self.admit_native_row(&row, &at, cx) {
                Ok(changed) => {
                    decided |= changed;
                    // A row taken may have freed or used an early stop's
                    // place, or stored a task a held stop names.
                    self.work.native_held_due |= changed && !row.held;
                }
                Err(error) => {
                    super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                        format!(
                            "atem runtime: native {}'s mailbox object {} not admitted ({error:#}); tried again",
                            row.device_id, row.object_id
                        )
                    });
                    failed.push((row, format!("{error:#}")));
                }
            }
        }
        // One still failing after `MAX_ADMIT_FAILURES` tries in a row and
        // `SETTLE_AFTER_MS` since its first failure on the monotonic clock
        // is settled, so it never holds its sender's starts for good; a
        // count goes once its row no longer fails.
        let mut counts = std::mem::take(&mut self.work.native_admit_failures);
        self.work
            .native_admit_failures
            .extend(counts.extract_if(|n, _| skipped.contains(n)));
        for (row, error) in failed {
            let (tries, first) = counts.remove(&row.n).unwrap_or((0, now));
            let tries = tries + 1;
            let due = tries >= MAX_ADMIT_FAILURES && now.saturating_sub(first) >= SETTLE_AFTER_MS;
            if due && self.settle_native(&row, &error, tries, &at) {
                decided = true;
            } else {
                self.work
                    .native_admit_failures
                    .insert(row.n, (tries, first));
            }
        }
        // The natives the inbox holds as it now stands, before anything of
        // this pass is dispatched (designs/offline-tasks.md §3.7).
        if decided {
            self.mail_observe_of(MailboxKind::Native);
            self.publish_native_gate();
        }
    }

    /// What admission reads on now: none without a committed list that
    /// serves or a reading of `D` (the rows wait).
    fn native_at(&self) -> Option<NativeAt> {
        let list = self.send_list()?;
        let now_d = self.start_view().now_d_ms?;
        Some(NativeAt {
            list,
            now_d,
            anchored: self
                .work
                .clock
                .as_ref()
                .is_some_and(crate::runtime::host_clock::HostClock::anchored),
            wall: host_now().wall_ms,
        })
    }

    /// The native inbox's first rows, from this identity's store once its
    /// tables are made; none before.
    fn native_inbox(&self) -> anyhow::Result<Option<Vec<NativeRow>>> {
        let Some((store, identity)) = self.mail_store_of(MailboxKind::Native) else {
            return Ok(None);
        };
        if self.work.native_mail.prepared.as_ref() != Some(&identity.host) {
            return Ok(None);
        }
        Ok(Some(inbox::inbox(&store.db, ROWS_PER_PASS)?))
    }

    /// One native inbox row decided, then written with its removal in its
    /// own transaction (a stop waiting for room stays, held), then what
    /// follows the commit: whether the inbox changed.
    fn admit_native_row(
        &mut self,
        row: &NativeRow,
        at: &NativeAt,
        cx: &mut Cx,
    ) -> anyhow::Result<bool> {
        let decision = self.native_decision(row, at, cx)?;
        if matches!(decision, Decision::Waits) {
            return Ok(false);
        }
        // A held stop that still finds no room: nothing to write (M4).
        if row.held
            && matches!(decision, Decision::Early { .. })
            && let Some(store) = self.work.store.as_ref()
            && inbox::stops_full(&store.db, &row.device_id)?
        {
            return Ok(false);
        }
        let after = {
            let store = self
                .work
                .store
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("no host-work store"))?;
            let tx = store.immediate()?;
            let Some(after) = self.native_write(&tx, store, row, decision, at)? else {
                return Ok(false);
            };
            tx.commit()?;
            after
        };
        // Debug builds: the runtime is killed here, the row's decision and
        // its removal committed, nothing that follows the commit done (a
        // stop's Esc or withdrawal, the task's bookkeeping).
        #[cfg(not(test))]
        crate::runtime::test_hooks::crash_point(
            "crash_after_native_admission_commit",
            "after a native mailbox object's admission commit, before what follows it",
        );
        self.native_after(after, cx);
        Ok(true)
    }

    /// What `row` comes to (the module docs), read before its transaction.
    fn native_decision(
        &mut self,
        row: &NativeRow,
        at: &NativeAt,
        cx: &mut Cx,
    ) -> anyhow::Result<Decision> {
        let Some(object) = row.object.clone() else {
            // Its bytes no longer read (a stricter reader than the one that
            // wrote it): refused, never a removal without a decision.
            return Ok(Decision::Refused {
                reason: atem_client::host_mail::native::reason::MALFORMED.into(),
                why: "its plaintext no longer reads".into(),
            });
        };
        match object {
            RowObject::Closed(closed) => self.closed_decision(row, at, &closed),
            RowObject::Plain(NativePlain::Task {
                host,
                route_id,
                route_revision,
                task,
            }) => self.task_decision(row, at, &host, &route_id, route_revision, task, cx),
            RowObject::Plain(plain) => self.stop_decision(row, at, &plain, cx),
        }
    }

    /// §3.3 step 2: native `row.device_id` holds `control` at the committed
    /// head and at every head since it signed (`native_standing`); its
    /// authority now, as its channel would resolve it. Else the reason.
    fn native_sender(&self, row: &NativeRow, at: &NativeAt) -> Result<Sender, &'static str> {
        native_standing(&at.list, &row.device_id, row.signed_seq)?;
        native_authority(&at.list, &row.device_id)
            .map(|a| Sender::Remote(Box::new(a)))
            .ok_or(atem_client::host_mail::native::reason::UNKNOWN_SENDER)
    }

    /// A refusal for the sender's standing (`reason`, `native_standing`'s).
    fn standing_refused(row: &NativeRow, reason: &str) -> Decision {
        Decision::Refused {
            reason: reason.into(),
            why: format!(
                "its sender doesn't hold control since the head it signed at ({reason}, seq {})",
                row.signed_seq
            ),
        }
    }

    /// A refusal for a task id another record has (§3.3 step 1).
    fn reused(task_id: &str) -> Decision {
        Decision::Refused {
            reason: REQUEST_ID_REUSED.into(),
            why: format!("task {task_id} is another request's here (request_id_reused)"),
        }
    }

    /// A `task` (§3.3, in its order).
    #[allow(clippy::too_many_arguments)]
    fn task_decision(
        &self,
        row: &NativeRow,
        at: &NativeAt,
        host: &HostTarget,
        route_id: &str,
        route_revision: u64,
        mut task: hw::WorkTask,
        cx: &mut Cx,
    ) -> anyhow::Result<Decision> {
        let store = self
            .work
            .store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no host-work store"))?;
        let principal = format!("member:{}", row.device_id);
        // `work_enqueue`'s digest of the same request (§1.6): a channel's
        // copy and this one are one task.
        let digest = hw::digest(&serde_json::to_vec(&(
            host,
            route_id,
            route_revision,
            &task,
        ))?);
        // 1. Duplicate.
        if let Some(old) = store.work(&task.task_id)? {
            return Ok(if old.principal == principal && old.digest == digest {
                Decision::Nothing
            } else {
                Self::reused(&task.task_id)
            });
        }
        // 2. The standing, before any record.
        let a = match self.native_sender(row, at) {
            Ok(a) => a,
            Err(reason) => return Ok(Self::standing_refused(row, reason)),
        };
        // The record's deadline is the envelope's (equal to the task's: a
        // task naming another is `plaintext_mismatch`).
        task.expires_at = row.expires_at;
        let route = self
            .work
            .config
            .task_route(route_id)
            .filter(|route| route.revision() == route_revision);
        let profile = route
            .map(|route| (route.profile_id().to_owned(), route.profile_revision()))
            .unwrap_or_default();
        let closed = |state: WorkState, detail: &str| -> anyhow::Result<Decision> {
            let record = self.closed_record(
                &a,
                row,
                at,
                (route_id, route_revision, profile.clone()),
                digest.clone(),
                task.clone(),
                state,
                detail,
            )?;
            Ok(Decision::Closed(record))
        };
        // 3. The deadline on `D` (not judged under a clock anchor).
        if row.expires_at <= at.now_d && !at.anchored {
            return closed(WorkState::Expired, details::EXPIRED_BEFORE_TAKEN);
        }
        // 4. The route: `direct`, or a configured route naming the native,
        // at the revision named.
        let Some(route) = route.filter(|route| task_route_admits(*route, &a)) else {
            return closed(WorkState::Failed, details::NOT_ADMITTED_ROUTE_CHANGED);
        };
        // 5. The target.
        match self.native_target(&task, route, cx.sessions) {
            Target::Ok => {}
            Target::Reading => return Ok(Decision::Waits),
            Target::Ended => {
                return closed(WorkState::Failed, details::NOT_ADMITTED_TARGET_ENDED);
            }
        }
        // 6. Capacity: the unresolved outcomes, then the other limits.
        if let Err(refused) = self.unresolved_capacity(&a) {
            if refused.detail.as_deref() == Some(details::TOO_MANY_UNRESOLVED_OUTCOMES) {
                return closed(WorkState::Failed, details::NOT_ADMITTED_UNRESOLVED);
            }
            anyhow::bail!("the unresolved outcomes couldn't be counted");
        }
        if !store.work_room()? {
            return closed(WorkState::Failed, details::NOT_ADMITTED_AT_CAPACITY);
        }
        // 7. The record: a delegated task, its admission and provenance.
        let mut record = self.new_work_record(&a, route_id, route_revision, route, digest, &task);
        record.delegated = Some(
            Admission::for_native(
                &at.list,
                &row.device_id,
                route_id,
                route_revision,
                provenance(row),
            )
            .ok_or_else(|| anyhow::anyhow!("no native member {}", row.device_id))?,
        );
        Ok(Decision::Task(record, a))
    }

    /// A refused task's `closed` row (§3.4): after its dedup and the
    /// sender's standing, its closed record, `not admitted: <reason>`.
    fn closed_decision(
        &self,
        row: &NativeRow,
        at: &NativeAt,
        closed: &ClosedRow,
    ) -> anyhow::Result<Decision> {
        let store = self
            .work
            .store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no host-work store"))?;
        let principal = format!("member:{}", row.device_id);
        let digest = closed_digest(closed)?;
        if let Some(old) = store.work(&closed.task_id)? {
            return Ok(if old.principal == principal && old.digest == digest {
                Decision::Nothing
            } else {
                Self::reused(&closed.task_id)
            });
        }
        let a = match self.native_sender(row, at) {
            Ok(a) => a,
            Err(reason) => return Ok(Self::standing_refused(row, reason)),
        };
        // Only the ids and the envelope's deadline: nothing else of a task
        // that failed its checks is kept.
        let host = self.work_host();
        let task = hw::WorkTask {
            task_id: closed.task_id.clone(),
            workflow_id: closed.workflow_id.clone(),
            target: wire::Target {
                account_id: host.account_id,
                atem_device_id: host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
                session_id: String::new(),
                process_gen: String::new(),
            },
            expires_at: closed.expires_at,
            prompt: String::new(),
            context: Vec::new(),
            attachments: Vec::new(),
        };
        let record = self.closed_record(
            &a,
            row,
            at,
            ("", 0, (String::new(), 0)),
            digest,
            task,
            WorkState::Failed,
            &details::not_admitted(&closed.reason),
        )?;
        Ok(Decision::Closed(record))
    }

    /// A closed record (§3.4) of `a`'s task `task` (its deadline the
    /// envelope's), through `route` (`(route id, revision, (profile id,
    /// revision))`, as named; no profile when the route doesn't admit it),
    /// settled `state` with `detail`, delegated with its admission and
    /// provenance, so its sender's `work_query` finds it.
    #[allow(clippy::too_many_arguments)]
    fn closed_record(
        &self,
        a: &Sender,
        row: &NativeRow,
        at: &NativeAt,
        route: (&str, u64, (String, u64)),
        digest: String,
        task: hw::WorkTask,
        state: WorkState,
        detail: &str,
    ) -> anyhow::Result<WorkRecord> {
        let (route_id, route_revision, (profile_id, profile_revision)) = route;
        let admission = Admission::for_native(
            &at.list,
            &row.device_id,
            route_id,
            route_revision,
            provenance(row),
        )
        .ok_or_else(|| anyhow::anyhow!("no native member {}", row.device_id))?;
        Ok(WorkRecord {
            principal: a.name(),
            attachment_owner: attachment_owner(a),
            control_gen: self.host.control_gen(&a.name()),
            route_id: route_id.to_owned(),
            route_revision,
            profile_id,
            profile_revision,
            project: self.session_task_project(&task.target.session_id),
            digest,
            status: WorkStatus {
                task_id: task.task_id.clone(),
                receipt_id: uuid::Uuid::new_v4().to_string(),
                state,
                detail: detail.to_owned(),
                result: None,
                resolved: None,
            },
            task,
            turn_id: None,
            user_message_id: None,
            authorization_expires_at: None,
            message: None,
            delegated: Some(admission),
            deadline_passed: false,
            cancel_id: None,
            list_stop: None,
            rollback_of: None,
        })
    }

    /// §3.3 step 5: `task`'s target session, for `route`, among `sessions`.
    fn native_target(
        &self,
        task: &hw::WorkTask,
        route: crate::runtime::host_work::TaskRoute<'_>,
        sessions: &BTreeMap<SessionId, BrokerSession>,
    ) -> Target {
        let Some(session) = SessionId::parse(&task.target.session_id)
            .and_then(|id| sessions.get(&id))
            .filter(|_| self.work_host().contains(&task.target))
        else {
            return Target::Ended;
        };
        if session.process_gen != task.target.process_gen
            || session.state != crate::runtime::broker::SessionState::Running
        {
            return Target::Ended;
        }
        if self.projects.project_of(session.id.as_str()).is_none() {
            return Target::Reading;
        }
        if self.task_session_matches(session, route) {
            Target::Ok
        } else {
            Target::Ended
        }
    }

    /// A `cancel`, `interrupt` or `complete` (§3.5): its sender's standing
    /// first; then its own task's rule, an early stop when the task isn't
    /// here yet, nothing for another's.
    fn stop_decision(
        &mut self,
        row: &NativeRow,
        at: &NativeAt,
        plain: &NativePlain,
        cx: &mut Cx,
    ) -> anyhow::Result<Decision> {
        let a = match self.native_sender(row, at) {
            Ok(a) => a,
            Err(reason) => return Ok(Self::standing_refused(row, reason)),
        };
        let task_id = plain.task_id().to_owned();
        let store = self
            .work
            .store
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("no host-work store"))?;
        let Some(task) = store.work(&task_id)? else {
            // Its task isn't here yet: kept until its expiry (dropped once
            // expired, not under a clock anchor).
            if row.expires_at <= at.now_d && !at.anchored {
                return Ok(Decision::Nothing);
            }
            let kind = match plain {
                NativePlain::Cancel { .. } => kind::CANCEL,
                NativePlain::Interrupt { .. } => kind::INTERRUPT,
                NativePlain::Complete { .. } => kind::COMPLETE,
                NativePlain::Task { .. } => unreachable!("a task is no stop"),
            };
            return Ok(Decision::Early { task_id, kind });
        };
        // Another principal's task, or one outside the delegated lifecycle
        // (a v1 task): nothing.
        let Some(adm) = task
            .delegated
            .clone()
            .filter(|_| task.principal == a.name())
        else {
            return Ok(Decision::Nothing);
        };
        Ok(match plain {
            NativePlain::Cancel { .. } | NativePlain::Complete { .. } => {
                // Its sender with current authority (design I.4.5): a rule
                // that can't be decided now, or a list that doesn't serve,
                // is a fault, tried again; no other verdict reaches the task
                // (M1).
                match self.delegated_caller(&a, &task, &adm) {
                    Ok(Caller::Sender) => {}
                    Err(Refused::Unchecked | Refused::ProjectPending | Refused::NoList) => {
                        anyhow::bail!("its sender's authority can't be decided now")
                    }
                    Ok(Caller::Owner) | Err(_) => return Ok(Decision::Nothing),
                }
                match plain {
                    NativePlain::Complete { result, .. } => {
                        Decision::Complete(task, result.clone())
                    }
                    _ => Decision::Cancel(task),
                }
            }
            // `work_interrupt`'s own checks, its rollback's included.
            NativePlain::Interrupt { rollback, .. } => {
                // The reports of earlier Escs first, as its Esc takes them:
                // a store fault is found now, never after the row's commit
                // (M3).
                if self.take_interrupt_reports().is_err() {
                    self.work_fail();
                    anyhow::bail!("the interrupt reports can't be read");
                }
                self.keep_task_project(&task);
                // Its rollback task's session's project not read yet (after a
                // restart): it can't be checked now but will be, so the row
                // waits, uncounted, as a task's does at step 5, never
                // settled for it before the stop's own expiry; settled, it
                // would lose the stop's Esc too (final review M3).
                if rollback.is_some()
                    && self.project_unread(&task.task.target, cx.sessions)
                    && (at.anchored || row.expires_at > at.now_d)
                {
                    return Ok(Decision::Waits);
                }
                let host = self.work_host();
                match self.interrupt_plan(&a, &host, task, rollback.as_ref(), at.wall, cx) {
                    Ok(Interrupt::NotRunning(_)) => Decision::Nothing,
                    // A plain interrupt of a turn that runs, while the
                    // session journal is halted: its Esc can't go and
                    // nothing durable would carry it, so it waits
                    // (uncounted: a halt ends only with a restart, which
                    // decides it as any row, the Esc only if the turn was
                    // rebound and still runs; M3). With `rollback`, the stop
                    // intent carries it.
                    Ok(Interrupt::Go(plan))
                        if plan.rollback.is_none()
                            && matches!(plan.now, AttemptNow::Running { .. })
                            && self.host.journal_halted() =>
                    {
                        Decision::Waits
                    }
                    // A plain interrupt of a turn the start's reconciliation
                    // hasn't matched to its adopted worker's chat yet: it may
                    // still run, and nothing durable would carry the Esc, so
                    // it waits (uncounted), as an intent does
                    // (`intents::pass`); the reconciliation ends within
                    // `RECONCILE_MS`. A mailbox object, unlike a channel
                    // request, can't be asked again (row 8 review, I1).
                    Ok(Interrupt::Go(plan))
                        if plan.rollback.is_none()
                            && matches!(plan.now, AttemptNow::Reconciling) =>
                    {
                        Decision::Waits
                    }
                    Ok(Interrupt::Go(mut plan)) => {
                        if let Some(adm) = plan
                            .rollback
                            .as_mut()
                            .and_then(|record| record.delegated.as_mut())
                        {
                            adm.mailbox = Some(provenance(row));
                        }
                        // A plain interrupt of a turn not shown running yet
                        // (its prompt not taken): the durable stop intent,
                        // #265's, written with the row's removal, delivers
                        // its Esc once the turn shows and ends with the
                        // attempt if it never does; the row settles now (a
                        // mailbox object can't be asked again; the
                        // coordinator's ruling on row 8).
                        if plan.rollback.is_none() && matches!(plan.now, AttemptNow::NotShown) {
                            plan.stop = true;
                        }
                        Decision::Interrupt(plan, a)
                    }
                    // Not decidable now (a store fault, the rule or the list
                    // not decidable yet, the rollback's session's project
                    // not read yet): tried again (M1).
                    Err(refused) if refused.transient => anyhow::bail!(
                        "the interrupt can't be decided now ({})",
                        refused.error.code
                    ),
                    // Refused whole: its rule, or its rollback part.
                    Err(refused) => {
                        let error = refused.error;
                        Decision::Refused {
                            reason: error.code.into(),
                            why: match &error.detail {
                                Some(detail) => format!("{} ({detail})", error.code),
                                None => error.code.into(),
                            },
                        }
                    }
                }
            }
            NativePlain::Task { .. } => unreachable!("a task is no stop"),
        })
    }

    /// `decision`'s writes in `tx`, with the row's removal (a stop waiting
    /// for room is held instead): what follows the commit; none when
    /// nothing changed (a held stop still waiting).
    fn native_write(
        &self,
        tx: &Transaction,
        store: &Store,
        row: &NativeRow,
        decision: Decision,
        at: &NativeAt,
    ) -> anyhow::Result<Option<After>> {
        let mut after = After::default();
        match decision {
            Decision::Waits => return Ok(None),
            Decision::Nothing => {}
            Decision::Refused { reason, why } => {
                inbox::refuse_row(tx, row, &reason, at.now_d)?;
                after.line = Some(format!(
                    "atem runtime: native {}'s mailbox object {} refused: {why}",
                    row.device_id, row.object_id
                ));
            }
            Decision::Closed(record) => store.insert_closed(&record)?,
            Decision::Task(mut record, a) => {
                take_early_stops(
                    tx,
                    &mut record,
                    &row.device_id,
                    &at.list,
                    Some(at.now_d),
                    at.anchored,
                )?;
                store.enqueue(&record)?;
                after.kept = Some((record, a));
            }
            Decision::Early { task_id, kind } => {
                if !inbox::keep_stop(tx, row, &task_id, kind)? {
                    // A 33rd: it stays in the inbox, held.
                    if row.held {
                        return Ok(None);
                    }
                    inbox::hold_row(tx, row.n)?;
                    return Ok(Some(after));
                }
            }
            Decision::Cancel(mut task) => {
                // Not reached (an attempt that started, a task past
                // `queued` and `blocked`): nothing.
                self.mailbox_cancel(store, &mut task, &row.object_id, &mut after.followups)?;
            }
            Decision::Complete(mut task, result) => {
                if self.mailbox_complete(store, &mut task, &result)? == Completion::Reused {
                    inbox::refuse_row(tx, row, REQUEST_ID_REUSED, at.now_d)?;
                    after.line = Some(format!(
                        "atem runtime: native {}'s mailbox object {} refused: task {} completed with another result (request_id_reused)",
                        row.device_id, row.object_id, task.task.task_id
                    ));
                }
            }
            Decision::Interrupt(plan, a) => {
                self.store_stop(tx, &plan)?;
                if let Some(record) = &plan.rollback {
                    after.kept = Some((record.clone(), a));
                }
                after.interrupt = Some(plan);
            }
        }
        inbox::take_row(tx, row.n)?;
        Ok(Some(after))
    }

    /// What follows a row's commit: a cancel's withdrawal (the start view
    /// told first), an interrupt's Esc, a stored task's sender kept, a
    /// refusal's line.
    fn native_after(&mut self, after: After, cx: &mut Cx) {
        for followup in &after.followups {
            if let Followup::Withdraw {
                attempt_id,
                then: Event::Cancelled,
                ..
            } = followup
            {
                self.start_view().cancel(attempt_id);
            }
        }
        if !after.followups.is_empty() {
            self.work.followups.extend(after.followups);
            self.effects_pass(cx);
        }
        if let Some(plan) = &after.interrupt
            && let Err(error) = self.interrupt_now(plan, cx)
        {
            super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                format!(
                    "atem runtime: a native's interrupt of task {} wrote no Esc ({})",
                    plan.task_id, error.code
                )
            });
        }
        if let Some((record, a)) = &after.kept {
            self.new_task_kept(record, a);
        }
        // One line each (§3.3 step 1): each an object a native member's key
        // signed, their number bounded by the native mailbox and the
        // Station's quotas.
        if let Some(line) = after.line {
            eprintln!("{line}");
        }
    }

    /// A row that failed `tries` times settled (as host senders' are):
    /// refused `busy` (a refusal row), removed, one runtime.log line.
    /// Whether it was.
    fn settle_native(&self, row: &NativeRow, error: &str, tries: u32, at: &NativeAt) -> bool {
        let Some(store) = self.work.store.as_ref() else {
            return false;
        };
        let settled = (|| -> anyhow::Result<()> {
            let tx = store.immediate()?;
            inbox::refuse_row(&tx, row, "busy", at.now_d)?;
            inbox::take_row(&tx, row.n)?;
            tx.commit()?;
            Ok(())
        })();
        match &settled {
            Ok(()) => eprintln!(
                "atem runtime: native {}'s mailbox object {} couldn't be admitted after {tries} tries ({error}); refused busy",
                row.device_id, row.object_id
            ),
            Err(error) => super::delegated_mail_pass::log_limited(&UNADMITTED, || {
                format!("atem runtime: a native's mailbox object not settled ({error:#})")
            }),
        }
        settled.is_ok()
    }

    /// The early stops a native's mailbox kept for its new delegated task
    /// `record`, taken in `tx` before the task is stored
    /// (designs/offline-tasks.md §3.5; §6.2: early stops make a stop placed
    /// before its task still apply): a `cancel` still in effect (its
    /// sender's standing at the head it was signed at, unexpired) cancels
    /// it (`cancelled before submission`); an `interrupt` or a `complete`
    /// finds a task just stored neither running nor awaiting its result, so
    /// it changes nothing. For every new task a native's own may be: a
    /// channel `work_enqueue` ([`HostBridge::store_enqueued_task`]) and a
    /// rollback task an `interrupt` with `rollback` queues, on either
    /// transport (`store_stop`; final review I1). A task's admission from
    /// the mailbox takes them itself (`native_write`). Nothing for another
    /// task, or while the native mailbox doesn't run. `false` when stops
    /// are kept but there is no committed list to judge them: nothing
    /// taken, the caller stores nothing now.
    pub(super) fn take_native_stops(
        &self,
        tx: &Transaction,
        record: &mut WorkRecord,
    ) -> anyhow::Result<bool> {
        let Some(DelegatedSender::Native { device_id }) =
            record.delegated.as_ref().map(|adm| &adm.sender)
        else {
            return Ok(true);
        };
        let device = device_id.clone();
        if !self.mailbox_runs(MailboxKind::Native) || !inbox::stops_made(tx)? {
            return Ok(true);
        }
        let Some(list) = self.send_list() else {
            let kept: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM native_stops WHERE device_id=?1 AND task_id=?2)",
                [&device, &record.task.task_id],
                |r| r.get(0),
            )?;
            return Ok(!kept);
        };
        let now_d = self.start_view().now_d_ms;
        let anchored = self
            .work
            .clock
            .as_ref()
            .is_some_and(crate::runtime::host_clock::HostClock::anchored);
        take_early_stops(tx, record, &device, &list, now_d, anchored)?;
        Ok(true)
    }

    /// A channel `work_enqueue`'s new task `record` of `a` stored, its
    /// checks passed ([`HostBridge::store_new_task`]'s), with, for a
    /// native's delegated task while the native mailbox runs, the early
    /// stops that native's mailbox kept for it taken first in the same
    /// transaction ([`HostBridge::take_native_stops`]; Atem's reading,
    /// agreed with Astation, #120 7689760742, item 7). `busy` when such
    /// stops are kept but the committed list can't be read to judge them.
    pub(super) fn store_enqueued_task(
        &mut self,
        record: &mut WorkRecord,
        a: &Sender,
    ) -> Result<(), HostWorkError> {
        let native = matches!(
            record.delegated.as_ref().map(|adm| &adm.sender),
            Some(DelegatedSender::Native { .. })
        );
        if !native || !self.mailbox_runs(MailboxKind::Native) {
            return self.store_new_task(record, a);
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        let stored = (|| -> anyhow::Result<bool> {
            let tx = store.immediate()?;
            if !self.take_native_stops(&tx, record)? {
                return Ok(false);
            }
            store.enqueue(record)?;
            tx.commit()?;
            Ok(true)
        })();
        if !stored.map_err(crate::runtime::store_busy::store_busy("enqueue"))? {
            return Err("busy".into());
        }
        // A task a held stop may name, and places its stops freed.
        self.work.native_held_due = true;
        self.new_task_kept(record, a);
        Ok(())
    }
}
