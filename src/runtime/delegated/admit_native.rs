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
//!   refusal) stays and is tried again; one still failing after
//!   [`MAX_ADMIT_FAILURES`] tries in a row and [`SETTLE_AFTER_MS`] since its
//!   first failure is settled (refused `busy`, removed, a runtime.log line),
//!   as host senders' rows are. While hosting is paused the rows wait.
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
//!   standing (else a refusal row): a `cancel` by `work_cancel`'s delegated
//!   rule (an attempt that hasn't started gets the durable cancel mark,
//!   `WorkRecord::cancel_id`, and its withdrawal after the commit, as a
//!   host sender's cancel does); a `complete` by `work_complete`'s; an
//!   `interrupt` by `work_interrupt`'s own checks and effects
//!   (`HostBridge::interrupt_plan`, `store_rollback`, `interrupt_now`),
//!   its `rollback` included: the rollback task and its durable stop are
//!   stored with the row's removal, and the Esc of a turn shown running
//!   goes once that commits; a rollback part refused refuses the whole
//!   stop. A stop of another principal's task, or of a task outside the
//!   delegated lifecycle, changes nothing. A stop's answer goes nowhere:
//!   the task's state shows it.
//! - **Early stops:** a stop whose task isn't here yet is kept (`native_stops`),
//!   bound to its sender, until its object's expiry, at most 32 per sender
//!   (a 33rd stays in the inbox, held). The task's admission takes them in
//!   its own transaction, and so does a channel `work_enqueue` of that
//!   `task_id` by the same native ([`HostBridge::store_enqueued_task`]):
//!   a `cancel` still in effect (its sender's standing at the head it
//!   signed at, unexpired) cancels the task; an `interrupt` or a `complete`
//!   finds a task just admitted neither running nor awaiting its result,
//!   so it changes nothing.
use super::delegated_admit_pass::{MAX_ADMIT_FAILURES, SETTLE_AFTER_MS};
use super::delegated_interrupts::{Interrupt, InterruptPlan};
use super::*;
use crate::runtime::delegated::effects::Followup;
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
    Early {
        task_id: String,
        kind: &'static str,
        plain: Vec<u8>,
    },
    /// A cancel of the sender's queued or blocked task, no attempt live.
    Cancel(WorkRecord),
    /// A cancel of the sender's task whose live attempt hasn't started: the
    /// durable mark, then its withdrawal after the commit.
    CancelMark(WorkRecord, String),
    /// A complete of the sender's task awaiting its result.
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

impl HostBridge {
    /// Each pass while hosting runs, with `host.native_mail` on (and the
    /// store this identity's, the native mailbox's tables made): every
    /// native inbox row decided (the module docs). The natives whose starts
    /// the inbox holds follow it as it now stands. Debug builds: held while
    /// a test says (`<pty faults>/hold_admission`).
    pub(super) fn admit_native(&mut self, cx: &mut Cx) {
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
        for row in rows {
            // A receipt-database fault meanwhile pauses hosting until the
            // restart: the rest wait.
            if self.work.error {
                break;
            }
            // A row that can't be decided now stays, holding its sender's
            // starts (fail closed), through a restart too; the rows after
            // it, another native's included, are decided all the same.
            match self.admit_native_row(&row, &at, cx) {
                Ok(changed) => decided |= changed,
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
        let now = self.clock.now();
        let mut counts = std::mem::take(&mut self.work.native_admit_failures);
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
        if decided {
            self.mail_observe_of(MailboxKind::Native);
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
            return Ok(Decision::Early {
                task_id,
                kind,
                plain: plain.to_bytes()?.to_vec(),
            });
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
        let sender = self.delegated_caller(&a, &task, &adm) == Ok(Caller::Sender);
        Ok(match plain {
            NativePlain::Cancel { .. } if !sender => Decision::Nothing,
            // `work_cancel`'s delegated rule, the cancel durable first when
            // an attempt is live (as a host sender's, review N1).
            NativePlain::Cancel { .. } => match store.live_attempt(&task_id)? {
                Some(attempt) if !self.attempt_started(&attempt.attempt_id, &task_id) => {
                    Decision::CancelMark(task, attempt.attempt_id)
                }
                Some(_) => Decision::Nothing,
                None if matches!(task.status.state, WorkState::Queued | WorkState::Blocked) => {
                    Decision::Cancel(task)
                }
                None => Decision::Nothing,
            },
            NativePlain::Complete { .. } if !sender => Decision::Nothing,
            // `work_complete`'s rule.
            NativePlain::Complete { result, .. } => match task.status.state {
                WorkState::AwaitingResult => Decision::Complete(task, result.clone()),
                WorkState::Completed if task.status.result.as_ref() != Some(result) => {
                    Self::reused(&task_id)
                }
                _ => Decision::Nothing,
            },
            // `work_interrupt`'s own checks, its rollback's included.
            NativePlain::Interrupt { rollback, .. } => {
                self.keep_task_project(&task);
                let host = self.work_host();
                match self.interrupt_plan(&a, &host, task, rollback.as_ref(), at.wall, cx) {
                    Ok(Interrupt::NotRunning(_)) => Decision::Nothing,
                    Ok(Interrupt::Go(mut plan)) => {
                        if let Some(adm) = plan
                            .rollback
                            .as_mut()
                            .and_then(|(record, _)| record.delegated.as_mut())
                        {
                            adm.mailbox = Some(provenance(row));
                        }
                        Decision::Interrupt(plan, a)
                    }
                    // Not decidable now (the store, a halted journal):
                    // tried again.
                    Err(refused) if refused.code == "busy" && refused.detail.is_none() => {
                        anyhow::bail!("the interrupt can't be decided now (busy)")
                    }
                    // Refused whole: its rule, or its rollback part.
                    Err(refused) => Decision::Refused {
                        reason: refused.code.into(),
                        why: match &refused.detail {
                            Some(detail) => format!("{} ({detail})", refused.code),
                            None => refused.code.into(),
                        },
                    },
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
            Decision::Early {
                task_id,
                kind,
                plain,
            } => {
                if !inbox::keep_stop(tx, row, &task_id, kind, &plain)? {
                    // A 33rd: it stays in the inbox, held.
                    if row.held {
                        return Ok(None);
                    }
                    inbox::hold_row(tx, row.n)?;
                    return Ok(Some(after));
                }
            }
            Decision::Cancel(mut task) => {
                task.status.state = WorkState::Cancelled;
                task.status.detail = CANCELLED_BEFORE_SUBMISSION.into();
                store.save_work(&task)?;
            }
            Decision::CancelMark(mut task, attempt_id) => {
                // The start check refuses the attempt from now on, so its
                // withdrawal, whoever makes it (the followup, the dispatch,
                // the start's recovery), settles the task `cancelled`.
                task.cancel_id = Some(row.object_id.clone());
                store.save_work(&task)?;
                after.followups.push(Followup::Withdraw {
                    task_id: task.task.task_id.clone(),
                    attempt_id,
                    then: Event::Cancelled,
                });
            }
            Decision::Complete(mut task, result) => {
                task.status.state = WorkState::Completed;
                task.status.result = Some(result);
                task.status.detail = crate::runtime::host_work::RESULT_PUBLISHED.into();
                store.save_work(&task)?;
            }
            Decision::Interrupt(plan, a) => {
                self.store_rollback(tx, &plan)?;
                if let Some((record, _)) = &plan.rollback {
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

    /// A channel `work_enqueue`'s new task `record` of `a` stored, its
    /// checks passed ([`HostBridge::store_new_task`]'s), with, for a
    /// native's delegated task while the native mailbox runs, the early
    /// stops that native's mailbox kept for it taken first in the same
    /// transaction (designs/offline-tasks.md §3.5; Atem's reading, agreed
    /// with Astation, #120 7689760742, item 7): a `cancel` still in effect
    /// cancels it (`cancelled before submission`), the others change
    /// nothing. `busy` when such stops are kept but the committed list
    /// can't be read to judge them.
    pub(super) fn store_enqueued_task(
        &mut self,
        record: &mut WorkRecord,
        a: &Sender,
    ) -> Result<(), HostWorkError> {
        let device = match record.delegated.as_ref().map(|adm| &adm.sender) {
            Some(DelegatedSender::Native { device_id }) => Some(device_id.clone()),
            _ => None,
        };
        let Some(device) = device.filter(|_| self.mailbox_runs(MailboxKind::Native)) else {
            return self.store_new_task(record, a);
        };
        let list = self.send_list();
        let now_d = self.start_view().now_d_ms;
        let anchored = self
            .work
            .clock
            .as_ref()
            .is_some_and(crate::runtime::host_clock::HostClock::anchored);
        let store = self.work.store.as_ref().ok_or("busy")?;
        let made = inbox::stops_made(&store.db)
            .map_err(crate::runtime::store_busy::store_busy("native stops"))?;
        if !made {
            return self.store_new_task(record, a);
        }
        let stored = (|| -> anyhow::Result<Result<(), HostWorkError>> {
            let tx = store.immediate()?;
            let Some(list) = list.as_deref() else {
                // Stops kept, none judged: nothing stored now.
                let kept: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM native_stops WHERE device_id=?1 AND task_id=?2)",
                    [&device, &record.task.task_id],
                    |r| r.get(0),
                )?;
                if kept {
                    return Ok(Err("busy".into()));
                }
                store.enqueue(record)?;
                tx.commit()?;
                return Ok(Ok(()));
            };
            take_early_stops(&tx, record, &device, list, now_d, anchored)?;
            store.enqueue(record)?;
            tx.commit()?;
            Ok(Ok(()))
        })();
        stored.map_err(crate::runtime::store_busy::store_busy("enqueue"))??;
        self.new_task_kept(record, a);
        Ok(())
    }
}
