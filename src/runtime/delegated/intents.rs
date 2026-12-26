//! Interrupt intents (design I.5.7, I.4.4; session-v1 R9.14 item 5;
//! host-work-v1 §11.6): the host's durable commitment to stop a task's
//! attempt, kept in `host-work.sqlite` (`intents`) before anything acts on
//! it.
//!
//! - **Made by** what ends a task ([`Store::stop_task`]: a cancel, its
//!   expiry, a control record's interrupt, a device-list entry), whose
//!   reason the task's record holds ([`WorkRecord::ending`]); by a
//!   `work_interrupt` with `rollback` of an executing attempt, with the
//!   rollback task in one transaction, so the stop lands even while the turn
//!   isn't shown yet, or is being rebound after a restart; and by a native's
//!   plain mailbox `interrupt` of a turn not shown running yet, with its
//!   inbox row's removal. Written in a `BEGIN IMMEDIATE` transaction
//!   (`Store::immediate`, or the feed store's `FeedTx`) and committed before
//!   it is carried out; one per attempt.
//! - **Carried out each pass until done** ([`decide`]: a decision only,
//!   which the bridge carries out through its own entries, so the chat's
//!   half of the turn check is never skipped; Task 15's ruling T15c):
//!   - an attempt not yet `executing` is withdrawn, and the task ends:
//!     [`Decision::Withdraw`];
//!   - an `executing` attempt whose turn the session's chat shows running is
//!     interrupted with host authority, once per turn in a run
//!     ([`Decision::Deliver`]); while the intent is pending only the lease
//!     revocation repeats ([`Decision::RevokeOnly`]), so a native takeover
//!     can't defeat it;
//!   - a write that wrote nothing (`consumed`, `dropped`, `no_effect`) is
//!     written again on the next pass; an error after queueing counts as
//!     delivered (no blind second Esc) and is written again only if the
//!     turn is still the current one [`REWRITE_AFTER_ERROR_MS`] later;
//!   - an `executing` attempt not shown running (its prompt not taken yet,
//!     no turn state), or still waiting for the start's reconciliation
//!     (R9.14 item 6), keeps the intent pending ([`Decision::Wait`]): a
//!     turn that starts a moment later can't be missed, and a refusal is
//!     never read as "the turn ended";
//!   - done ([`Decision::Done`]) once the attempt's turn ended (its receipt
//!     `completed` or `outcome_unknown`: interrupted, ended, or, after a
//!     restart, not provably current) or its attempt ended without
//!     starting. The task's status then follows from its receipt.
//! - **Across a restart** a pending intent is carried out again (design
//!   I.6.2 step 3): what this run delivered is kept in memory only
//!   ([`Runs`]), so a turn still current after the start's reconciliation
//!   gets the interrupt once more.
//! - **One Esc per (attempt, turn), from host-work's own sources**
//!   (`work_interrupt` and the intents; ruling T27a): `work_interrupt`
//!   (host-work-v1 §11.2), a one-shot request with no intent of its own,
//!   shares [`Runs`] with the intents. Every interrupt written to an
//!   attempt's turn is recorded, so a later request or intent in that turn
//!   writes nothing. An Esc host-work didn't write isn't counted: a principal
//!   holding `control` (a takeover, then its own session-v1 `interrupt`) or
//!   the person at the terminal can still send its own, as the session host
//!   allows today.
use crate::runtime::delegated::effects::Followup;
use crate::runtime::host_bridge::InterruptReport;
use crate::runtime::host_work::{Store, WorkRecord};
use anyhow::Result;
use atem_client::session::items::{Kind, Reason};
use rusqlite::{Transaction, params};
use std::collections::HashMap;

/// An error after queueing counts as delivered; the interrupt is written
/// again only if the turn is still the session's current one this long
/// after (session-v1 R9.14 item 5, §6's bound for an interrupt).
pub const REWRITE_AFTER_ERROR_MS: u64 = 10_000;

/// A pending intent: the attempt it stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Intent {
    pub task_id: String,
    pub attempt_id: String,
}

impl Store {
    /// Ends `r` for the Cancelled `reason`, in `tx` (the store's own `BEGIN
    /// IMMEDIATE` transaction). A task that waits, and one Paused with its
    /// turn over, is Cancelled at once. With a live attempt or its turn
    /// running it is Cancelled once that has stopped: its record keeps the
    /// reason (`WorkRecord::ending`, the first one), the attempt gets an
    /// intent, and what must wait for the commit is returned. A message is
    /// stopped on each of its agents (`message_agents`), whose attempts get no
    /// intent: one that hasn't started is withdrawn (the start check refuses
    /// it from here on), and a turn that took the message goes on. A finished
    /// item is left as it is.
    pub fn stop_task(
        &self,
        tx: &Transaction,
        r: &mut WorkRecord,
        reason: Reason,
    ) -> Result<Vec<Followup>> {
        if r.state.finished() {
            return Ok(vec![]);
        }
        if r.state.kind == Kind::Message && r.message.is_none() {
            return self.stop_message(tx, r, reason);
        }
        let attempt = match self.live_attempt(&r.task.task_id)? {
            Some(live) => Some(live.attempt_id),
            None if r.state.in_turn() => r.attempt_id.clone(),
            None => None,
        };
        let Some(attempt_id) = attempt else {
            r.state.set(reason);
            self.save_work(r)?;
            return Ok(vec![]);
        };
        if r.ending.is_none() {
            r.ending = Some(reason.clone());
            self.save_work(r)?;
        }
        if r.message.is_none() {
            self.write_intent(tx, &r.task.task_id, &attempt_id)?;
        }
        Ok(vec![Followup::Stop { attempt_id, reason }])
    }

    /// Writes the intent to stop attempt `attempt_id` of `task_id`, in `tx`
    /// (the store's own `BEGIN IMMEDIATE` transaction): it is acted on only
    /// once `tx` commits. One per attempt.
    pub fn write_intent(&self, tx: &Transaction, task_id: &str, attempt_id: &str) -> Result<()> {
        tx.execute(
            "INSERT OR IGNORE INTO intents(task_id,attempt_id) VALUES(?1,?2)",
            [task_id, attempt_id],
        )?;
        Ok(())
    }

    /// The intents not done yet, oldest first, through their own index (a
    /// pass reads no done one).
    pub fn pending_intents(&self) -> Result<Vec<Intent>> {
        let mut q = self.db.prepare(
            "SELECT task_id,attempt_id FROM intents INDEXED BY intents_pending
            WHERE done_ms IS NULL ORDER BY rowid",
        )?;
        let rows = q.query_map([], |r| {
            Ok(Intent {
                task_id: r.get(0)?,
                attempt_id: r.get(1)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The intent of attempt `attempt_id` is done (once: a done intent stays
    /// as it was).
    pub fn intent_done(&self, attempt_id: &str) -> Result<()> {
        self.db.execute(
            "UPDATE intents SET done_ms=?2 WHERE attempt_id=?1 AND done_ms IS NULL",
            params![
                attempt_id,
                crate::session_protocol::membership::host_now().wall_ms
            ],
        )?;
        Ok(())
    }

    /// Whether attempt `attempt_id` has an intent, and whether it is done.
    pub fn intent_of(&self, attempt_id: &str) -> Result<Option<bool>> {
        use rusqlite::OptionalExtension;
        Ok(self
            .db
            .query_row(
                "SELECT done_ms IS NOT NULL FROM intents WHERE attempt_id=?1",
                [attempt_id],
                |r| r.get(0),
            )
            .optional()?)
    }
}

/// An intent's attempt as the bridge sees it in this pass: its receipt in
/// the session journal (`attempt_receipt`: host-work's request for that
/// task only), whether its row in `attempts` has an end, and, while it is
/// `executing`, what the session's chat shows (the chat's half of the turn
/// check, the bridge's `running_request`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptNow {
    /// No receipt (never admitted; or settled and evicted). `live`: its
    /// row has no end yet (only at a start's recovery: a crash between its
    /// commit and its submit, design I.6.3 "Absent").
    Absent { live: bool },
    /// `accepted`: it hasn't started.
    Unstarted,
    /// `rejected` (withdrawn, or refused at its start): no side effect.
    /// `live`: host-work hasn't ended its row yet.
    Rejected { live: bool },
    /// `executing`, waiting for the start's reconciliation with its adopted
    /// worker's chat (R9.14 item 6): nothing is known of its turn yet.
    Reconciling,
    /// `executing`, and the chat shows its turn running: the turn's id.
    Running { turn: String },
    /// `executing`, but no turn of it is shown running: its prompt not
    /// taken yet, no turn state, the journal halted. Says nothing of
    /// whether the turn ended.
    NotShown,
    /// `completed` or `outcome_unknown`: its turn ended, or (after a
    /// restart) can't be shown current; nothing to interrupt.
    Ended,
}

/// What to do with a pending intent now ([`decide`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Interrupt the turn `turn` with host authority (the bridge's
    /// `host_interrupt`, which runs the whole turn check first).
    Deliver { turn: String },
    /// Only revoke a lease another controller holds (the bridge's
    /// `host_interrupt_revoke_lease`); nothing written.
    RevokeOnly,
    /// Withdraw the unstarted attempt; the task ends.
    Withdraw,
    /// Nothing is left to do: the intent is done.
    Done,
    /// Nothing now; it stays pending.
    Wait,
}

/// What this run knows of each attempt's interrupt (memory only: a
/// restart delivers once more to a turn still current, R9.14 item 5): every
/// interrupt written to an attempt's turn, an intent's or `work_interrupt`'s
/// (host-work-v1 §11.2), so a turn gets one Esc from all of them (ruling
/// T27a).
#[derive(Debug, Default)]
pub struct Runs {
    /// Attempt → its write still waiting for the worker's answer (one at a
    /// time).
    writing: HashMap<String, Writing>,
    /// Attempt → its last delivery.
    delivered: HashMap<String, Delivered>,
}

/// A write waiting for the worker's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Writing {
    task_id: String,
    turn: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Delivered {
    task_id: String,
    turn: String,
    /// The bridge clock when the report came.
    at_ms: u64,
    /// An error after queueing: it may not have reached the terminal.
    uncertain: bool,
}

impl Runs {
    /// The bridge wrote the interrupt for `task_id`'s attempt `attempt_id`,
    /// its turn `turn`: its report comes in a later pass. While that is
    /// awaited, and once it is reported written, the turn has had its
    /// interrupt ([`Runs::running`]).
    pub fn written(&mut self, task_id: &str, attempt_id: &str, turn: &str) {
        self.writing.insert(
            attempt_id.to_string(),
            Writing {
                task_id: task_id.to_string(),
                turn: turn.to_string(),
            },
        );
    }

    /// Whether this run has a record of `attempt_id`'s interrupt.
    #[cfg(test)]
    pub fn knows(&self, attempt_id: &str) -> bool {
        self.writing.contains_key(attempt_id) || self.delivered.contains_key(attempt_id)
    }

    /// Whether `attempt_id`'s last interrupt was reported written.
    #[cfg(test)]
    pub fn reached(&self, attempt_id: &str) -> bool {
        self.delivered.contains_key(attempt_id)
    }

    /// Drops what is recorded for attempts that no longer execute
    /// (`executing(task, attempt)` false), so the record stays bounded by
    /// the turns that run.
    pub fn prune(&mut self, executing: &mut dyn FnMut(&str, &str) -> bool) {
        self.delivered
            .retain(|attempt, d| executing(&d.task_id, attempt));
    }

    /// What an interrupt of `attempt_id`'s turn `turn`, shown running, does
    /// now (`now_ms` on the bridge clock), an intent's or `work_interrupt`'s:
    /// only the lease revocation ([`Decision::RevokeOnly`]) while a write is
    /// in flight, or once this turn got its interrupt in this run (unless
    /// that was an error after queueing [`REWRITE_AFTER_ERROR_MS`] ago);
    /// else the interrupt ([`Decision::Deliver`]).
    pub fn running(&self, attempt_id: &str, turn: &str, now_ms: u64) -> Decision {
        if self.writing.contains_key(attempt_id) {
            // One write in flight at a time.
            return Decision::RevokeOnly;
        }
        match self.delivered.get(attempt_id) {
            Some(d)
                if d.turn == turn
                    && !(d.uncertain
                        && now_ms >= d.at_ms.saturating_add(REWRITE_AFTER_ERROR_MS)) =>
            {
                Decision::RevokeOnly
            }
            _ => Decision::Deliver {
                turn: turn.to_string(),
            },
        }
    }

    /// The reports of this run's writes (`reports`: the bridge's
    /// `host_interrupt_reports`, each write's once), at `now_ms` on the
    /// bridge clock: `ok` and `error_after_queue` are deliveries, kept for
    /// the turn; the rest wrote nothing, so the next pass writes again.
    /// Reports of writes not made here (the drive hook's) are ignored.
    pub fn reported(&mut self, reports: &[(String, InterruptReport)], now_ms: u64) {
        for (attempt, report) in reports {
            let Some(Writing { task_id, turn }) = self.writing.remove(attempt) else {
                continue;
            };
            let uncertain = match report {
                InterruptReport::Ok => false,
                InterruptReport::ErrorAfterQueue => true,
                InterruptReport::Consumed
                | InterruptReport::Dropped
                | InterruptReport::NoEffect => continue,
            };
            self.delivered.insert(
                attempt.clone(),
                Delivered {
                    task_id,
                    turn,
                    at_ms: now_ms,
                    uncertain,
                },
            );
        }
    }
}

/// What the pending intent of attempt `attempt_id`, now `now`, gets at
/// `now_ms` on the bridge clock. Nothing here acts on the session host: the
/// bridge carries it out (Task 15's ruling T15c), after the pass's `advance`
/// and the start's reconciliation (`reconcile_host_work`).
pub fn decide(attempt_id: &str, now: AttemptNow, runs: &Runs, now_ms: u64) -> Decision {
    match now {
        AttemptNow::Absent { live: true }
        | AttemptNow::Unstarted
        | AttemptNow::Rejected { live: true } => Decision::Withdraw,
        AttemptNow::Absent { live: false }
        | AttemptNow::Rejected { live: false }
        | AttemptNow::Ended => Decision::Done,
        AttemptNow::Reconciling | AttemptNow::NotShown => Decision::Wait,
        AttemptNow::Running { turn } => runs.running(attempt_id, &turn, now_ms),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::delegated::{Admission, DelegatedSender};
    use atem_client::session::host_work::HostTarget;
    use atem_client::session::items::Status;

    fn uuid() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store
            .bind(&HostTarget {
                account_id: "acct".into(),
                atem_device_id: "host".into(),
                host_trust_gen: 1,
            })
            .unwrap();
        (dir, store)
    }

    /// A native's task, enqueued.
    fn task(store: &Store) -> WorkRecord {
        let r = WorkRecord::for_test(Admission {
            principal: "member:dev-phone".into(),
            principal_key: "ab".repeat(32),
            sender: DelegatedSender::Native {
                device_id: "dev-phone".into(),
            },
            ops_at_admission: vec!["notify".into(), "prompt".into()],
            scope_at_admission: serde_json::Value::Null,
            grant_expires_at: None,
            device_list_seq: 3,
            mailbox: None,
        });
        store.enqueue(&r).unwrap();
        r
    }

    fn stop(store: &Store, r: &mut WorkRecord, reason: Reason) -> Vec<Followup> {
        let tx = store.immediate().unwrap();
        let followup = store.stop_task(&tx, r, reason).unwrap();
        tx.commit().unwrap();
        followup
    }

    fn running(turn: &str) -> AttemptNow {
        AttemptNow::Running { turn: turn.into() }
    }

    fn deliver(turn: &str) -> Decision {
        Decision::Deliver { turn: turn.into() }
    }

    /// designs/messages-and-tasks.md §10: a task that waits is Cancelled at
    /// once; one with a live attempt, or in its turn, once that stopped: its
    /// record keeps the first reason and its attempt gets one intent, durable
    /// with the transaction that decided it; one Paused with its turn over is
    /// Cancelled at once; a finished one is left as it is.
    #[test]
    fn what_ends_a_task_waits_only_for_what_runs() {
        let (dir, store) = store();
        let mut waiting = task(&store);
        assert_eq!(stop(&store, &mut waiting, Reason::Expired), []);
        assert_eq!(waiting.state.reason, Some(Reason::Expired));
        assert_eq!(stop(&store, &mut waiting, Reason::BySender), []);
        assert_eq!(waiting.state.reason, Some(Reason::Expired), "final");
        assert_eq!(waiting.state.n, 2);

        let mut live = task(&store);
        let tx = store.immediate().unwrap();
        let attempt = store.new_attempt(&tx, &mut live).unwrap().attempt_id;
        tx.commit().unwrap();
        let other = rusqlite::Connection::open(dir.path().join("host-work.sqlite")).unwrap();
        let count = || -> i64 {
            other
                .query_row("SELECT count(*) FROM intents", [], |r| r.get(0))
                .unwrap()
        };
        let tx = store.immediate().unwrap();
        let followup = store.stop_task(&tx, &mut live, Reason::BySender).unwrap();
        assert_eq!(count(), 0, "not before the commit");
        tx.commit().unwrap();
        let ends = |reason| {
            [Followup::Stop {
                attempt_id: attempt.clone(),
                reason,
            }]
        };
        assert_eq!(followup, ends(Reason::BySender));
        assert_eq!(live.state.status, Status::Delivered);
        stop(&store, &mut live, Reason::Expired);
        assert_eq!(count(), 1, "one an attempt");
        let kept = store.work(&live.task.task_id).unwrap().unwrap();
        assert_eq!(kept.ending, Some(Reason::BySender), "the first reason");

        for (reason, over) in [
            (Reason::WaitingForApproval, false),
            (Reason::Interrupted, true),
        ] {
            let mut r = task(&store);
            r.attempt_id = Some(uuid());
            r.state.set(reason);
            store.save_work(&mut r).unwrap();
            assert_eq!(stop(&store, &mut r, Reason::ByOwner).is_empty(), over);
            assert_eq!(r.state.finished(), over);
        }
    }

    /// The pass reads pending intents only, through their own partial
    /// index: done ones, however many, are never scanned.
    #[test]
    fn pending_intents_are_read_through_their_index() {
        let (_dir, store) = store();
        let plan: Vec<String> = store
            .db
            .prepare(
                "EXPLAIN QUERY PLAN SELECT task_id FROM intents INDEXED BY intents_pending
                WHERE done_ms IS NULL ORDER BY rowid",
            )
            .unwrap()
            .query_map([], |r| r.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            plan.iter().any(|p| p.contains("intents_pending")),
            "{plan:?}"
        );
        let attempts: Vec<String> = (0..50).map(|_| uuid()).collect();
        let tx = store.immediate().unwrap();
        for attempt in &attempts {
            store.write_intent(&tx, "task", attempt).unwrap();
        }
        tx.commit().unwrap();
        let pending = store.pending_intents().unwrap();
        let read: Vec<&String> = pending.iter().map(|i| &i.attempt_id).collect();
        assert!(read.into_iter().eq(&attempts), "oldest first");
        for attempt in &attempts {
            store.intent_done(attempt).unwrap();
            assert_eq!(store.intent_of(attempt).unwrap(), Some(true));
        }
        assert!(store.pending_intents().unwrap().is_empty());
    }

    /// Design I.5.7: not `executing` → withdrawn (an `accepted` attempt; a
    /// `rejected` or absent one host-work hasn't ended); ended, or one that
    /// never started and ended → done; still being reconciled at a start,
    /// or `executing` with no turn shown running → pending, nothing done
    /// (never read as "the turn ended").
    #[test]
    fn decisions_follow_the_attempts_state() {
        let runs = Runs::default();
        for (now, want) in [
            (AttemptNow::Unstarted, Decision::Withdraw),
            (AttemptNow::Rejected { live: true }, Decision::Withdraw),
            (AttemptNow::Absent { live: true }, Decision::Withdraw),
            (AttemptNow::Rejected { live: false }, Decision::Done),
            (AttemptNow::Absent { live: false }, Decision::Done),
            (AttemptNow::Ended, Decision::Done),
            (AttemptNow::Reconciling, Decision::Wait),
            (AttemptNow::NotShown, Decision::Wait),
            (running("turn-1"), deliver("turn-1")),
        ] {
            assert_eq!(decide("a", now.clone(), &runs, 0), want, "{now:?}");
        }
    }

    /// Session-v1 R9.14 item 5, ruling T27a: one Esc per attempt and turn,
    /// whoever wrote it (an intent, or `work_interrupt`). While the write
    /// waits for its report only the revocation runs; once delivered (`ok`),
    /// only the revocation repeats, for as long as that turn is current; a
    /// turn of its own (another id) gets its own.
    #[test]
    fn delivered_once_per_turn_then_only_the_revocation() {
        let mut runs = Runs::default();
        assert_eq!(runs.running("a", "turn-1", 0), deliver("turn-1"));
        runs.written("task", "a", "turn-1");
        assert_eq!(
            runs.running("a", "turn-1", 100),
            Decision::RevokeOnly,
            "one write in flight"
        );
        runs.reported(&[("a".into(), InterruptReport::Ok)], 200);
        for at in [200, 60_000, 3_600_000] {
            assert_eq!(
                runs.running("a", "turn-1", at),
                Decision::RevokeOnly,
                "no blind second Esc"
            );
        }
        assert_eq!(runs.running("a", "turn-2", 3_600_000), deliver("turn-2"));
        // A report of a write not made here (the drive hook's) is ignored.
        runs.reported(&[("b".into(), InterruptReport::Ok)], 3_600_000);
        assert!(!runs.knows("b"));
        // Kept until its attempt no longer executes.
        runs.prune(&mut |task, attempt| (task, attempt) == ("task", "a"));
        assert!(runs.knows("a"));
        runs.prune(&mut |_, _| false);
        assert!(!runs.knows("a"));
    }

    /// `consumed`, `dropped` and `no_effect` wrote nothing: the next pass
    /// writes again (still the current turn). An error after queueing may
    /// have reached the terminal: it counts as delivered, and is written
    /// again only if the turn is still the current one 10 s later on the
    /// bridge clock.
    #[test]
    fn a_write_that_wrote_nothing_is_written_again() {
        let mut runs = Runs::default();
        for report in [
            InterruptReport::Consumed,
            InterruptReport::Dropped,
            InterruptReport::NoEffect,
        ] {
            runs.written("task", "a", "turn-1");
            runs.reported(&[("a".into(), report)], 0);
            assert_eq!(runs.running("a", "turn-1", 0), deliver("turn-1"));
        }
        runs.written("task", "a", "turn-1");
        runs.reported(&[("a".into(), InterruptReport::ErrorAfterQueue)], 2_000);
        let later = 2_000 + REWRITE_AFTER_ERROR_MS;
        assert_eq!(runs.running("a", "turn-1", later - 1), Decision::RevokeOnly);
        assert_eq!(runs.running("a", "turn-1", later), deliver("turn-1"));
    }
}
