//! Attempts (design I.6.4; host-work-v1 §11.6 "Attempts"): each dispatch of a task is an attempt, with a
//! fresh UUID v4 that is the session-v1 `request_id` of its prompt,
//! committed in its row (`attempts`, in `host-work.sqlite`) before the
//! submit, in a `BEGIN IMMEDIATE` transaction ([`Store::immediate`]).
//!
//! - At most one attempt of a task is live (no end yet); the database
//!   refuses a second live row too (`attempts_live`).
//! - A new attempt is made only once the previous one is proven
//!   side-effect-free ([`AttemptEnd::NotStarted`]): never admitted,
//!   withdrawn, or `rejected`, its prompt never written included. One that
//!   started is written with the task leaving Delivered, so none follows it
//!   until a person resumes the task ([`super::decisions`]).
//! - An ended attempt is never submitted again under its id
//!   ([`Store::may_submit`]): its end is durable, so this holds after a
//!   restart; a new host identity moves the whole store aside.
//! - The task's record names its latest attempt (`WorkRecord::attempt_id`).
use crate::runtime::host_work::{Store, WorkRecord};
use crate::session_protocol::wire::ReceiptState;
use anyhow::{Result, bail};
use atem_client::session::items::Status;
use rusqlite::{OptionalExtension, Transaction, TransactionBehavior, params};

/// One attempt of a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// A fresh UUID v4: the session-v1 `request_id` of its prompt.
    pub attempt_id: String,
}

/// How an attempt ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptEnd {
    /// Its prompt went to the agent: only a person's Resume brings another.
    Started,
    /// Proof that it had no side effect: the task may get a new attempt.
    NotStarted,
}

impl AttemptEnd {
    /// The end the session host's receipt of an attempt gives it, or none
    /// while it is `accepted`. No receipt: it was never admitted (refused
    /// before anything was recorded, or absent from the recovered journal).
    pub fn of(receipt: Option<ReceiptState>) -> Option<Self> {
        match receipt {
            Some(ReceiptState::Accepted) => None,
            None | Some(ReceiptState::Rejected) => Some(AttemptEnd::NotStarted),
            Some(
                ReceiptState::Executing | ReceiptState::Completed | ReceiptState::OutcomeUnknown,
            ) => Some(AttemptEnd::Started),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            AttemptEnd::Started => "started",
            AttemptEnd::NotStarted => "not_started",
        }
    }
}

/// Why [`Store::new_attempt`] made none (the error it returns).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptRefused {
    /// The task doesn't wait to run (not Delivered).
    NotWaiting,
    /// Its current attempt has no end yet.
    Live,
}

impl std::fmt::Display for AttemptRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            AttemptRefused::NotWaiting => "the task doesn't wait to run",
            AttemptRefused::Live => "the task's current attempt hasn't ended",
        })
    }
}

impl std::error::Error for AttemptRefused {}

impl Store {
    /// A `BEGIN IMMEDIATE` transaction on the store (design I.5.9): it
    /// holds the write lock from its start, so what it reads stays true
    /// until it commits.
    pub fn immediate(&self) -> Result<Transaction<'_>> {
        Ok(Transaction::new_unchecked(
            &self.db,
            TransactionBehavior::Immediate,
        )?)
    }

    /// A new attempt of the task `r`, in `tx` (the store's own `BEGIN
    /// IMMEDIATE` transaction: [`Store::immediate`]); its record names it
    /// (`WorkRecord::attempt_id`). It is durable once `tx` commits, before
    /// its submit. Refused ([`AttemptRefused`]): an attempt still live, or a
    /// task that doesn't wait to run.
    pub fn new_attempt(&self, tx: &Transaction, r: &mut WorkRecord) -> Result<Attempt> {
        let task_id = r.task.task_id.clone();
        if self.live_attempt(&task_id)?.is_some() {
            bail!(AttemptRefused::Live);
        }
        if r.state.status != Status::Delivered {
            bail!(AttemptRefused::NotWaiting);
        }
        let attempt = Attempt {
            attempt_id: uuid::Uuid::new_v4().to_string(),
        };
        tx.execute(
            "INSERT INTO attempts(task_id,attempt_id,created_ms) VALUES(?1,?2,?3)",
            params![
                task_id,
                attempt.attempt_id,
                crate::session_protocol::membership::host_now().wall_ms
            ],
        )?;
        r.attempt_id = Some(attempt.attempt_id.clone());
        self.save_work(r)?;
        Ok(attempt)
    }

    /// Records how the attempt `attempt_id` of `task_id` ended, in `tx`.
    /// An end is final: the same end again changes nothing, another is an
    /// error.
    pub fn end_attempt(
        &self,
        tx: &Transaction,
        task_id: &str,
        attempt_id: &str,
        end: AttemptEnd,
    ) -> Result<()> {
        let row: Option<Option<String>> = tx
            .query_row(
                r#"SELECT "end" FROM attempts WHERE task_id=?1 AND attempt_id=?2"#,
                [task_id, attempt_id],
                |r| r.get(0),
            )
            .optional()?;
        match row {
            None => bail!("no attempt {attempt_id} of task {task_id}"),
            Some(Some(name)) if name == end.as_str() => return Ok(()),
            Some(Some(name)) => bail!("attempt {attempt_id} already ended ({name})"),
            Some(None) => {}
        }
        tx.execute(
            r#"UPDATE attempts SET "end"=?3 WHERE task_id=?1 AND attempt_id=?2"#,
            [task_id, attempt_id, end.as_str()],
        )?;
        Ok(())
    }

    /// The task's live attempt (no end yet), if any.
    pub fn live_attempt(&self, task_id: &str) -> Result<Option<Attempt>> {
        Ok(self
            .db
            .query_row(
                r#"SELECT attempt_id FROM attempts WHERE task_id=?1 AND "end" IS NULL"#,
                [task_id],
                |r| {
                    Ok(Attempt {
                        attempt_id: r.get(0)?,
                    })
                },
            )
            .optional()?)
    }

    /// The tasks with a live attempt (through its index).
    pub fn live_tasks(&self) -> Result<std::collections::HashSet<String>> {
        let mut q = self
            .db
            .prepare(r#"SELECT task_id FROM attempts WHERE "end" IS NULL"#)?;
        let rows = q.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Whether an attempt of `task_id` ended `started`: the task started,
    /// whatever became of it since.
    pub fn attempt_started(&self, task_id: &str) -> Result<bool> {
        Ok(self.db.query_row(
            r#"SELECT EXISTS(SELECT 1 FROM attempts WHERE task_id=?1 AND "end"='started')"#,
            [task_id],
            |r| r.get(0),
        )?)
    }

    /// Whether `attempt_id` may be submitted: only the live attempt of
    /// `task_id`, asked within this run, after its row's commit. Never one
    /// that ended, whatever ended it. At recovery a live attempt is
    /// reconciled from its receipt, never resent.
    pub fn may_submit(&self, task_id: &str, attempt_id: &str) -> Result<bool> {
        Ok(self.db.query_row(
            r#"SELECT EXISTS(SELECT 1 FROM attempts
            WHERE task_id=?1 AND attempt_id=?2 AND "end" IS NULL)"#,
            [task_id, attempt_id],
            |r| r.get(0),
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::delegated::decisions::Decision;
    use crate::runtime::delegated::{Admission, DelegatedSender};
    use atem_client::session::host_work::HostTarget;
    use atem_client::session::items::Reason;
    use rusqlite::Connection;
    use std::time::Duration;

    fn uuid() -> String {
        uuid::Uuid::new_v4().to_string()
    }

    fn host() -> HostTarget {
        HostTarget {
            account_id: "acct".into(),
            atem_device_id: "host".into(),
            host_trust_gen: 1,
        }
    }

    /// A native member's task.
    fn record() -> WorkRecord {
        WorkRecord::for_test(Admission {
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
        })
    }

    fn store() -> (tempfile::TempDir, Store) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        store.bind(&host()).unwrap();
        (dir, store)
    }

    /// A task, enqueued: its id.
    fn task(store: &Store) -> String {
        let r = record();
        store.enqueue(&r).unwrap();
        r.task.task_id
    }

    /// A new attempt in its own `BEGIN IMMEDIATE` transaction, committed.
    fn new(store: &Store, task: &str) -> anyhow::Result<Attempt> {
        let tx = store.immediate()?;
        let attempt = store.new_attempt(&tx, &mut read(store, task))?;
        tx.commit()?;
        Ok(attempt)
    }

    fn end(store: &Store, task: &str, attempt: &Attempt, end: AttemptEnd) {
        let tx = store.immediate().unwrap();
        store
            .end_attempt(&tx, task, &attempt.attempt_id, end)
            .unwrap();
        tx.commit().unwrap();
    }

    /// Why `new_attempt` refused.
    fn refused(result: anyhow::Result<Attempt>) -> AttemptRefused {
        *result
            .expect_err("refused")
            .downcast_ref::<AttemptRefused>()
            .expect("an AttemptRefused")
    }

    fn read(store: &Store, task: &str) -> WorkRecord {
        store.work(task).unwrap().unwrap()
    }

    /// Design I.6.4: an attempt id is a fresh UUID v4 (lowercase), in its
    /// row once the `BEGIN IMMEDIATE` transaction that made it commits:
    /// only then does another connection see it, and while it is open no
    /// other writer can begin. So a submit that follows the commit never
    /// names an attempt a crash could lose.
    #[test]
    fn attempt_ids_are_fresh_uuid_v4_committed_before_the_submit() {
        let (dir, store) = store();
        let task = task(&store);
        let other = Connection::open(dir.path().join("host-work.sqlite")).unwrap();
        other.busy_timeout(Duration::ZERO).unwrap();
        let seen = |id: &str| -> i64 {
            other
                .query_row(
                    "SELECT count(*) FROM attempts WHERE attempt_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!(read(&store, &task).attempt_id, None);
        let tx = store.immediate().unwrap();
        assert!(
            other.execute_batch("BEGIN IMMEDIATE").is_err(),
            "the attempt's transaction holds the write lock from its start"
        );
        let first = store.new_attempt(&tx, &mut read(&store, &task)).unwrap();
        assert_eq!(seen(&first.attempt_id), 0, "not before the commit");
        tx.commit().unwrap();
        assert_eq!(seen(&first.attempt_id), 1, "committed");
        assert_eq!(
            read(&store, &task).attempt_id.as_ref(),
            Some(&first.attempt_id)
        );
        let mut ids = vec![first.attempt_id.clone()];
        end(&store, &task, &first, AttemptEnd::NotStarted);
        for _ in 2..=12 {
            let a = new(&store, &task).unwrap();
            ids.push(a.attempt_id.clone());
            end(&store, &task, &a, AttemptEnd::NotStarted);
        }
        for id in &ids {
            let parsed = uuid::Uuid::parse_str(id).unwrap();
            assert_eq!(parsed.get_version_num(), 4, "{id}");
            assert_eq!(*id, parsed.hyphenated().to_string(), "lowercase: {id}");
        }
        let mut distinct = ids.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), ids.len(), "every id fresh");
    }

    /// At most one live attempt per task: a second is refused while the
    /// first has no end, and the database refuses a second live row too.
    #[test]
    fn at_most_one_live_attempt() {
        let (_dir, store) = store();
        let task = task(&store);
        assert_eq!(store.live_attempt(&task).unwrap(), None);
        let first = new(&store, &task).unwrap();
        assert_eq!(refused(new(&store, &task)), AttemptRefused::Live);
        assert_eq!(store.live_attempt(&task).unwrap(), Some(first.clone()));
        assert!(
            store
                .db
                .execute(
                    "INSERT INTO attempts(task_id,attempt_id,created_ms) VALUES(?1,?2,0)",
                    [&task, &uuid()],
                )
                .is_err(),
            "one live row per task"
        );
        end(&store, &task, &first, AttemptEnd::NotStarted);
        assert_eq!(store.live_attempt(&task).unwrap(), None);
        // Another task's attempt is its own.
        let other = self::task(&store);
        let mine = new(&store, &task).unwrap();
        let theirs = new(&store, &other).unwrap();
        assert_eq!(store.live_attempt(&task).unwrap(), Some(mine));
        assert_eq!(store.live_attempt(&other).unwrap(), Some(theirs));
    }

    /// A new attempt only once the previous one is proven side-effect-free
    /// (`NotStarted`), each with a fresh id; after one that started, only
    /// once a person resumed the task. Only a task that waits to run has
    /// attempts.
    #[test]
    fn a_new_attempt_only_after_proof_of_no_effect() {
        let (_dir, store) = store();
        let task = task(&store);
        let mut ids = std::collections::HashSet::new();
        for _ in 0..4 {
            let a = new(&store, &task).unwrap();
            assert!(ids.insert(a.attempt_id.clone()), "a fresh id");
            end(&store, &task, &a, AttemptEnd::NotStarted);
        }
        let started = new(&store, &task).unwrap();
        let mut r = read(&store, &task);
        r.state.enter(Status::Consumed);
        store.save_work(&mut r).unwrap();
        end(&store, &task, &started, AttemptEnd::Started);
        assert_eq!(refused(new(&store, &task)), AttemptRefused::NotWaiting);
        r.state.set(Reason::Interrupted);
        store.save_work(&mut r).unwrap();
        assert_eq!(refused(new(&store, &task)), AttemptRefused::NotWaiting);
        let tx = store.immediate().unwrap();
        store
            .decide(&tx, &mut r, Decision::Resume, Reason::BySender, &uuid(), 1)
            .unwrap();
        tx.commit().unwrap();
        assert!(ids.insert(new(&store, &task).unwrap().attempt_id));
        // One that doesn't wait to run has no new attempt.
        let done = self::task(&store);
        let mut r = store.work(&done).unwrap().unwrap();
        r.state.set(Reason::BySender);
        store.save_work(&mut r).unwrap();
        assert_eq!(refused(new(&store, &done)), AttemptRefused::NotWaiting);
    }

    /// The end each receipt of an attempt gives it: `accepted` none yet,
    /// none at all or `rejected` a proof of no effect.
    #[test]
    fn a_receipt_gives_its_attempt_an_end() {
        use AttemptEnd::{NotStarted, Started};
        for (receipt, expected) in [
            (None, Some(NotStarted)),
            (Some(ReceiptState::Accepted), None),
            (Some(ReceiptState::Rejected), Some(NotStarted)),
            (Some(ReceiptState::Executing), Some(Started)),
            (Some(ReceiptState::Completed), Some(Started)),
            (Some(ReceiptState::OutcomeUnknown), Some(Started)),
        ] {
            assert_eq!(AttemptEnd::of(receipt), expected, "{receipt:?}");
        }
    }

    /// Task 14's obligation (design I.6.4): an ended attempt is never
    /// submitted again under its id, whatever ended it, after a restart
    /// too, and after the host's identity changed (its store is moved
    /// aside: nothing of it is submitted again). An end is final.
    #[test]
    fn an_ended_attempt_is_never_submittable_again() {
        let (dir, store) = store();
        let mut ended = Vec::new();
        for (e, other) in [
            (AttemptEnd::Started, AttemptEnd::NotStarted),
            (AttemptEnd::NotStarted, AttemptEnd::Started),
        ] {
            let task = task(&store);
            let a = new(&store, &task).unwrap();
            assert!(store.may_submit(&task, &a.attempt_id).unwrap(), "live");
            end(&store, &task, &a, e);
            assert!(!store.may_submit(&task, &a.attempt_id).unwrap(), "{e:?}");
            assert_ne!(
                store.live_attempt(&task).unwrap().map(|l| l.attempt_id),
                Some(a.attempt_id.clone())
            );
            // The same end again is no change; another is refused.
            end(&store, &task, &a, e);
            let tx = store.immediate().unwrap();
            assert!(store.end_attempt(&tx, &task, &a.attempt_id, other).is_err());
            drop(tx);
            ended.push((task, a));
        }
        // Not an attempt of that task, or none at all: never submittable.
        let (task, a) = &ended[0];
        assert!(!store.may_submit(&ended[1].0, &a.attempt_id).unwrap());
        assert!(!store.may_submit(task, &uuid()).unwrap());
        drop(store);
        let store = Store::open(dir.path()).unwrap();
        for (task, a) in &ended {
            assert!(
                !store.may_submit(task, &a.attempt_id).unwrap(),
                "after a restart"
            );
        }
        // A new identity moves the store aside: the new one has none of it.
        store.retire(1).unwrap();
        let store = Store::open(dir.path()).unwrap();
        for (task, a) in &ended {
            assert!(
                !store.may_submit(task, &a.attempt_id).unwrap(),
                "after a rebind"
            );
            assert_eq!(store.live_attempt(task).unwrap(), None);
            assert!(store.work(task).unwrap().is_none());
        }
    }
}
