//! The `task_status` push hints' facts in the host-work store
//! (designs/offline-tasks.md §4.4, feature `host.task_hints`; session-v1
//! R9.9): which delegated native tasks owe their sender a hint.
//!
//! - **Its `hint_id`.** A delegated native task (`member:<id>`'s
//!   `work_enqueue`, by channel or from its native mailbox, its rollback
//!   tasks and closed records included: [`native_sender`]) gets a fresh UUID
//!   v4 at its admission, kept in its row's `hint_id` column (added to an
//!   older table when the store opens, [`track_hint_ids`]), never its task
//!   id: the hint names it in the clear, so the task id stays sealed. Every
//!   other task's is null.
//! - **Owed** at its admission (its insert, [`Store::enqueue`] and
//!   [`Store::insert_closed`]) and at each settling (a write that moves it
//!   into `completed`, `failed`, `expired` or `cancelled`: a resolved unknown
//!   outcome included; `outcome_unknown` keeps its own alert hint). In
//!   memory for one run of the store, as the alerts' hints are
//!   (`alerts::HintWatch`): a broker restart ends the hints, and what was
//!   owed before it is never hinted.
//! - **Read** by the bridge's pass ([`Store::task_hint_changes`]) from the
//!   committed rows only (durable before visible): a task whose insert or
//!   settling rolled back tells nothing; an admission tells the task's state
//!   when it is read (a task that settled meanwhile is hinted once, settled);
//!   a task of unknown outcome tells nothing.
use crate::runtime::host_work::{Store, WorkRecord};
use crate::session_protocol::r9::push::TaskStatusFact;
use anyhow::Result;
use atem_client::session::host_work::WorkState;
use rusqlite::{Connection, OptionalExtension};
use std::cell::RefCell;
use std::collections::BTreeMap;

/// Why a task owes its sender a hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owed {
    /// Admitted in this run: its hint tells whatever state it is in.
    Admitted,
    /// Settled in this run: its hint tells it settled (nothing if that
    /// write rolled back).
    Settled,
}

/// The tasks owing their sender a `task_status` hint, in memory for one run
/// of the store (see the module docs).
#[derive(Debug, Default)]
pub struct TaskHintWatch {
    owed: RefCell<BTreeMap<String, Owed>>,
}

impl TaskHintWatch {
    /// `task_id` owes a hint for `why` (an admission tells more than a
    /// settling, and wins).
    fn owe(&self, task_id: &str, why: Owed) {
        let mut owed = self.owed.borrow_mut();
        let entry = owed.entry(task_id.to_owned()).or_insert(why);
        if why == Owed::Admitted {
            *entry = Owed::Admitted;
        }
    }
}

/// The settling states a `task_status` hint tells of (designs/offline-tasks.md
/// §4.4: `completed`, `failed`, `expired`, `cancelled`).
pub fn settles(state: WorkState) -> bool {
    matches!(
        state,
        WorkState::Completed | WorkState::Failed | WorkState::Expired | WorkState::Cancelled
    )
}

/// The sender device of a delegated native task: a native member's
/// (`member:<id>`) delegated `work_enqueue` task ([`WorkRecord::is_task`];
/// a message's task, which a phone reads with `message_query`, has none).
pub fn native_sender(record: &WorkRecord) -> Option<&str> {
    if record.delegated.is_none() || !record.is_task() {
        return None;
    }
    record.principal.strip_prefix("member:")
}

/// The `hint_id` a task being admitted gets: a fresh UUID v4 for a delegated
/// native task ([`native_sender`]), none for any other.
pub(crate) fn hint_id_for(record: &WorkRecord) -> Option<String> {
    native_sender(record).map(|_| uuid::Uuid::new_v4().to_string())
}

/// The `work` table's `hint_id` column, added to a table of an earlier build
/// (whose rows get none: their tasks are hinted from their next admission,
/// never). Additive.
pub(crate) fn track_hint_ids(db: &Connection) -> Result<()> {
    let present: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM pragma_table_info('work') WHERE name='hint_id')",
        [],
        |r| r.get(0),
    )?;
    if !present {
        db.execute_batch("ALTER TABLE work ADD COLUMN hint_id TEXT")?;
    }
    Ok(())
}

impl Store {
    /// `record`, just inserted, owes its sender a hint if it is a delegated
    /// native task (its admission).
    pub(crate) fn owe_admission_hint(&self, record: &WorkRecord) {
        if native_sender(record).is_some() {
            self.task_hints.owe(&record.task.task_id, Owed::Admitted);
        }
    }

    /// Whether writing `record` settles it (a delegated native task moving
    /// into a settling state, read against its row before the write): its
    /// settling's hint is owed once the write is done
    /// ([`Store::owe_settling_hint`]).
    pub(crate) fn settles_on_write(&self, record: &WorkRecord) -> Result<bool> {
        if native_sender(record).is_none() || !settles(record.status.state) {
            return Ok(false);
        }
        let state = serde_json::to_value(record.status.state)?;
        let before: Option<String> = self
            .db
            .query_row(
                "SELECT state FROM work WHERE id=?1",
                [&record.task.task_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(before.as_deref() != state.as_str())
    }

    /// `record` was just written settled (see [`Store::settles_on_write`]).
    pub(crate) fn owe_settling_hint(&self, record: &WorkRecord) {
        self.task_hints.owe(&record.task.task_id, Owed::Settled);
    }

    /// The task `task_id`'s `hint_id`, if it has one (tests).
    #[cfg(test)]
    pub fn task_hint_id(&self, task_id: &str) -> Result<Option<String>> {
        Ok(self
            .db
            .query_row("SELECT hint_id FROM work WHERE id=?1", [task_id], |r| {
                r.get::<_, Option<String>>(0)
            })
            .optional()?
            .flatten())
    }

    /// What the `task_status` hints have to tell since the last look, from
    /// the committed rows (see the module docs), in task order; nothing is
    /// read while nothing is owed. After a failed read the next look tries
    /// again.
    pub fn task_hint_changes(&self) -> Result<Vec<TaskStatusFact>> {
        // Committed rows only: no transaction of this connection is open
        // (a pass step ends its own before the hint pass reads).
        debug_assert!(
            self.db.is_autocommit(),
            "task hints are read from committed rows only"
        );
        let owed = self.task_hints.owed.borrow().clone();
        if owed.is_empty() {
            return Ok(Vec::new());
        }
        let mut facts = Vec::new();
        for (task_id, why) in &owed {
            let row: Option<(String, Option<String>)> = self
                .db
                .query_row(
                    "SELECT record,hint_id FROM work WHERE id=?1",
                    [task_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((record, Some(hint_id))) = row else {
                continue;
            };
            let Ok(record) = serde_json::from_str::<WorkRecord>(&record) else {
                continue;
            };
            let Some(device_id) = native_sender(&record) else {
                continue;
            };
            let state = record.status.state;
            if state == WorkState::OutcomeUnknown || (*why == Owed::Settled && !settles(state)) {
                continue;
            }
            facts.push(TaskStatusFact {
                hint_id,
                device_id: device_id.to_owned(),
                task_id: task_id.clone(),
                state,
                detail: record.status.detail.clone(),
            });
        }
        let mut now_owed = self.task_hints.owed.borrow_mut();
        for task_id in owed.keys() {
            now_owed.remove(task_id);
        }
        Ok(facts)
    }

    /// Forgets what is owed (`host.task_hints` off: nothing is hinted, and
    /// nothing waits for it).
    pub fn drop_task_hints(&self) {
        self.task_hints.owed.borrow_mut().clear();
    }
}
