//! The `task_status` push hints' facts in the host-work store
//! (designs/offline-tasks.md §4.4, feature `host.task_hints`; session-v1
//! R9.9): which natives' tasks owe their sender a hint.
//!
//! - **Its `hint_id`.** A native's task (`member:<id>`'s
//!   `work_enqueue`, by channel or from its native mailbox, its rollback
//!   tasks and closed records included: [`native_sender`]) gets a fresh UUID
//!   v4 at its admission, kept in its row's `hint_id` column (added to an
//!   older table when the store opens, [`track_hint_ids`]), never its task
//!   id: the hint names it in the clear, so the task id stays sealed. Every
//!   other task's is null.
//! - **Owed** at its admission (its insert, [`Store::enqueue`] and
//!   [`Store::insert_closed`]) and at each change into Paused with its turn
//!   over, Completed or Cancelled (the store's one write of a status). In
//!   memory for one run of the store: a broker restart ends the hints, and
//!   what was owed before it is never hinted.
//! - **Read** by the bridge's pass ([`Store::task_hint_changes`]) from the
//!   committed rows only (durable before visible): a task whose insert or
//!   change rolled back tells nothing; an admission tells the task's status
//!   when it is read (a task that settled meanwhile is hinted once, settled).
use crate::runtime::host_work::{State, Store, WorkRecord};
use crate::session_protocol::r9::push::TaskStatusFact;
use anyhow::Result;
use rusqlite::OptionalExtension;
use std::cell::RefCell;
use std::collections::BTreeMap;

/// Why a task owes its sender a hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owed {
    /// Admitted or resumed in this run: its hint tells whatever state it is in.
    Admitted,
    /// Its turn over, or it is finished, in this run: its hint tells that
    /// (nothing if that write rolled back).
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

/// Whether a `task_status` hint tells of `state` (designs/offline-tasks.md
/// §4.4): finished, or Paused with its turn over.
fn settled(state: &State) -> bool {
    state.finished() || state.undecided()
}

/// The sender device of a native's task: a native member's (`member:<id>`).
pub fn native_sender(record: &WorkRecord) -> Option<&str> {
    record.principal.strip_prefix("member:")
}

/// The `hint_id` a task being admitted gets: a fresh UUID v4 for a native's
/// task ([`native_sender`]), none for any other.
pub(crate) fn hint_id_for(record: &WorkRecord) -> Option<String> {
    native_sender(record).map(|_| uuid::Uuid::new_v4().to_string())
}

impl Store {
    /// `record`, just inserted or resumed by a person, owes its sender a hint
    /// if it is a native's task.
    pub(crate) fn owe_admission_hint(&self, record: &WorkRecord) {
        if native_sender(record).is_some() {
            self.task_hints.owe(&record.task.task_id, Owed::Admitted);
        }
    }

    /// `record`'s status was just written changed: a native's task whose turn
    /// is over, or that is finished, owes its sender a hint.
    pub(crate) fn owe_settling_hint(&self, record: &WorkRecord) {
        if native_sender(record).is_some() && settled(&record.state) {
            self.task_hints.owe(&record.task.task_id, Owed::Settled);
        }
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
            let hint_id: Option<String> = self
                .db
                .query_row("SELECT hint_id FROM work WHERE id=?1", [task_id], |r| {
                    r.get(0)
                })
                .optional()?
                .flatten();
            let Some(hint_id) = hint_id else {
                continue;
            };
            // A record that no longer reads tells nothing.
            let Ok(Some(record)) = self.work(task_id) else {
                continue;
            };
            let Some(device_id) = native_sender(&record) else {
                continue;
            };
            if *why == Owed::Settled && !settled(&record.state) {
                continue;
            }
            facts.push(TaskStatusFact {
                hint_id,
                device_id: device_id.to_owned(),
                task_id: task_id.clone(),
                status: record.state.status,
                reason: record.state.reason,
            });
        }
        let mut now_owed = self.task_hints.owed.borrow_mut();
        for task_id in owed.keys() {
            now_owed.remove(task_id);
        }
        Ok(facts)
    }
}
