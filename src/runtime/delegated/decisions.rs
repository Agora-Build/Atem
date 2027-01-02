//! What a person decides about an item (designs/messages-and-tasks.md §9,
//! §10; host-work-v1 §4 "Paused"): one path for its sender's session, the
//! owner's terminal, a member device and the sending host's envelope
//! ([`Store::decide`]).
//!
//! - **Cancel** stops it, in any state ([`Store::stop_task`]).
//! - **Resume** and **Done** decide a task Paused with its turn over: one
//!   more attempt at the same agent, or Completed as it stands. A Resume
//!   removes the reply an earlier turn made: the next turn's answer is its
//!   own. Each carries a `request_id`; those that held are kept with the
//!   task, and one of them again does nothing more.
//! - With neither, [`NO_DECISION_MS`] after its last change, the task is
//!   Cancelled, `no decision` ([`Store::never_decided`]).
use crate::runtime::collab::results::{self, ReplyState};
use crate::runtime::delegated::DelegatedSender;
use crate::runtime::delegated::effects::Followup;
use crate::runtime::host_work::{Store, UNDECIDED, WorkRecord};
use anyhow::Result;
use atem_client::host_mail::EnvelopePlain;
use atem_client::session::host_work::MAX_LIFETIME_MS;
use atem_client::session::items::{Reason, Status};
use rusqlite::Transaction;
use serde::{Deserialize, Serialize};

/// How long a task Paused with its turn over waits for a decision.
const NO_DECISION_MS: u64 = 7 * 86_400_000;

/// What a person decides about an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    Cancel,
    Resume,
    Done,
}

impl Decision {
    /// Its name, as an envelope's `kind` and a command's.
    pub fn as_str(self) -> &'static str {
        match self {
            Decision::Cancel => "cancel",
            Decision::Resume => "resume",
            Decision::Done => "done",
        }
    }

    /// The plaintext of the envelope that sends it about the item `id`.
    pub fn plain(self, id: String) -> EnvelopePlain {
        match self {
            Decision::Cancel => EnvelopePlain::Cancel { id },
            Decision::Resume => EnvelopePlain::Resume { id },
            Decision::Done => EnvelopePlain::Done { id },
        }
    }
}

/// What became of a decision.
#[derive(Debug, PartialEq, Eq)]
pub enum Decided {
    /// It holds, now or since before; what must wait for the commit.
    Taken(Vec<Followup>),
    /// A Resume or a Done of an item that isn't a task Paused with its turn
    /// over.
    NotPaused,
    /// Nothing changed, and it can hold in a moment: no room among the
    /// unfinished tasks for a Resume; for a Done, the agent's reply is still
    /// being published.
    NotYet,
}

impl Store {
    /// `decision` about `r`, asked under `request_id` at `now_ms`, in `tx`
    /// (the store's own `BEGIN IMMEDIATE` transaction). `by` is a cancel's
    /// reason.
    pub fn decide(
        &self,
        tx: &Transaction,
        r: &mut WorkRecord,
        decision: Decision,
        by: Reason,
        request_id: &str,
        now_ms: u64,
    ) -> Result<Decided> {
        if decision == Decision::Cancel {
            return Ok(Decided::Taken(self.stop_task(tx, r, by)?));
        }
        if r.decided.iter().any(|id| id == request_id) {
            return Ok(Decided::Taken(vec![]));
        }
        if !r.state.undecided() {
            return Ok(Decided::NotPaused);
        }
        if decision == Decision::Done {
            let reply = results::load(tx, &r.task.task_id)?;
            if reply.is_some_and(|row| row.state == ReplyState::Publishing) {
                return Ok(Decided::NotYet);
            }
            r.decided.push(request_id.to_owned());
            r.state.enter(Status::Completed);
            self.write_completed(tx, r, None)?;
            return Ok(Decided::Taken(vec![]));
        }
        if !self.queue_room()? {
            return Ok(Decided::NotYet);
        }
        // A browser grant's task never outlives its grant.
        let grant_ends = match r.delegated.sender {
            DelegatedSender::Browser { .. } => r.delegated.grant_expires_at,
            _ => None,
        };
        // A schedule's run may take as long again as its schedule says.
        let lifetime = r.run_of.as_ref().map_or(MAX_LIFETIME_MS, |run| run.run_ms);
        r.decided.push(request_id.to_owned());
        r.task.expires_at = now_ms
            .saturating_add(lifetime)
            .min(grant_ends.unwrap_or(u64::MAX));
        // The next attempt's prompt is another turn, and an earlier stop is
        // decided over.
        r.turn_id = None;
        r.user_message_id = None;
        r.ending = None;
        r.state.enter(Status::Delivered);
        tx.execute("DELETE FROM results WHERE task_id=?1", [&r.task.task_id])?;
        self.save_work(r)?;
        self.owe_admission_hint(r);
        Ok(Decided::Taken(vec![]))
    }

    /// The tasks no one decided by `now_ms` (the delegated clock's `D`):
    /// Paused with their turn over, the time of their last change
    /// [`NO_DECISION_MS`] before it.
    pub fn never_decided(&self, now_ms: u64) -> Result<Vec<WorkRecord>> {
        self.tasks(
            &format!(
                "SELECT id,record,kind,status,reason,n,at_ms FROM work
                WHERE {UNDECIDED} AND at_ms<=?1"
            ),
            [now_ms.saturating_sub(NO_DECISION_MS)],
        )
    }
}
