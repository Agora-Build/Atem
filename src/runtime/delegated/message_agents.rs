//! A message's agents on this host (designs/messages-and-tasks.md §3, §5,
//! §11), in the store.
//!
//! - **One row each.** A message is one row of `work`, as a task is: its
//!   content and its status. Once its agents are found (`target.rs`; the set
//!   is fixed then, [`Store::set_agents`]), each has a row of its own
//!   ([`WorkRecord::for_agent`]: the same sender, no content), and gets the
//!   message as a task gets its turn: the start check, an attempt, its receipt
//!   (`start.rs`, `attempts.rs`, `dispatch.rs`). An attempt that started ends
//!   it, Consumed: that agent took the message.
//! - **The message's status** follows from theirs ([`Store::follow_agents`]):
//!   Consumed once each took it; until then Delivered, with how many took it,
//!   or, while none did, what the first of them waits for. An agent whose
//!   process ended before it took the message is no longer one of them, and
//!   its row goes; with no row left the set is open again.
//! - **What ends a message** ends it on each agent that hasn't taken it
//!   ([`Store::stop_task`]): those rows go once the message is finished.
use super::effects::Followup;
use crate::runtime::host_work::{Store, WorkRecord};
use anyhow::Result;
use atem_client::session::items::{Kind, Reason, Status};
use rusqlite::Transaction;

impl WorkRecord {
    /// A message's row for one agent, still to be named.
    pub fn for_agent(&self) -> WorkRecord {
        let mut row = WorkRecord {
            agent: None,
            message: Some(self.task.task_id.clone()),
            ending: None,
            ..self.clone()
        };
        row.state = crate::runtime::host_work::State::new(Kind::Message);
        row.task.task_id = uuid::Uuid::new_v4().to_string();
        row.task.prompt.clear();
        row.task.context.clear();
        row
    }

    /// Sets its status from its `agents`' (those that left it apart):
    /// unchanged while one of them that is being stopped still may take it.
    fn follow(&mut self, agents: &[WorkRecord]) {
        let taken = agents
            .iter()
            .filter(|a| a.state.status == Status::Consumed)
            .count();
        let cancelled = agents
            .iter()
            .find(|a| a.state.status == Status::Cancelled)
            .and_then(|a| a.state.reason.clone());
        match agents.iter().find(|a| !a.state.finished()) {
            Some(_) if self.ending.is_some() => {}
            Some(_) if taken > 0 => self.state.set(Reason::TakenBy {
                k: taken as u32,
                n: agents.len() as u32,
            }),
            Some(first) => self.state.clone_from(&crate::runtime::host_work::State {
                n: self.state.n,
                at: self.state.at,
                ..first.state.clone()
            }),
            None if taken > 0 && taken == agents.len() => self.state.enter(Status::Consumed),
            None => {
                let reason = self.ending.clone().or(cancelled);
                self.state.set(reason.unwrap_or(Reason::NoAgentRunning));
            }
        }
    }
}

impl Store {
    /// The messages not finished, oldest first.
    pub fn waiting_messages(&self) -> Result<Vec<WorkRecord>> {
        self.tasks(
            "SELECT id,record,kind,status,reason,n,at_ms FROM work
            WHERE kind='message' AND status='delivered' AND message IS NULL ORDER BY rowid",
            [],
        )
    }

    /// The agents of the message `id`, in the order they were found; none
    /// until they are, and of a task.
    pub fn agents_of(&self, id: &str) -> Result<Vec<WorkRecord>> {
        self.tasks(
            "SELECT id,record,kind,status,reason,n,at_ms FROM work
            WHERE message=?1 ORDER BY rowid",
            [id],
        )
    }

    /// The agents of every message whose content is still kept
    /// (`open_records`), whether they took it or not.
    pub fn open_agents(&self) -> Result<Vec<WorkRecord>> {
        self.tasks(
            "SELECT w.id,w.record,w.kind,w.status,w.reason,w.n,w.at_ms
            FROM open_records o CROSS JOIN work w ON w.message=o.id
            WHERE o.kind='work' ORDER BY w.rowid",
            [],
        )
    }

    /// The row by which the session `session_id`, at its process
    /// `process_gen`, has the item `id`: a task's own, or the session's of a
    /// message.
    pub fn row_of(
        &self,
        id: &str,
        session_id: &str,
        process_gen: &str,
    ) -> Result<Option<WorkRecord>> {
        let mut rows = self.agents_of(id)?;
        if rows.is_empty() {
            rows.extend(self.work(id)?);
        }
        Ok(rows
            .into_iter()
            .find(|r| r.session_id() == session_id && r.process_gen() == process_gen))
    }

    /// The record with `r`'s text and context: the message's own for one of
    /// its agents, else `r`; none when a message's can't be read.
    pub fn content_of(&self, r: &WorkRecord) -> Result<Option<WorkRecord>> {
        match &r.message {
            Some(id) => self.work(id),
            None => Ok(Some(r.clone())),
        }
    }

    /// The agents of a message, found now: fixed.
    pub fn set_agents(&self, agents: &[WorkRecord]) -> Result<()> {
        let tx = self.immediate()?;
        for agent in agents {
            self.insert(agent)?;
        }
        Ok(tx.commit()?)
    }

    /// The message `r` as its agents have it now, written when that is
    /// another status or reason. `gone`: whether the process of an agent's
    /// session ended, whose row goes.
    pub fn follow_agents(
        &self,
        r: &mut WorkRecord,
        agents: Vec<WorkRecord>,
        gone: impl Fn(&WorkRecord) -> bool,
    ) -> Result<()> {
        let live = self.live_tasks()?;
        let (agents, gone): (Vec<_>, Vec<_>) = agents
            .into_iter()
            .partition(|a| a.state.finished() || live.contains(&a.task.task_id) || !gone(a));
        for agent in &gone {
            self.db
                .execute("DELETE FROM work WHERE id=?1", [&agent.task.task_id])?;
        }
        let before = r.state.clone();
        r.follow(&agents);
        match r.state == before {
            true => Ok(()),
            false => self.save_work(r),
        }
    }

    /// [`Store::stop_task`] of the message `r`: each of its agents that hasn't
    /// taken it is stopped, and it is Cancelled at once, or once those that
    /// may be taking it now are settled.
    pub(super) fn stop_message(
        &self,
        tx: &Transaction,
        r: &mut WorkRecord,
        reason: Reason,
    ) -> Result<Vec<Followup>> {
        let mut out = Vec::new();
        let mut agents = self.agents_of(&r.task.task_id)?;
        for agent in &mut agents {
            out.extend(self.stop_task(tx, agent, reason.clone())?);
        }
        r.ending.get_or_insert(reason);
        r.follow(&agents);
        self.save_work(r)?;
        Ok(out)
    }

    /// The message `r`'s agents that haven't taken it go, once it is
    /// finished; nothing for any other row.
    pub(in crate::runtime) fn drop_agents(&self, r: &WorkRecord) -> Result<()> {
        if r.state.kind == Kind::Message && r.message.is_none() {
            self.db.execute(
                "DELETE FROM work WHERE message=?1 AND status!='consumed'",
                [&r.task.task_id],
            )?;
        }
        Ok(())
    }
}
