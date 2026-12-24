//! (`impl HostBridge`) `atem message cancel` of a task on another host (the
//! delegated host-work design II.4.4, II.7; host-work-v1 §11.5, "On the
//! sending host"; for a task no status of another host named, the command
//! is stage 1's).
//!
//! - **Which task.** A task id another host's status recorded for one of
//!   this host's messages (`remote_tasks`).
//! - **Who.** As stage 1 allows: the task's sending session, or the owner
//!   outside any session.
//! - **When.** What the newest status says decides only what can't change:
//!   a cancel of a task it shows started or ended is refused.
//! - **What.** A `cancel` envelope of its own (a fresh id), sealed to the
//!   host's current key at the generation the message went to, signed at
//!   the committed head, made on `D` and alive while its message is (at
//!   most 24 h); its exact bytes enqueued in the put engine
//!   ([`Policy::Repeat`]) with its own delivery row, in one transaction,
//!   before any put. A cancel of the task that still stands is not sent
//!   again; the command says what happened ([`StopOutcome`]).
//! - **Until.** Put every 10 minutes until a status shows its effect (the
//!   task `cancelled`), the host refuses it by its own id (`busy`,
//!   `forbidden`), or it expires (`remote_send.rs`).
//!
//! A task is never completed from here: it completes on the host that ran
//! it, when its turn ends (designs/messages-and-tasks.md §8).
use super::*;
use crate::runtime::delegated::outbox::{self, Policy};
use crate::runtime::delegated::remote_send::{self, Sealer};
use crate::runtime::delegated::results_back::{self, RemoteTask};
use crate::runtime::delegated::send_plan::{Me, signs};
use crate::runtime::protocol::{RemoteStop, StopOutcome};
use anyhow::{Result, bail};
use atem_client::host_mail::{EnvelopePlain, HostRef};
use rusqlite::OptionalExtension;

impl HostBridge {
    /// A cancel of the task `task_id` on another host, by `caller` (none:
    /// the owner), as the module docs say: its host and what became of it,
    /// once committed; `None` when no other host's task has that id, so
    /// stage 1's answer stands.
    pub(super) fn remote_cancel(
        &mut self,
        caller: Option<&SessionId>,
        task_id: &str,
    ) -> Result<Option<RemoteStop>> {
        let Some(store) = self.work.store.as_ref() else {
            return Ok(None);
        };
        let mut found = results_back::remote_task(&store.db, task_id)?;
        let task = match found.len() {
            0 => return Ok(None),
            1 => found.remove(0),
            _ => bail!("task id {task_id} names tasks on several hosts"),
        };
        self.remote_cancel_allowed(caller, &task)?;
        if let Some(why) = refused_now(&task) {
            bail!("task {task_id} on host {} {why}", task.host_id);
        }
        let said = |outcome| {
            Ok(Some(RemoteStop {
                host: task.host_id.clone(),
                outcome,
            }))
        };
        let store = self.work.store.as_ref().unwrap();
        match remote_send::stop_standing(&store.db, &task)? {
            remote_send::Standing::Pending => return said(StopOutcome::Pending),
            remote_send::Standing::Done => return said(StopOutcome::Done),
            remote_send::Standing::None => {}
        }
        let Some(now_d) = self.start_view().now_d_ms else {
            bail!("the delegated clock has no reading yet; see `atem status`");
        };
        if now_d >= task.expires_at {
            bail!("task {task_id}'s message expired");
        }
        let id = uuid::Uuid::new_v4().to_string();
        let plain = EnvelopePlain::Cancel {
            task_id: task.task_id.clone(),
        };
        let sealed = match self.seal_stop(&task, &id, &plain, now_d) {
            Ok(bytes) => bytes,
            Err(Sealing::Unavailable) => bail!(delegated_send_pass::SEAL_UNAVAILABLE),
            Err(Sealing::Refused(why)) => bail!(why),
        };
        let Some(store) = self.outbox_store() else {
            bail!(
                "host senders' outbox unavailable (the control feeds aren't loaded); see `atem status`"
            );
        };
        let to = HostRef {
            host_id: task.host_id.clone(),
            host_trust_gen: task.host_trust_gen,
        };
        let tx = store.immediate()?;
        let n = outbox::enqueue(&tx, &sealed, &to, Policy::Repeat)?;
        remote_send::stop_row(&tx, &task, &id, n, now_d)?;
        tx.commit()?;
        said(StopOutcome::Sent)
    }

    /// Whether `caller` may cancel `task`, as stage 1 allows (collaboration
    /// §10, "Who sees what"): the session that sent its message, or the
    /// owner outside any session.
    fn remote_cancel_allowed(&self, caller: Option<&SessionId>, task: &RemoteTask) -> Result<()> {
        let Some(caller) = caller else {
            return Ok(());
        };
        let store = self.work.store.as_ref().unwrap();
        let origin = store
            .db
            .query_row(
                "SELECT record FROM origins WHERE message_id=?1",
                [&task.message_id],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .and_then(|o| serde_json::from_str::<crate::runtime::collab::results::Origin>(&o).ok());
        let sender = origin
            .as_ref()
            .is_some_and(|o| o.target.session_id == caller.as_str());
        if !sender {
            bail!(
                "task {} is not one of this session's messages; only the session that sent it (or the owner, outside any session) cancels it",
                task.task_id
            );
        }
        Ok(())
    }

    /// `plain`, the cancel `id` of `task`, sealed now (`now_d`) to its
    /// host's current key at the generation its message went to, signed at
    /// the committed head: its exact bytes, or why it can't be sealed
    /// (now, or for good).
    fn seal_stop(
        &self,
        task: &RemoteTask,
        id: &str,
        plain: &EnvelopePlain,
        now_d: u64,
    ) -> std::result::Result<Vec<u8>, Sealing> {
        let (Some(list), Some(key)) = (self.send_list(), self.host_key.clone()) else {
            return Err(Sealing::Unavailable);
        };
        let host = self.work_host();
        let me = Me {
            host_id: &host.atem_device_id,
            atem_id: &host.atem_device_id,
            host_trust_gen: host.host_trust_gen,
        };
        signs(&list, me).map_err(Sealing::Refused)?;
        let sealer = Sealer {
            list: &list,
            me,
            account: &host.account_id,
            key: &key,
        };
        let to = HostRef {
            host_id: task.host_id.clone(),
            host_trust_gen: task.host_trust_gen,
        };
        // Alive while its message is, never more than a day from now.
        let expires_at = task
            .expires_at
            .min(now_d.saturating_add(hw::MAX_LIFETIME_MS));
        remote_send::seal(&sealer, &to, id, now_d, expires_at, plain).map_err(Sealing::Refused)
    }
}

/// Why a cancel isn't sealed: nothing can be sealed now (no committed list
/// or host key), or this one can't be, with why.
enum Sealing {
    Unavailable,
    Refused(String),
}

/// Why a cancel of `task` can't reach it whatever comes later, as its
/// newest status says (the module docs): none when it may still.
fn refused_now(task: &RemoteTask) -> Option<String> {
    let state = task.state.as_str();
    (!matches!(state, "queued" | "blocked" | "submitting"))
        .then(|| format!("is {state}; only a task that hasn't started can be cancelled"))
}
