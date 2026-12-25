//! (`impl HostBridge`) `atem message cancel` of an item sent to another host
//! (the delegated host-work design II.4.4, II.7; host-work-v1 §11.5, "On the
//! sending host").
//!
//! - **When.** What the newest status says decides only what can't change:
//!   a cancel of a task it shows started or ended is refused.
//! - **What.** A `cancel` envelope of its own (a fresh id), sealed to the
//!   host's current key at the generation the item went to, signed at the
//!   committed head, made on `D` and alive while the item is (at most 24 h);
//!   its exact bytes enqueued in the put engine ([`Policy::Repeat`]) with its
//!   own delivery row, in one transaction, before any put. A cancel of the
//!   item that still stands is not sent again; the command says what
//!   happened ([`StopOutcome`]).
//! - **Until.** Put every 10 minutes until a status shows its effect (the
//!   task `cancelled`), the host refuses it by its own id (`busy`,
//!   `forbidden`), or it expires (`remote_send.rs`).
//!
//! A task is never completed from here: it completes on the host that ran
//! it, when its turn ends (designs/messages-and-tasks.md §8).
use super::*;
use crate::runtime::collab::Sent;
use crate::runtime::delegated::outbox::{self, Policy};
use crate::runtime::delegated::remote_send::{self, Standing};
use crate::runtime::delegated::results_back;
use crate::runtime::protocol::{RemoteStop, StopOutcome};
use anyhow::{Result, anyhow, bail};
use atem_client::host_mail::EnvelopePlain;

impl HostBridge {
    /// A cancel of `sent`, an item on another host, as the module docs say:
    /// its host and what became of it, once committed.
    pub(super) fn remote_cancel(&self, sent: &Sent) -> Result<RemoteStop> {
        let id = &sent.task_id;
        let store = self.work.store.as_ref().unwrap();
        // Only what the newest status shows and can't change ends it here.
        let state = results_back::remote_state(&store.db, id)?;
        if !matches!(state.as_str(), "" | "queued" | "blocked" | "submitting") {
            bail!(
                "task {id} on host {} is {state}; only a task that hasn't started can be cancelled",
                sent.host_id
            );
        }
        let said = |outcome| {
            Ok(RemoteStop {
                host: sent.host_id.clone(),
                outcome,
            })
        };
        match remote_send::stop_standing(&store.db, id)? {
            Standing::Pending => return said(StopOutcome::Pending),
            Standing::Done => return said(StopOutcome::Done),
            Standing::None => {}
        }
        let Some(now_d) = self.start_view().now_d_ms else {
            bail!("the delegated clock has no reading yet; see `atem status`");
        };
        if now_d >= sent.expires_at {
            bail!("task {id} expired");
        }
        let cancel = uuid::Uuid::new_v4().to_string();
        let plain = EnvelopePlain::Cancel { id: id.clone() };
        let bytes = self.with_sealer(|sealer| {
            remote_send::seal(sealer, sent, &cancel, now_d, &plain).map_err(|why| anyhow!(why))
        })?;
        let Some(store) = self.outbox_store() else {
            bail!(delegated_send_pass::STORE_UNAVAILABLE);
        };
        let tx = store.immediate()?;
        let n = outbox::enqueue(&tx, &bytes, &sent.to(), Policy::Repeat)?;
        remote_send::stop_row(&tx, sent, &cancel, n, now_d)?;
        tx.commit()?;
        said(StopOutcome::Sent)
    }
}
