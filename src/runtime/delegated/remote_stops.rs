//! (`impl HostBridge`) A person's decision about an item sent to another host
//! (designs/messages-and-tasks.md §4.1, §9; host-work-v1 §11.5, "On the
//! sending host"): an envelope of its own, whose id is the `request_id` it
//! was asked under (a fresh one for a cancel), sealed to the host's current
//! key at the generation the item went to, signed at the committed head, made
//! on `D` and alive 24 h (a Paused item's expiry may be past); its exact bytes
//! enqueued in the put engine, in one transaction, before any put. It is put
//! every 10 minutes until a receipt shows its effect (`remote_send.rs`), or it
//! expires. The item's status doesn't change here: the next receipt says what
//! became of it.
use super::*;
use crate::runtime::collab::{Sent, SentRow};
use crate::runtime::delegated::decisions::Decision;
use crate::runtime::delegated::remote_send;
use anyhow::{Result, anyhow, bail};

impl HostBridge {
    /// `decision` about `sent`, on another host, committed as the module docs
    /// say.
    fn remote_decide(&self, sent: &Sent, decision: Decision, request_id: &str) -> Result<()> {
        let id = &sent.task_id;
        let Some(now_d) = self.start_view().now_d_ms else {
            bail!("the delegated clock has no reading yet; see `atem status`");
        };
        let lives = (now_d, now_d.saturating_add(hw::MAX_LIFETIME_MS));
        let plain = decision.plain(id.clone());
        let bytes = self.with_sealer(|sealer| {
            remote_send::seal(sealer, sent, request_id, lives, &plain).map_err(|why| anyhow!(why))
        })?;
        let Some(store) = self.outbox_store() else {
            bail!(delegated_send_pass::STORE_UNAVAILABLE);
        };
        let tx = store.immediate()?;
        remote_send::enqueue(&tx, id, &bytes, &sent.to(), Some(decision))?;
        Ok(tx.commit()?)
    }

    /// `decision`, asked under `request_id`, about `row`, an item this host
    /// sent to another host: nothing more while the same one is on its way or
    /// was asked before. A cancel of a finished item changes nothing; one
    /// whose context this host still publishes is Cancelled here at once.
    /// False for a Resume or a Done of an item that, as its receipts say,
    /// isn't Paused with its turn over.
    pub(super) fn decide_sent(
        &self,
        row: &SentRow,
        decision: Decision,
        request_id: &str,
    ) -> Result<bool> {
        let id = &row.sent.task_id;
        let store = self.work.store.as_ref().unwrap();
        let cancel = decision == Decision::Cancel;
        if cancel && row.publishing {
            let tx = store.immediate()?;
            crate::runtime::collab::cancelled(&tx, id, &Reason::BySender)?;
            tx.commit()?;
            return Ok(true);
        }
        if remote_send::decided(&store.db, id, decision, request_id)? {
            return Ok(true);
        }
        let applies = row.state.as_ref().is_some_and(|state| match cancel {
            true => !state.finished(),
            false => state.undecided(),
        });
        if applies {
            self.remote_decide(&row.sent, decision, request_id)?;
        }
        Ok(applies || cancel)
    }
}
