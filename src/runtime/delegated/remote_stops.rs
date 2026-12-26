//! (`impl HostBridge`) The cancel of an item sent to another host (the
//! delegated host-work design II.4.4, II.7; host-work-v1 §11.5, "On the
//! sending host"): a `cancel` envelope of its own (a fresh id), sealed to the
//! host's current key at the generation the item went to, signed at the
//! committed head, made on `D` and alive 24 h (a Paused item's expiry may be
//! past, designs/messages-and-tasks.md §9); its exact bytes enqueued in the put engine, in one transaction, before any
//! put. It is put every 10 minutes until a receipt shows the item finished
//! (`remote_send.rs`), or it expires. The item's status doesn't change here:
//! the next receipt says what became of it.
use super::*;
use crate::runtime::collab::{Sent, SentRow};
use crate::runtime::delegated::remote_send;
use anyhow::{Result, anyhow, bail};
use atem_client::host_mail::EnvelopePlain;

impl HostBridge {
    /// A cancel of `sent`, an unfinished item on another host, committed as
    /// the module docs say; nothing while an earlier one is on its way.
    fn remote_cancel(&self, sent: &Sent) -> Result<()> {
        let id = &sent.task_id;
        let store = self.work.store.as_ref().unwrap();
        if remote_send::cancelling(&store.db, id)? {
            return Ok(());
        }
        let Some(now_d) = self.start_view().now_d_ms else {
            bail!("the delegated clock has no reading yet; see `atem status`");
        };
        let cancel = uuid::Uuid::new_v4().to_string();
        let lives = (now_d, now_d.saturating_add(hw::MAX_LIFETIME_MS));
        let plain = EnvelopePlain::Cancel { id: id.clone() };
        let bytes = self.with_sealer(|sealer| {
            remote_send::seal(sealer, sent, &cancel, lives, &plain).map_err(|why| anyhow!(why))
        })?;
        let Some(store) = self.outbox_store() else {
            bail!(delegated_send_pass::STORE_UNAVAILABLE);
        };
        let tx = store.immediate()?;
        remote_send::enqueue(&tx, id, &bytes, &sent.to(), true)?;
        Ok(tx.commit()?)
    }

    /// The cancel of `row`, an item this host sent to another host or whose
    /// context it still publishes (`by sender` then, at once); nothing for a
    /// finished one.
    pub(super) fn cancel_sent(&self, row: &SentRow) -> Result<()> {
        if row.publishing {
            let store = self.work.store.as_ref().unwrap();
            let tx = store.immediate()?;
            crate::runtime::collab::cancelled(&tx, &row.sent.task_id, &Reason::BySender)?;
            return Ok(tx.commit()?);
        }
        match &row.state {
            Some(state) if !state.finished() => self.remote_cancel(&row.sent),
            _ => Ok(()),
        }
    }
}
