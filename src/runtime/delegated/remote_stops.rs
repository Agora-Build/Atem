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
use crate::runtime::collab::{self, Sent, SentRow, To};
use crate::runtime::delegated::remote_send;
use anyhow::{Result, anyhow, bail};
use atem_client::host_mail::{EnvelopePlain, HostRef};

impl HostBridge {
    /// A cancel of `sent`, an item not finished on the host `to`, committed
    /// as the module docs say; nothing while an earlier one is on its way.
    fn remote_cancel(&self, sent: &Sent, to: &HostRef) -> Result<()> {
        let id = &sent.task_id;
        let store = self.work.store.as_ref().unwrap();
        if remote_send::cancelling(&store.db, id, &to.host_id)? {
            return Ok(());
        }
        let Some(now_d) = self.start_view().now_d_ms else {
            bail!("the delegated clock has no reading yet; see `atem status`");
        };
        let cancel = uuid::Uuid::new_v4().to_string();
        let lives = (now_d, now_d.saturating_add(hw::MAX_LIFETIME_MS));
        let plain = EnvelopePlain::Cancel { id: id.clone() };
        let bytes = self.with_sealer(|sealer| {
            remote_send::seal(sealer, sent, to, &cancel, lives, &plain).map_err(|why| anyhow!(why))
        })?;
        let Some(store) = self.outbox_store() else {
            bail!(delegated_send_pass::STORE_UNAVAILABLE);
        };
        let tx = store.immediate()?;
        remote_send::enqueue(&tx, id, &bytes, to, true)?;
        Ok(tx.commit()?)
    }

    /// The cancel of `row`, an item this host sent: at once, for `reason` (who
    /// asked), while its context is still published, or when it is for the
    /// people in Astation; else on each other host where it isn't finished, one
    /// that can't be sealed keeping none of the others back.
    pub(super) fn cancel_sent(&self, row: &SentRow, reason: &Reason) -> Result<()> {
        let id = &row.sent.task_id;
        let store = self.work.store.as_ref().unwrap();
        if row.publishing || row.sent.to == To::Astation {
            let tx = store.immediate()?;
            if row.publishing {
                collab::never_sent(&tx, id, reason)?;
            } else {
                collab::cancelled(&tx, id, "", reason)?;
            }
            return Ok(tx.commit()?);
        }
        let open = row.hosts.iter().filter(|(_, state)| !state.finished());
        let sealed: Vec<Result<()>> = open
            .map(|(host, _)| self.remote_cancel(&row.sent, host))
            .collect();
        sealed.into_iter().collect()
    }
}
