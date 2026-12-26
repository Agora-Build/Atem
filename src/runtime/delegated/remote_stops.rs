//! (`impl HostBridge`) A person's decision about an item sent to other hosts
//! (designs/messages-and-tasks.md §4.1, §9; host-work-v1 §11.5, "On the
//! sending host"): an envelope of its own to each host it is about, whose id
//! is the `request_id` it was asked under (a fresh one for a cancel), sealed to
//! the host's current key at the generation the item went to, signed at the
//! committed head, made on `D` and alive 24 h (a Paused item's expiry may be
//! past); its exact bytes enqueued in the put engine, in one transaction,
//! before any put. It is put every 10 minutes until a receipt shows its effect
//! (`remote_send.rs`), or it expires. The item's status doesn't change here:
//! the next receipt says what became of it.
use super::*;
use crate::runtime::collab::{self, Sent, SentRow, To};
use crate::runtime::delegated::decisions::Decision;
use crate::runtime::delegated::remote_send;
use anyhow::{Result, anyhow, bail};
use atem_client::host_mail::HostRef;

impl HostBridge {
    /// `decision` about `sent`, on the host `to`, committed as the module docs
    /// say.
    fn remote_decide(
        &self,
        sent: &Sent,
        to: &HostRef,
        decision: Decision,
        request_id: &str,
    ) -> Result<()> {
        let id = &sent.task_id;
        let Some(now_d) = self.start_view().now_d_ms else {
            bail!("the delegated clock has no reading yet; see `atem status`");
        };
        let lives = (now_d, now_d.saturating_add(hw::MAX_LIFETIME_MS));
        let plain = decision.plain(id.clone());
        let bytes = self.with_sealer(|sealer| {
            remote_send::seal(sealer, sent, to, request_id, lives, &plain)
                .map_err(|why| anyhow!(why))
        })?;
        let Some(store) = self.outbox_store() else {
            bail!(delegated_send_pass::STORE_UNAVAILABLE);
        };
        let tx = store.immediate()?;
        remote_send::enqueue(&tx, id, &bytes, to, Some(decision))?;
        Ok(tx.commit()?)
    }

    /// `decision`, asked under `request_id`, about `row`, an item this host
    /// sent. A cancel is at once, for `reason` (who asked), while its context is
    /// still published, or when it is for the people in Astation; else each
    /// other host where the decision applies gets it (a cancel: where the item
    /// isn't finished), nothing more while the same one is on its way there or
    /// was asked before, one that can't be sealed keeping none of the others
    /// back.
    /// False for a Resume or a Done of an item that, as its receipts say,
    /// isn't Paused with its turn over.
    pub(super) fn decide_sent(
        &self,
        row: &SentRow,
        decision: Decision,
        reason: &Reason,
        request_id: &str,
    ) -> Result<bool> {
        let id = &row.sent.task_id;
        let store = self.work.store.as_ref().unwrap();
        let cancel = decision == Decision::Cancel;
        if cancel && (row.publishing || matches!(row.sent.to, To::Astation { .. })) {
            let tx = store.immediate()?;
            if row.publishing {
                collab::never_sent(&tx, id, reason)?;
            } else {
                collab::cancelled(&tx, id, "", reason)?;
            }
            tx.commit()?;
            return Ok(true);
        }
        let mut holds = cancel;
        let mut sealed = Vec::new();
        for (host, state) in &row.hosts {
            if remote_send::decided(&store.db, id, &host.host_id, decision, request_id)? {
                holds = true;
            } else if match cancel {
                true => !state.finished(),
                false => state.undecided(),
            } {
                holds = true;
                sealed.push(self.remote_decide(&row.sent, host, decision, request_id));
            }
        }
        sealed.into_iter().collect::<Result<()>>()?;
        Ok(holds)
    }
}
