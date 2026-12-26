//! The sending host's side of host senders in the bridge (the delegated
//! host-work design II.4.4, II.6; host-work-v1 §11.5): an item's envelope
//! sealed and enqueued in the transaction that accepts it
//! ([`super::remote_send`]).
//!
//! The puts ([`super::puts`]): each pass's tick (a put unanswered for 35 s
//! retired, expired rows), the due rows handed to the link with the
//! mailbox's calls, and the Station's answers written to the engine's
//! rows ([`super::outbox`]). Time is the delegated clock's `D`: with no
//! reading nothing is put, expired or answered.
//!
//! The outbox writes only while the store is this identity's (the mailbox
//! client's rule: the control feeds loaded for the committed device list
//! and the host's identity).
use super::*;
use crate::runtime::collab;
use crate::runtime::delegated::outbox;
use crate::runtime::delegated::puts::{Answer, MAX_LIVE_PUTS};
use crate::runtime::delegated::remote_send::{self, Sealer};
use crate::runtime::delegated::send_plan::Me;
use crate::runtime::delegated::station::Call;
use anyhow::{Result, bail};
use atem_client::host_mail::HostRef;
use atem_client::host_mail::mailbox::{MailboxToHost, PutRefusal};
use std::sync::atomic::{AtomicU64, Ordering};

/// Why an item's envelope can't be sealed now (no committed device
/// list or host key): a send is refused with it; a publication that
/// completed waits and is tried again.
pub(crate) const SEAL_UNAVAILABLE: &str =
    "host senders' outbox unavailable (no device list or host key); see `atem status`";

/// Why nothing goes to another host while the store isn't this identity's.
pub(crate) const STORE_UNAVAILABLE: &str =
    "host senders' outbox unavailable (the control feeds aren't loaded); see `atem status`";

impl HostBridge {
    /// The committed device list, when it serves.
    pub(super) fn send_list(&self) -> Option<std::sync::Arc<atem_client::membership::Membership>> {
        self.start_view()
            .list
            .clone()
            .filter(FeedStore::serves)
            .map(|l| l.membership)
    }

    /// The envelope of `sent` (accepted, its context frozen) to its host `to`,
    /// sealed and enqueued in the accepting transaction `tx`. With no
    /// committed list or host key, [`SEAL_UNAVAILABLE`].
    pub(super) fn remote_seal(
        &self,
        tx: &rusqlite::Transaction,
        sent: &crate::runtime::collab::Sent,
        to: &HostRef,
    ) -> Result<()> {
        self.with_sealer(|sealer| remote_send::commit_request(tx, sealer, sent, to))
    }

    /// What signs and seals now, given to `seal`; [`SEAL_UNAVAILABLE`] with
    /// no committed list or host key.
    pub(super) fn with_sealer<T>(&self, seal: impl FnOnce(&Sealer) -> Result<T>) -> Result<T> {
        let (Some(list), Some(key)) = (self.send_list(), self.host_key.as_ref()) else {
            bail!(SEAL_UNAVAILABLE);
        };
        let host = self.work_host();
        seal(&Sealer {
            list: &list,
            me: Me {
                host_id: &host.atem_device_id,
                host_trust_gen: host.host_trust_gen,
            },
            account: &host.account_id,
            key,
        })
    }

    /// The store the outbox writes: none while it isn't this identity's.
    pub(super) fn outbox_store(&self) -> Option<&Store> {
        self.mail_store().map(|(store, _)| store)
    }

    /// The pass's tick: a put unanswered for 35 s retired; rows past their
    /// expiry on `D` expired, an item with no receipt by then Cancelled,
    /// `expired` (designs/messages-and-tasks.md §10), and final rows' bytes
    /// pruned once a minute.
    pub(crate) fn outbox_tick(&mut self, now_mono: u64) {
        if let Some(station) = self.station.as_mut() {
            station.puts.tick(now_mono);
        }
        let Some(now) = self.start_view().now_d_ms else {
            return;
        };
        let prune = self
            .work
            .outbox_pruned_at
            .is_none_or(|at| at.elapsed() >= std::time::Duration::from_secs(60));
        let Some(store) = self.outbox_store() else {
            return;
        };
        let written = (|| -> Result<()> {
            let tx = store.db.unchecked_transaction()?;
            for n in outbox::expire(&tx, now)? {
                item_ends(&tx, n, &Reason::Expired)?;
            }
            tx.commit()?;
            if prune {
                outbox::prune(store, now)?;
            }
            Ok(())
        })();
        if prune {
            self.work.outbox_pruned_at = Some(std::time::Instant::now());
        }
        if let Err(error) = written {
            outbox_fault(error);
        }
    }

    /// This host's puts to hand the link now: its due rows on `D`, as many
    /// as may be live.
    pub(crate) fn outbox_outgoing(&mut self) -> Vec<Call> {
        let Some(now) = self.start_view().now_d_ms else {
            return Vec::new();
        };
        let host = self.work_host();
        let me = HostRef {
            host_id: host.atem_device_id,
            host_trust_gen: host.host_trust_gen,
        };
        let live = match self.station.as_ref() {
            Some(station) => station.puts.live_rows(),
            None => return Vec::new(),
        };
        let Some(place) = self.outbox_place() else {
            return Vec::new();
        };
        let due = match self
            .outbox_store()
            .map(|store| outbox::due(store, &me, now, place, &live, MAX_LIVE_PUTS))
        {
            Some(Ok(due)) => due,
            Some(Err(error)) => {
                outbox_fault(error);
                return Vec::new();
            }
            None => return Vec::new(),
        };
        let Some(station) = self.station.as_mut() else {
            return Vec::new();
        };
        let puts: Vec<Call> = station
            .puts
            .take(due, place)
            .into_iter()
            .map(Call::MailboxPut)
            .collect();
        // Rows whose bytes no longer read leave the due rows (refused).
        let unreadable = station.puts.take_unreadable();
        if let Some(store) = self.outbox_store() {
            for n in unreadable {
                let written = (|| -> Result<()> {
                    let tx = store.immediate()?;
                    if outbox::unreadable(&tx, n)? {
                        item_ends(&tx, n, &Reason::NotAccepted)?;
                    }
                    Ok(tx.commit()?)
                })();
                if let Err(error) = written {
                    outbox_fault(error);
                }
            }
        }
        puts
    }

    /// Where a put goes now: the link generation and the committed
    /// device-list head (none without a link).
    fn outbox_place(&self) -> Option<outbox::Place> {
        let link_gen = self.station.as_ref()?.link()?.link_gen;
        let head_seq = self.send_list().map_or(0, |list| list.head().seq);
        Some(outbox::Place { link_gen, head_seq })
    }

    /// The Station's answer to a put: written to its row when it answers a
    /// live put, on `D` (with no reading, or a write that fails, the row
    /// stays due: put again, harmless), with what it says of the item: Relayed
    /// once stored; Cancelled when it never takes the envelope.
    pub(crate) fn outbox_answer(&mut self, answer: MailboxToHost) {
        let Some(station) = self.station.as_mut() else {
            return;
        };
        let (n, code) = match &answer {
            MailboxToHost::Stored(stored) => (station.puts.on_stored(stored), None),
            MailboxToHost::PutRefused(refused) => {
                (station.puts.on_refused(refused), Some(refused.code))
            }
            _ => return,
        };
        // `place`: where the put went, not where the link is now.
        let Answer::Row(n, place) = n else {
            return;
        };
        // On `D` only: with no reading the row stays as it is (due again,
        // put again: harmless).
        let Some(now) = self.start_view().now_d_ms else {
            return;
        };
        let Some(store) = self.outbox_store() else {
            return;
        };
        let written = (|| -> Result<()> {
            let tx = store.immediate()?;
            match (&answer, code) {
                (MailboxToHost::Stored(stored), _) => {
                    outbox::stored(&tx, n, now)?;
                    if let Some((id, host)) = remote_send::item_of(&tx, n)? {
                        collab::relayed(&tx, &id, &host, stored.online)?;
                    }
                }
                (_, Some(code)) if outbox::refused(&tx, n, code, now, place)? => {
                    let reason = match code {
                        PutRefusal::Expired => Reason::Expired,
                        _ => Reason::NotAccepted,
                    };
                    item_ends(&tx, n, &reason)?;
                }
                _ => {}
            }
            Ok(tx.commit()?)
        })();
        if let Err(error) = written {
            outbox_fault(error);
        }
    }
}

/// The envelope of the engine's row `n` never reaches its host any more: when
/// it is an item's request, the item is Cancelled there for `reason`.
fn item_ends(tx: &rusqlite::Transaction, n: i64, reason: &Reason) -> Result<()> {
    if let Some((id, host)) = remote_send::item_of(tx, n)? {
        collab::cancelled(tx, &id, &host, reason)?;
        remote_send::settle(tx, &id, &host, true)?;
    }
    Ok(())
}

/// A runtime.log line for an outbox write that failed: the first, then at
/// powers of two.
fn outbox_fault(error: anyhow::Error) {
    static FAULTS: AtomicU64 = AtomicU64::new(0);
    let n = FAULTS.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_power_of_two() {
        eprintln!("atem runtime: host senders' outbox not written ({error:#}) ({n} so far)");
    }
}
