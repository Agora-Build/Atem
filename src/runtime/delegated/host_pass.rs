//! Host senders' device-list effects in the bridge (`designs/projects.md`
//! section 6): each pass, the entries of the committed device list after
//! host-work's applied `seq` reach host senders' tasks
//! ([`host_senders::list_effects`]) in one transaction with the new applied
//! `seq`; what they ask after the commit (a live attempt's withdrawal, the
//! interrupt intents) goes with the control records' followups
//! (`effects_pass`). At a start that is before the recovery of delegated
//! tasks, so a crash between an entry's commit and its effects is replayed
//! before anything is dispatched and ahead of the recovery's interrupt-intent
//! step (design I.6.2). The applied `seq` goes into the start view once
//! written or read: until it reaches the committed head, a host sender's task
//! doesn't start (`StartView::host_effects_at`), since a project entry is
//! judged on the list as of that entry, and the head alone may cover a task an
//! entry before it stopped (the owner's decision, 2026-11-22).
//!
//! Nothing runs while the device list doesn't serve (frozen, held, faulted,
//! gone: the start check fails or holds every delegated task then), with a
//! receipt-database fault, or on a store bound to another identity. A list
//! held at an action this build doesn't know still gets the effects of the
//! entries it committed before that one.
use super::*;
use crate::runtime::delegated::effects::Followup;
use crate::runtime::delegated::host_senders;
use crate::runtime::delegated::start::Event;
use crate::session_protocol::membership::ListState;

impl HostBridge {
    /// See the module doc. A store error is a receipt-database fault.
    pub(crate) fn host_senders_pass(&mut self) {
        if self.work.error {
            return;
        }
        self.sync_list_view();
        let Some(list) = self.start_view().list.clone() else {
            return;
        };
        // The entries before a held unknown action are committed
        // (`designs/projects.md` section 8): their effects apply.
        let committed = ListState {
            needs_update: false,
            ..list.clone()
        };
        if !FeedStore::serves(&committed) {
            return;
        }
        let identity = self.work_host();
        let head = list.membership.head();
        let key = (identity.clone(), head.seq, head.hash);
        if self.work.host_applied.as_ref() == Some(&key) {
            return;
        }
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        if !matches!(store.bound(), Ok(Some(bound)) if bound == identity) {
            return;
        }
        let genesis = list.membership.genesis_hash();
        let done = (|| -> anyhow::Result<(u64, Vec<Followup>)> {
            let after = host_senders::applied_seq(&store.db, &genesis)?;
            if after >= head.seq {
                return Ok((after, Vec::new()));
            }
            // The entries' effects and host-work's applied `seq`, in one
            // transaction: a crash before its commit replays both.
            let tx = store.immediate()?;
            let followups = host_senders::list_effects(
                store,
                &tx,
                &list.membership,
                &identity.atem_device_id,
                after,
            )?;
            host_senders::set_applied_seq(&tx, &genesis, head.seq)?;
            tx.commit()?;
            Ok((head.seq, followups))
        })();
        match done {
            Ok((applied, followups)) => {
                // A live attempt's stop is on its record; the view's copy of
                // it is told too (below), so the session host's check at
                // `executing` refuses it.
                let stopped: Vec<(String, Event)> = followups
                    .iter()
                    .filter_map(|followup| match followup {
                        Followup::Withdraw {
                            attempt_id, then, ..
                        } => Some((attempt_id.clone(), *then)),
                        _ => None,
                    })
                    .collect();
                self.work.followups.extend(followups);
                self.work.host_applied = Some(key);
                let mut view = self.start_view();
                for (attempt_id, event) in stopped {
                    view.list_stop(&attempt_id, event);
                }
                // Host senders' tasks start once it reaches
                // the head the start view shows (`StartView::host_effects_at`).
                view.host_applied = Some((genesis, applied));
                drop(view);
            }
            Err(error) => {
                eprintln!(
                    "atem runtime: host senders' device-list effects couldn't be written ({error:#})"
                );
                self.work_fail();
            }
        }
    }
}
