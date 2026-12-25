//! What a control record does to the tasks the host holds (the
//! delegated host-work design I.5.5 to I.5.7, I.5.9; host-work-v1 §11.1
//! "Application and per-effect results", §11.6): the actions a record's
//! application gives (`Applied::actions`, a re-verified pending record's
//! too), carried out by [`act`] in the record's own transaction (the feed
//! store's `FeedTx`, with the touched parts and the scan cursor), so the
//! record's effects, its intents and the cursor commit together; what can
//! only be done once that transaction committed, the bridge does after the
//! commit ([`Followup`]).
//!
//! - **Revoke** (I.5.5 step 2). Every waiting task of the principal is
//!   Cancelled, `sender removed`. A task whose attempt is live (it may wait
//!   `accepted`, or have reached `executing` a moment ago) isn't settled
//!   here: its withdrawal is asked ([`Followup::Withdraw`], I.5.6), and the
//!   task settles from the withdrawal's result in a following transaction:
//!   Cancelled when the attempt never ran, running when it reached
//!   `executing`. So a task never shows Cancelled while its turn runs
//!   (VII.A test 21). A started task goes on. The principal is fenced
//!   through session-v1's §H once, whether or not it has attachments
//!   ([`Followup::Fence`]: its `control_gen` raised, each attachment it has
//!   closed; host-work-v1 §11.1), and its later requests are refused, by
//!   the bridge, from the committed standings.
//! - **Interrupt** (step 3, I.5.7). Each task of the principal whose turn may
//!   run, or whose attempt is live, is stopped for the same reason
//!   ([`Store::stop_task`]): the intents are carried out at once after the
//!   commit ([`Followup::Stop`]), and each scheduling pass until done. A task
//!   Paused with its turn over has nothing to interrupt and stays as it is.
//! - **Hold** (step 4). The principal's waiting tasks get `sender on hold`; a
//!   live attempt's withdrawal is asked, and its task gets it from there. A
//!   hold doesn't hold the session (§11.6). Its session-v1 fence
//!   (host-work-v1 §11.1, reversible) is asked after the commit
//!   ([`Followup::HoldFence`]), for every hold applied, so it runs before
//!   the record's result goes even when a release in the same page or pass
//!   lifted it, or the control state is still unchecked. The bridge's
//!   refusal of the held service's `hello`s follows the committed standings
//!   (`HostBridge::sync_held`), which also write a fence a crash lost.
//! - **Release** (step 4) and **cover** (step 5) write nothing here: the
//!   start check reads both from the standings at each pass, so a held
//!   task waits for its agent again, and a covered principal's gate is open.
//!
//! No control record names a host principal or a browser grant: their stops
//! are the device list's own effects (`host_senders::list_effects`).
use crate::runtime::host_work::Store;
use anyhow::Result;
use atem_client::control::HostAction;
use atem_client::session::items::{Reason, Status};
use rusqlite::Transaction;

/// What a record's effects ask of the bridge once their transaction
/// committed (none of it is in the record's transaction: the session host
/// isn't the store).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Followup {
    /// Task `task_id`'s live attempt `attempt_id` is withdrawn in the session
    /// host (I.5.6), and the task settles from the withdrawal in a following
    /// transaction: `then` (`sender removed` for a revoke, `sender on hold`
    /// for a hold) when the attempt never ran; running when it reached
    /// `executing`.
    Withdraw {
        task_id: String,
        attempt_id: String,
        then: Reason,
    },
    /// Attempt `attempt_id`'s task ends for the Cancelled `reason`, its
    /// intent written ([`Store::stop_task`]): the start check is told, and
    /// the intents are carried out at once.
    Stop { attempt_id: String, reason: Reason },
    /// `principal` was revoked: session-v1's §H fence, once, whether or not
    /// it has attachments (its `control_gen` raised, each attachment it has
    /// fenced).
    Fence { principal: String },
    /// `principal` was held: session-v1's §H fence when the session host
    /// knows it (an attachment, a lease, accepted work or `control`), each
    /// attachment closed after `busy`, `paused`; reversible (a release
    /// admits its next `hello`). Carried out at once, before the record's
    /// result goes, whether or not a later record released it.
    HoldFence { principal: String },
}

/// Carries out `actions` (one record's, in its order) on the tasks
/// `store` holds, in `tx`, the record's own transaction (the feed
/// store's `FeedTx`): the tasks' states and the intents are written there;
/// what must wait for its commit is returned ([`Followup`]). An error fails
/// the transaction: nothing of the record applies, and it is applied again
/// to the state kept.
pub fn act(store: &Store, tx: &Transaction, actions: &[HostAction]) -> Result<Vec<Followup>> {
    let mut out = Vec::new();
    for action in actions {
        match action {
            HostAction::Revoke(principal) => {
                wait_or_end(store, principal, Reason::SenderRemoved, &mut out)?;
                out.push(Followup::Fence {
                    principal: principal.clone(),
                });
            }
            HostAction::Hold(principal) => {
                wait_or_end(store, principal, Reason::SenderOnHold, &mut out)?;
                out.push(Followup::HoldFence {
                    principal: principal.clone(),
                });
            }
            HostAction::Interrupt { principal, .. } => {
                for mut r in store.unfinished(Some(principal))? {
                    if r.state.status == Status::Delivered || r.state.in_turn() {
                        out.extend(store.stop_task(tx, &mut r, Reason::SenderRemoved)?);
                    }
                }
            }
            HostAction::Release(_) | HostAction::Cover { .. } => {}
        }
    }
    Ok(out)
}

/// `principal` was revoked or held (`reason`): its waiting tasks take the
/// reason now; one with a live attempt gets its withdrawal asked; a started
/// one goes on.
fn wait_or_end(
    store: &Store,
    principal: &str,
    reason: Reason,
    out: &mut Vec<Followup>,
) -> Result<()> {
    for mut r in store.unfinished(Some(principal))? {
        if r.state.status != Status::Delivered {
            continue;
        }
        if let Some(attempt) = store.live_attempt(&r.task.task_id)? {
            out.push(Followup::Withdraw {
                task_id: r.task.task_id.clone(),
                attempt_id: attempt.attempt_id,
                then: reason.clone(),
            });
            continue;
        }
        r.state.set(reason.clone());
        store.save_work(&mut r)?;
    }
    Ok(())
}
