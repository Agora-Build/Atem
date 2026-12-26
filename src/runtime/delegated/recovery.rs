//! Recovery of the tasks at a start (host-work-v1 §11.6 "Restart";
//! session-v1 R9.14 item 6): before host-work dispatches anything, once per
//! store, in this order.
//!
//! 1. **Identity.** The store is bound to this host's identity; one bound
//!    to another was moved aside first (`work_store_ready`, hosting §9).
//! 2. **The session journal**, recovered earlier in the same pass
//!    (`SessionHost::recover`): host-work's `accepted` requests were rejected
//!    `withdrawn at recovery`, and its `executing` prompts handed to the
//!    reconciliation of their adopted chats, whose decision this step reads
//!    from the receipts, never deciding it again. A journal that halted at
//!    its start resolved nothing: an attempt it still shows `accepted` stays
//!    live, and nothing starts until the restart that withdraws it.
//! 3. **Pending interrupt intents** are carried out (`carry_out_intents`,
//!    design I.5.7): an attempt not yet `executing` is withdrawn, a turn the
//!    start's reconciliation rebound is interrupted once more, one still
//!    being reconciled keeps its intent pending (its chat hasn't arrived: the
//!    next passes carry it out once it is rebound), and a turn that ended
//!    makes it do nothing.
//! 4. **Reconcile** every task with an attempt, the start view made current
//!    first (the device list, `runtime.toml`, the standings, the project
//!    scopes, a reading of the delegated clock): a live attempt is settled
//!    from its receipt, a task in its turn follows its receipt, exactly as
//!    every scheduling pass does it (`dispatch.rs`). Nothing is submitted
//!    here, and an ended attempt's id never is again (`Store::may_submit`).
//!    A task still waiting is the first pass's, which looks at its expiry
//!    and its sender before anything else.
//! 5. **Gates closed**: every Station's revocation gate. A native's own
//!    caught-up channel was carried in this run, so it still opens its own.
use super::*;

/// One step of the recovery, in its order: the log the tests read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RecoveryStep {
    /// 1: the identity the store is bound to.
    Identity(HostTarget),
    /// 2: the session journal recovered (`halted`: its start resolved
    /// nothing, so nothing starts until the restart).
    SessionJournal { halted: bool },
    /// 3: the interrupt intents carried out: their tasks, oldest first.
    PendingIntents(Vec<String>),
    /// 4: each task the step reconciled, as it left it.
    Reconcile(Vec<(String, host_work::State)>),
    /// 5: every Station's gate closed.
    GatesClosed,
}

impl HostBridge {
    /// The start's recovery of the tasks (see the module doc): its
    /// steps. Run once a store is bound, after the session journal's
    /// recovery and before anything is dispatched; an error is a receipt
    /// database fault.
    pub(super) fn recover_delegated(&mut self, cx: &mut Cx) -> anyhow::Result<Vec<RecoveryStep>> {
        let mut steps = vec![
            RecoveryStep::Identity(self.work_host()),
            RecoveryStep::SessionJournal {
                halted: self.host.journal_halted(),
            },
        ];
        // Step 3, after the session journal's start and the reconciliation
        // of host-work's executing prompts with their adopted chats so far
        // (`reconcile_host_work`, earlier in this tick): an attempt still
        // reconciled keeps its intent pending.
        steps.push(RecoveryStep::PendingIntents(self.carry_out_intents(cx)?));
        // The start view current before any start condition is read.
        self.refresh_start_view();
        let now_d = self.take_reading();
        let mut reconciled = Vec::new();
        for mut r in self.work.store.as_ref().unwrap().active_tasks()? {
            let id = r.task.task_id.clone();
            let live = self.work.store.as_ref().unwrap().live_attempt(&id)?;
            if let Some(attempt) = live {
                self.settle_attempt(&mut r, &attempt, now_d, cx)?;
            } else if r.state.in_turn() {
                self.follow_receipt(&mut r, cx)?;
            } else {
                continue;
            }
            reconciled.push((id, r.state));
        }
        steps.push(RecoveryStep::Reconcile(reconciled));
        self.feeds_restart();
        steps.push(RecoveryStep::GatesClosed);
        Ok(steps)
    }
}
