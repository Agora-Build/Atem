//! Unlock custody's r9 carrier in the bridge (#234, the custody plan's row
//! 11; `custody::carrier` decides, this hands it the r9 host's calls and
//! gives the r9 host what it decided). Each pass, before the relay flush:
//! the unlocks' expiry and hints (an unlock's first hints only while Atem's
//! link carries relay messages, within 120 s of its request), a custodian
//! promoted mid-unlock and the relay's acknowledgments told to the shared
//! record, then the custodians' `unlock_get` and `unlock_answer` answered
//! (a grant's `unlock_result` once the cred agent judged it, off the pass).
//! While custody doesn't run (no list pinned) the welcome
//! doesn't list `host.unlock` and no call reaches here; an operation's run
//! then has the Astation link alone.
use super::*;
use crate::runtime::custody::carrier::HintAction;
use atem_client::push::UnlockPlain;

impl HostBridge {
    /// The shared unlock record the `atem cred unlock` operation moves (the
    /// runtime's `OpEnv`'s): the r9 path joins its run.
    pub fn set_unlocks(&mut self, unlocks: crate::runtime::custody::unlock::Unlocks) {
        self.unlock.set_unlocks(unlocks);
    }

    /// The r9 carrier's pass (the module docs).
    pub(in crate::runtime::host_bridge) fn unlock_pass(&mut self) {
        let calls = self.r9.take_unlock_calls();
        if calls.is_empty() && self.unlock.idle() {
            return;
        }
        let host = host_now();
        let link_up = self.r9_link.is_some() && self.r9.relay_up();
        let serving = self.custody_runs();
        for action in self.unlock.hint_actions(host.wall_ms, link_up, serving) {
            match action {
                HintAction::Open {
                    unlock_id,
                    request_hash,
                    created_at,
                } => {
                    let plain = UnlockPlain { request_hash };
                    let opened = self.r9_call(|r9, parts| {
                        r9.episode_opened(&unlock_id, created_at, plain, &[], parts)
                    });
                    self.unlock.opened(&unlock_id, opened);
                }
                HintAction::Close { unlock_ids, reason } => {
                    self.r9_call(|r9, parts| {
                        r9.episodes_closed::<UnlockPlain, _>(&unlock_ids, reason, parts)
                    });
                }
            }
        }
        for (unlock_id, custodians) in self.r9.take_unlock_hinted() {
            self.unlock.unlocks.hinted_for(&unlock_id, custodians);
        }
        let mut delivered = self.r9.episodes_delivered::<UnlockPlain>();
        delivered.retain(|(_, custodians)| !custodians.is_empty());
        let delivered: Vec<String> = delivered.into_iter().map(|(id, _)| id).collect();
        if !delivered.is_empty() {
            self.unlock.unlocks.delivered_for(&delivered);
        }
        let mut replies = Vec::new();
        for call in calls {
            replies.extend(self.unlock.call(call, host.wall_ms));
        }
        replies.extend(self.unlock.poll());
        for reply in replies {
            self.r9
                .unlock_reply(&reply.attachment, &reply.bytes, host.mono_ms);
        }
    }
}
