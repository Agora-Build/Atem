//! The tasks' push hints, in the bridge (session-v1 R9.9, `task_status`,
//! feature `host.task_hints`; designs/offline-tasks.md §4.4): at each pass
//! the delegated native tasks admitted or settled since the last look
//! (`delegated::task_hints`), as committed, go to the r9 side, which signs
//! one hint to each task's sender device and resends it until the relay
//! acknowledges it.
use super::*;

impl HostBridge {
    /// One look, after the pass's host work and before its relay flush: the
    /// delegated native tasks admitted or settled since
    /// ([`Store::task_hint_changes`]) are handed to the r9 side
    /// (`R9Host::task_status`, which sends nothing while push is suppressed
    /// or its welcome lists no `host.task_hints`). Nothing is read while
    /// nothing is owed; a failed read is tried again at the next pass.
    pub(in crate::runtime) fn task_hint_pass(&mut self) {
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let Ok(facts) = store.task_hint_changes() else {
            return;
        };
        if facts.is_empty() {
            return;
        }
        self.r9_call(|r9, parts| {
            for fact in &facts {
                r9.task_status(fact, parts);
            }
        });
    }
}
