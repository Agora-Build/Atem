//! The push hints of items, in the bridge (session-v1 R9.9): at each pass the
//! natives' tasks admitted or settled since the last look (`task_status`,
//! feature `host.task_hints`; designs/offline-tasks.md §4.4), and the messages
//! recorded for the people in Astation (`astation_message`;
//! designs/messages-and-tasks.md §4.3), as committed (`delegated::task_hints`),
//! go to the r9 side, which signs the hints and resends each until the relay
//! acknowledges it.
use super::*;

impl HostBridge {
    /// One look, after the pass's host work and before its relay flush: what
    /// is owed since ([`Store::task_hint_changes`], [`Store::astation_hints`])
    /// is handed to the r9 side, which sends nothing while push is suppressed
    /// or its welcome lists no `host.task_hints`. Nothing is read while
    /// nothing is owed; a failed read is tried again at the next pass.
    pub(in crate::runtime) fn task_hint_pass(&mut self) {
        let Some(store) = self.work.store.as_ref() else {
            return;
        };
        let (Ok(facts), Ok(messages)) = (store.task_hint_changes(), store.astation_hints()) else {
            return;
        };
        if facts.is_empty() && messages.is_empty() {
            return;
        }
        self.r9_call(|r9, parts| {
            for fact in &facts {
                r9.task_status(fact, parts);
            }
            for message in &messages {
                r9.astation_message(message, parts);
            }
        });
    }
}
