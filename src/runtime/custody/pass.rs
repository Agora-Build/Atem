//! Unlock custody's plumbing in the bridge (#234, the custody plan's row
//! 7(c)): the copies handed to the Station link's custody puts each pass
//! and the answers they matched. The rotation driver (row 9) takes both
//! over; until then a debug build's `ATEM_TEST_CUSTODY_PUTS` hook hands
//! the copies and is told the answers (`test_hooks::custody_puts`), and a
//! release build has neither: nothing is put. Row 9 drops the hook, or
//! keeps it only on a test path that also writes the cred agent's write
//! log: beside the driver, a hook copy the Station stores would read as a
//! copy the host never wrote (an alarm, and `--again`).
use super::*;
use crate::runtime::custody::puts::Answered;

impl HostBridge {
    /// The copies to put this pass, before the Station step's calls go out
    /// (`station_pass_at`): the debug hook's files, while custody runs on
    /// the Station link.
    pub(in crate::runtime::host_bridge) fn custody_wanted(&mut self) {
        let Some(station) = self.station.as_mut().filter(|s| s.custody_on()) else {
            return;
        };
        for (file, bytes) in crate::runtime::test_hooks::custody_puts() {
            let put = atem_client::custody::CustodyObject::parse(&bytes)
                .map_err(|refusal| refusal.code().to_string())
                .and_then(|object| {
                    station
                        .custody
                        .put(&object)
                        .map_err(|e| e.code().to_string())
                });
            if let Err(error) = put {
                crate::runtime::test_hooks::custody_put_done(
                    &serde_json::json!({"file": file, "error": error}),
                );
            }
        }
    }

    /// An answer the custody puts matched (`Station::receive_stamped`):
    /// the debug hook's line for a put's answer; drained and unsolicited
    /// ones are only counted (the client's dump).
    pub(in crate::runtime::host_bridge) fn custody_answered(&mut self, answered: Answered) {
        let Answered::Put { slot, put, result } = answered else {
            return;
        };
        let mut line = serde_json::json!({
            "host_id": slot.host_id,
            "device_id": slot.device_id,
            "request_id": put.request_id,
            "outcome": result.outcome.as_str(),
        });
        if let Some(stored) = result.stored() {
            line["stored"] = String::from_utf8_lossy(stored).into_owned().into();
        }
        crate::runtime::test_hooks::custody_put_done(&line);
    }
}
