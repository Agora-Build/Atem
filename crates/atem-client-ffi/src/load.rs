//! What is used of a host's machine (session-v1 R9.18) over
//! `atem_client::session::load`: the `load` message as an app reads it.
//! Vectors: `designs/protocol/fixtures/session/load-v1.json`.
use std::collections::HashMap;

use atem_client::session::load::Load;

use crate::error::{AtemError, Result};
use crate::items::session_data;

record! {
    /// What is used of a host's machine, in whole percent (0 to 100)
    /// (`load_read`). The host's newest one replaces the one before.
    pub struct MachineLoad {
        /// None: not known.
        pub cpu: Option<u8>,
        /// The CPU has been above 90 for five minutes without a break.
        pub cpu_long: bool,
        /// None: not known.
        pub memory: Option<u8>,
        /// By session id, the disk with that session's folder. One that
        /// isn't known isn't there.
        pub disks: HashMap<String, u8>,
    }
}

/// Reads a `load` from the message a `ClientEvent::Family` carries. A host
/// sends them, with no request, to a native member that may view: once after
/// its first `sessions`, then about once a minute.
///
/// A malformed one is `Invalid{malformed}`, its `detail` the field that
/// breaks its rule; JSON that isn't strict is `Invalid{not_strict_json}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn load_read(message_json: String) -> Result<MachineLoad> {
    let load = Load::from_data(&session_data(&message_json)?).map_err(AtemError::malformed)?;
    Ok(MachineLoad {
        cpu: load.cpu,
        cpu_long: load.cpu_long,
        memory: load.memory,
        disks: load.disks.into_iter().collect(),
    })
}
