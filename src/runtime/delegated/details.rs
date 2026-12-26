//! The `detail` texts of a launch, exactly as host-work-v1 §11.6 "Details"
//! gives them: display text clients don't parse. A test compares them with
//! the table, byte for byte. (A task has no detail: its reason is
//! `atem_client::session::items::Reason`.)

/// `failed`: a `revoke` record, or an R9 removal.
pub const SENDER_REVOKED: &str = "sender revoked";
/// `failed`: the current grant no longer covers the launch.
pub const AUTHORIZATION_NARROWED: &str = "sender's authorization narrowed";
/// `failed`: its profile, or its workspace, is no longer the one it was
/// approved for.
pub const PROFILE_CHANGED: &str = "profile changed";
/// `failed`: a frozen, faulted or held device list.
pub const AUTHORITY_CHANGED: &str = "sender's authority changed";
/// `failed`: still waiting at the spawn boundary at its expiry
/// (`start::launch_check`).
pub const EXPIRED_BEFORE_THE_SPAWN: &str = "expired before the spawn";
/// It waits (only logged): the sender is held (a `hold` record).
pub const PAUSED: &str = "paused";
/// It waits: the revocation gate is closed; `atem status` shows it too.
pub const REVOCATIONS_NOT_YET_CHECKED: &str = "revocations not yet checked";
/// It waits: the last carriage or fetch stopped at a deferred entry, or
/// the list is held at an action this build doesn't know
/// (designs/projects.md §8); `atem status` shows it too.
pub const DEVICE_LIST_UPDATE_PENDING: &str = "device list update pending";
/// It waits: the session journal halted with the device list usable; the
/// session host's own text (session-v1 §I), until the restart.
pub use crate::session_protocol::host::DETAIL_JOURNAL_HALTED as JOURNAL_HALTED;

#[cfg(test)]
mod tests {
    use super::*;

    /// host-work-v1, whose §11.6 "Details" table these texts are.
    const CONTRACT: &str = include_str!("../../../designs/protocol/atem-host-work-v1.md");

    /// Every text here is the table's, byte for byte, in the table's order
    /// and under its state; and the table has no other.
    #[test]
    fn details_match_the_contract_table() {
        let (_, section) = CONTRACT
            .split_once("\n#### Details\n")
            .expect("§11.6 has a Details table");
        let section = section.split("\n#### ").next().unwrap();
        let theirs: Vec<(&str, &str)> = section
            .lines()
            .filter(|l| l.starts_with('|'))
            .skip(2) // the header and its rule
            .map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                assert_eq!(cells.len(), 5, "three cells: {line}");
                (cells[1], cells[2].trim_matches('`'))
            })
            .collect();
        let ours = [
            ("`failed`", SENDER_REVOKED),
            ("`failed`", AUTHORIZATION_NARROWED),
            ("`failed`", PROFILE_CHANGED),
            ("`failed`", AUTHORITY_CHANGED),
            ("`failed`", EXPIRED_BEFORE_THE_SPAWN),
            ("`starting`", PAUSED),
            ("`starting`", REVOCATIONS_NOT_YET_CHECKED),
            ("`starting`", DEVICE_LIST_UPDATE_PENDING),
            ("`starting`", JOURNAL_HALTED),
        ];
        assert_eq!(theirs, ours);
    }
}
