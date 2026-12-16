//! The `detail` texts of the delegated lifecycle, exactly as host-work-v1
//! §11.6 "Details" gives them: display text clients don't parse, whose
//! texts are exact. A test compares them with the table, byte for byte.

/// `blocked`: the sender is held (a `hold` record).
pub const PAUSED: &str = "paused";
/// `blocked`: the revocation gate (or, for a host sender, the mailbox gate)
/// is closed.
pub const REVOCATIONS_NOT_YET_CHECKED: &str = "revocations not yet checked";
/// `blocked` (designs/offline-tasks.md §3.7; Astation's ask, #120
/// 7689760742, item 8): a native's task held only by the native mailbox's
/// part of its gate (the part closed, or its own inbox row waiting for
/// admission), its Station's gate or caught-up channel open. A contract
/// text clients may match: a change needs a new feature name.
pub const WAITING_FOR_THE_STATIONS_MAILBOX: &str = "waiting for the Station's mailbox";
/// `blocked`: the last carriage or fetch stopped at a deferred entry.
pub const DEVICE_LIST_UPDATE_PENDING: &str = "device list update pending";
/// `blocked`: a locked cred agent leaves the project scope pending.
pub const WAITING_FOR_UNLOCK: &str = "waiting for unlock";
/// `blocked` (Atem's addition, for Astation): the session journal halted
/// with the device list usable; the session host's own text (session-v1
/// §I), until the restart.
pub use crate::session_protocol::host::DETAIL_JOURNAL_HALTED as JOURNAL_HALTED;
/// `blocked` (Atem's addition, for Astation; step 4's Decision 10): a task
/// accepted while `host.delegated` was on, not started, after a restart
/// without it. It is never dispatched and expires at its deadline.
pub const HOST_DELEGATED_IS_OFF: &str = "host.delegated is off";
/// `cancelled`: a `revoke` record, an R9 removal, or a host sender's
/// `host_sender_revoke`, `remove_host` or new membership epoch.
pub const SENDER_REVOKED: &str = "sender revoked";
/// `failed`: the current grant (or a host sender's projects) no longer
/// covers the task.
pub const AUTHORIZATION_NARROWED: &str = "sender's authorization narrowed";
/// `failed`: the route's revision, principals or profile changed.
pub const ROUTE_CHANGED: &str = "route changed";
/// `failed`: a frozen, faulted or held device list.
pub const AUTHORITY_CHANGED: &str = "sender's authority changed";
/// `failed`: 8 attempts.
pub const TOO_MANY_ATTEMPTS: &str = "too many attempts";
/// `failed`: a launch still waiting at the spawn boundary at its expiry
/// (`start::launch_check`).
pub const EXPIRED_BEFORE_THE_SPAWN: &str = "expired before the spawn";
/// `failed`, a closed record (designs/offline-tasks.md §3.4; agreed with
/// Astation, #120 7689760742, item 6): a native's task the host took from
/// its native mailbox and couldn't admit, at §3.3's step 4 (the route at
/// the revision named, or `direct`, doesn't admit it now).
pub const NOT_ADMITTED_ROUTE_CHANGED: &str = "not admitted: route changed";
/// `failed`, a closed record: step 5 (the target session isn't running at
/// the task's process generation, or the route doesn't reach it).
pub const NOT_ADMITTED_TARGET_ENDED: &str = "not admitted: target session ended";
/// `failed`, a closed record: step 6, the 64 (per sender) or 256 (per host)
/// unresolved outcomes.
pub const NOT_ADMITTED_UNRESOLVED: &str = "not admitted: too many unresolved outcomes";
/// `failed`, a closed record: step 6, the other limits (the 256 unfinished
/// tasks, the store's open records).
pub const NOT_ADMITTED_AT_CAPACITY: &str = "not admitted: the host is at capacity";
/// `failed`, a closed record: the native mailbox refused the task, after
/// its copy proved its sender's, for what it says (`not admitted:
/// <reason>`, [`not_admitted`]): attachments, which this version carries
/// none of.
#[cfg_attr(not(test), allow(dead_code))]
pub const NOT_ADMITTED_ATTACHMENTS: &str = "not admitted: attachments_not_allowed";
/// `failed`, a closed record: as [`NOT_ADMITTED_ATTACHMENTS`], a `WorkTask`
/// `work_enqueue` doesn't take.
#[cfg_attr(not(test), allow(dead_code))]
pub const NOT_ADMITTED_INVALID_TASK: &str = "not admitted: invalid_task";
/// What every closed record's `failed` detail starts with.
pub const NOT_ADMITTED: &str = "not admitted: ";

/// A closed record's `failed` detail for `reason` (§3.4's `not admitted:
/// <reason>`).
pub fn not_admitted(reason: &str) -> String {
    format!("{NOT_ADMITTED}{reason}")
}

/// `expired`, a closed record: a native's task from its native mailbox
/// whose deadline (its envelope's `expires_at`) passed on `D` before the
/// host took it (§3.3 step 3).
pub const EXPIRED_BEFORE_TAKEN: &str = "expired before the host took it";
/// `expired`: a running turn interrupted at the task's deadline: a
/// `work_enqueue` task expires with it (designs/task-results.md §1.4); a
/// message's or a host sender's task awaits its result with it, then
/// expires, as in v1.
pub const INTERRUPTED_AT_DEADLINE: &str = "interrupted at deadline";
/// `outcome_unknown`: its deadline passed unresolved.
pub const DEADLINE_PASSED_OUTCOME_UNKNOWN: &str = "deadline passed; outcome unknown";
/// `outcome_unknown`, as its attempt's receipt says (session-v1 R9.14
/// item 6, design I.6.3; Atem's addition): its agent exited; no turn state
/// proves the turn ran or is current; or a write failed after it may have
/// reached the agent. The session host's own texts.
pub use crate::session_protocol::host::{
    DETAIL_AGENT_EXITED as AGENT_EXITED, DETAIL_UNRECONCILED as OUTCOME_NOT_ESTABLISHED,
    DETAIL_WRITE_INTERRUPTED as WRITE_INTERRUPTED,
};
/// The reasons a delegated task of unknown outcome takes from its
/// attempt's receipt.
pub const UNKNOWN_OUTCOME_REASONS: [&str; 3] =
    [AGENT_EXITED, OUTCOME_NOT_ESTABLISHED, WRITE_INTERRUPTED];
/// A `work_interrupt` result: the task's turn isn't the session's current
/// turn (§11.2); that result only, never stored.
pub const NOT_RUNNING: &str = "not running";
/// An error, `busy`: the 64 (per sender) or 256 (per host) limit.
pub const TOO_MANY_UNRESOLVED_OUTCOMES: &str = "too many unresolved outcomes";
/// `alert_list`'s `stale_target` for an `after` the host has no unresolved
/// alert for (host-work-v1 §11.3, "An unknown cursor"). Not a row of
/// §11.6's table: it names no task's state.
pub const UNKNOWN_ALERT: &str = "unknown alert";
/// The note a new alert's reason ends with at 32 unresolved outcomes on the
/// host, after `; <count> ` (host-work-v1 §11.3's example, `agent exited;
/// 32 outcomes unresolved on this host`). Not a row of §11.6's table: it
/// is part of an alert's reason, no task's detail.
pub const OUTCOMES_UNRESOLVED_ON_THIS_HOST: &str = "outcomes unresolved on this host";
/// The detail `atem task resolve <task_id> failed` gives a task when the
/// owner gives none (step 4's open question 2, owner-approved). Not a row
/// of §11.6's table: a `failed` resolution's detail is the resolver's own
/// (§11.2), and this is the one the host's own command gives for the owner.
pub const RESOLVED_AS_FAILED_ON_THE_HOST: &str = "resolved as failed on the host";
/// A receipt (session-v1 R9.14 item 6): an `accepted` attempt found at
/// recovery; the session host's own text.
pub use crate::session_protocol::host::DETAIL_WITHDRAWN_AT_RECOVERY as WITHDRAWN_AT_RECOVERY;
/// A receipt (session-v1 R9.14 items 3 and 4): host-work withdrew the
/// attempt; the session host's own text.
pub use crate::session_protocol::host::DETAIL_WITHDRAWN_BY_HOST as WITHDRAWN_BY_THE_HOST;

/// Every text, in the table's order.
#[cfg(test)]
pub const ALL: [&str; 29] = [
    PAUSED,
    REVOCATIONS_NOT_YET_CHECKED,
    WAITING_FOR_THE_STATIONS_MAILBOX,
    DEVICE_LIST_UPDATE_PENDING,
    WAITING_FOR_UNLOCK,
    JOURNAL_HALTED,
    HOST_DELEGATED_IS_OFF,
    SENDER_REVOKED,
    AUTHORIZATION_NARROWED,
    ROUTE_CHANGED,
    AUTHORITY_CHANGED,
    TOO_MANY_ATTEMPTS,
    EXPIRED_BEFORE_THE_SPAWN,
    NOT_ADMITTED_ROUTE_CHANGED,
    NOT_ADMITTED_TARGET_ENDED,
    NOT_ADMITTED_UNRESOLVED,
    NOT_ADMITTED_AT_CAPACITY,
    NOT_ADMITTED_ATTACHMENTS,
    NOT_ADMITTED_INVALID_TASK,
    INTERRUPTED_AT_DEADLINE,
    EXPIRED_BEFORE_TAKEN,
    DEADLINE_PASSED_OUTCOME_UNKNOWN,
    AGENT_EXITED,
    OUTCOME_NOT_ESTABLISHED,
    WRITE_INTERRUPTED,
    NOT_RUNNING,
    TOO_MANY_UNRESOLVED_OUTCOMES,
    WITHDRAWN_BY_THE_HOST,
    WITHDRAWN_AT_RECOVERY,
];

#[cfg(test)]
mod tests {
    use super::*;

    /// host-work-v1, whose §11.6 "Details" table these texts are.
    const CONTRACT: &str = include_str!("../../../designs/protocol/atem-host-work-v1.md");

    /// The table's rows: the state cell as written, and every backticked
    /// text of the `detail` cell, in order.
    fn table() -> Vec<(String, Vec<String>)> {
        let (_, section) = CONTRACT
            .split_once("\n#### Details\n")
            .expect("§11.6 has a Details table");
        let section = section.split("\n#### ").next().unwrap();
        let rows: Vec<_> = section
            .lines()
            .filter(|l| l.starts_with('|'))
            .skip(2) // the header and its rule
            .map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                assert_eq!(cells.len(), 5, "three cells: {line}");
                let texts = cells[2]
                    .split('`')
                    .skip(1)
                    .step_by(2)
                    .map(str::to_owned)
                    .collect();
                (cells[1].to_owned(), texts)
            })
            .collect();
        assert!(!rows.is_empty());
        rows
    }

    /// Every text here is the table's, byte for byte, in the table's
    /// order and under its state; and the table has no other.
    #[test]
    fn details_match_the_contract_table() {
        let blocked = "`blocked`";
        let failed = "`failed`";
        let ours: Vec<(&str, Vec<&str>)> = vec![
            (blocked, vec![PAUSED]),
            (blocked, vec![REVOCATIONS_NOT_YET_CHECKED]),
            (blocked, vec![WAITING_FOR_THE_STATIONS_MAILBOX]),
            (blocked, vec![DEVICE_LIST_UPDATE_PENDING]),
            (blocked, vec![WAITING_FOR_UNLOCK]),
            (blocked, vec![JOURNAL_HALTED]),
            (blocked, vec![HOST_DELEGATED_IS_OFF]),
            ("`cancelled`", vec![SENDER_REVOKED]),
            (failed, vec![AUTHORIZATION_NARROWED]),
            (failed, vec![ROUTE_CHANGED]),
            (failed, vec![AUTHORITY_CHANGED]),
            (failed, vec![TOO_MANY_ATTEMPTS]),
            (failed, vec![EXPIRED_BEFORE_THE_SPAWN]),
            (
                failed,
                vec![
                    NOT_ADMITTED_ROUTE_CHANGED,
                    NOT_ADMITTED_TARGET_ENDED,
                    NOT_ADMITTED_UNRESOLVED,
                    NOT_ADMITTED_AT_CAPACITY,
                    NOT_ADMITTED_ATTACHMENTS,
                    NOT_ADMITTED_INVALID_TASK,
                ],
            ),
            ("`expired`", vec![INTERRUPTED_AT_DEADLINE]),
            ("`expired`", vec![EXPIRED_BEFORE_TAKEN]),
            ("`outcome_unknown`", vec![DEADLINE_PASSED_OUTCOME_UNKNOWN]),
            (
                "`outcome_unknown`",
                vec![AGENT_EXITED, OUTCOME_NOT_ESTABLISHED, WRITE_INTERRUPTED],
            ),
            ("(a `work_interrupt` result)", vec![NOT_RUNNING]),
            ("(an error)", vec![TOO_MANY_UNRESOLVED_OUTCOMES]),
            (
                "(a receipt)",
                vec![WITHDRAWN_BY_THE_HOST, WITHDRAWN_AT_RECOVERY],
            ),
        ];
        let theirs = table();
        let theirs: Vec<(&str, Vec<&str>)> = theirs
            .iter()
            .map(|(state, texts)| (state.as_str(), texts.iter().map(String::as_str).collect()))
            .collect();
        assert_eq!(ours, theirs);
        let mut all: Vec<&str> = ours.iter().flat_map(|(_, t)| t.iter().copied()).collect();
        assert_eq!(all, ALL, "ALL lists every text, in the table's order");
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), ALL.len(), "no text twice");
    }

    /// designs/offline-tasks.md §3.4's closed records (agreed with Astation,
    /// #120 7689760742, item 6: the phone shows each `detail` as written):
    /// every text here is that table's, byte for byte, in its order and
    /// under its state, its `not admitted: <reason>` row one text per
    /// reason the native mailbox keeps a closed row for (a refusal of a
    /// task, after its copy proved its sender's, that carries
    /// `NativeClosed`: `attachments_not_allowed`, `invalid_task`); and
    /// each `not admitted: …` text is [`not_admitted`] of its reason, the
    /// lifecycle's own text where there is one.
    #[test]
    fn closed_records_match_the_offline_tasks_table() {
        use atem_client::host_mail::native::reason::{ATTACHMENTS_NOT_ALLOWED, INVALID_TASK};
        let design = include_str!("../../../designs/offline-tasks.md");
        let (_, section) = design
            .split_once("\n### 3.4 What a refused task becomes\n")
            .expect("§3.4");
        let section = section.split("\n### ").next().unwrap();
        let rows: Vec<(String, String)> = section
            .lines()
            .filter(|l| l.starts_with('|'))
            .skip(2)
            .map(|line| {
                let cells: Vec<&str> = line.split('|').map(str::trim).collect();
                assert_eq!(cells.len(), 5, "three cells: {line}");
                let text = cells[2].trim_matches('`').to_owned();
                (cells[1].to_owned(), text)
            })
            .collect();
        let failed = "`failed`";
        let generic = not_admitted("<reason>");
        let ours = vec![
            ("`expired`", EXPIRED_BEFORE_TAKEN),
            (failed, NOT_ADMITTED_ROUTE_CHANGED),
            (failed, NOT_ADMITTED_TARGET_ENDED),
            (failed, NOT_ADMITTED_UNRESOLVED),
            (failed, NOT_ADMITTED_AT_CAPACITY),
            (failed, generic.as_str()),
        ];
        let theirs: Vec<(&str, &str)> = rows
            .iter()
            .map(|(state, text)| (state.as_str(), text.as_str()))
            .collect();
        assert_eq!(ours, theirs);
        assert_eq!(NOT_ADMITTED_ROUTE_CHANGED, not_admitted(ROUTE_CHANGED));
        assert_eq!(
            NOT_ADMITTED_UNRESOLVED,
            not_admitted(TOO_MANY_UNRESOLVED_OUTCOMES)
        );
        assert_eq!(
            NOT_ADMITTED_TARGET_ENDED,
            not_admitted("target session ended")
        );
        assert_eq!(
            NOT_ADMITTED_AT_CAPACITY,
            not_admitted("the host is at capacity")
        );
        assert_eq!(
            NOT_ADMITTED_ATTACHMENTS,
            not_admitted(ATTACHMENTS_NOT_ALLOWED)
        );
        assert_eq!(NOT_ADMITTED_INVALID_TASK, not_admitted(INVALID_TASK));
    }

    /// The alerts' own texts are §11.3's, byte for byte: the unknown
    /// cursor's detail and the 32-on-host note (its example), and neither
    /// is a row of §11.6's table.
    #[test]
    fn alert_texts_match_section_11_3() {
        let (_, section) = CONTRACT
            .split_once("\n### 11.3 `alert_list` (`host.alerts`)\n")
            .expect("§11.3");
        let section = section.split("\n### ").next().unwrap();
        let text = section.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            text.contains(&format!("is `stale_target`, detail `{UNKNOWN_ALERT}`")),
            "{UNKNOWN_ALERT}"
        );
        assert!(
            text.contains(&format!(
                "`agent exited; 32 {OUTCOMES_UNRESOLVED_ON_THIS_HOST}`"
            )),
            "{OUTCOMES_UNRESOLVED_ON_THIS_HOST}"
        );
        for text in [UNKNOWN_ALERT, OUTCOMES_UNRESOLVED_ON_THIS_HOST] {
            assert!(!ALL.contains(&text), "{text}");
        }
    }

    /// Ruling T25a (review I2): the owner's command's default `failed`
    /// detail, which a sender reads with `work_query`, is §11.6 "On the
    /// host"'s, byte for byte (not a row of the Details table: a
    /// resolution's detail is the resolver's own, §11.2); so are the kept
    /// replies' 30 days and 64 MiB (design I.4.7, which names them too).
    #[test]
    fn owner_texts_match_section_11_6_on_the_host() {
        use crate::runtime::host_work::{KEPT_REPLY_BUDGET, KEPT_REPLY_MS, PAYLOAD_RETENTION_MS};
        let words = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
        let (_, section) = CONTRACT
            .split_once("\n#### On the host\n")
            .expect("§11.6 On the host");
        let section = words(section.split("\n## ").next().unwrap());
        assert!(
            section.contains(&format!(
                "without one the task's `detail` is `{RESOLVED_AS_FAILED_ON_THE_HOST}`"
            )),
            "{RESOLVED_AS_FAILED_ON_THE_HOST}"
        );
        assert!(!ALL.contains(&RESOLVED_AS_FAILED_ON_THE_HOST));
        let days = KEPT_REPLY_MS / PAYLOAD_RETENTION_MS;
        let mib = KEPT_REPLY_BUDGET >> 20;
        assert_eq!(KEPT_REPLY_BUDGET, mib << 20);
        let kept = format!("kept {days} days after the task settles");
        let budget = format!("{mib} MiB per host");
        for text in [&kept, &budget] {
            assert!(section.contains(text.as_str()), "§11.6: {text}");
        }
        let design = words(include_str!("../../../designs/delegated-host-work.md"));
        let (_, replies) = design.split_once("### I.4.7 Replies").expect("I.4.7");
        let replies = replies.split("## I.5").next().unwrap();
        for text in [&format!("kept for **{days} days**"), &budget] {
            assert!(replies.contains(text.as_str()), "I.4.7: {text}");
        }
    }
}
