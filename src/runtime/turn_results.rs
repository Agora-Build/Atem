//! Results at the turn's end (designs/task-results.md §1): the `detail`
//! texts of a `work_enqueue` task as its turn ends, exactly as §1.4 gives
//! them. They are display text, and the ones marked matchable are contract
//! texts: clients match them (Astation, #120 7689758065), so a change needs
//! a new feature name, never a quiet edit. `requests-v1.json`'s
//! `turn_end_details` pins them (§1.12), and a test here compares each with
//! it, byte for byte.

use atem_client::session::host_work::MAX_DETAIL_BYTES;

/// `completed`: the agent's explicit reply (`atem message reply`),
/// submitted, is the result.
pub const REPLY_IS_THE_RESULT: &str = "turn done; the agent's reply is the result";
/// `completed`: the turn's final answer, stored as the task's reply, is
/// the result.
pub const ANSWER_IS_THE_REPLY: &str = "turn done; its final answer is the reply";
/// `completed`: the same, its text cut to 16 KiB. Matchable: Astation
/// points to the full answer in Chat.
pub const ANSWER_CUT: &str = "turn done; its final answer is the reply, cut to 16 KiB";
/// `completed`: the turn has no assistant text. Matchable: `reply_query`
/// answers `null`.
pub const WITHOUT_AN_ANSWER: &str = "turn done without an answer";
/// `completed`: the answer couldn't be read from the retained history
/// (`Answer::Unreadable`). Matchable: `reply_query` answers `null`, in
/// other words than [`WITHOUT_AN_ANSWER`].
pub const ANSWER_UNREADABLE: &str = "turn done; its answer could not be read";
/// `submitted`: the capture wait: the turn ended (its receipt completed)
/// and its answer isn't read or stored yet. Matchable: a `work_interrupt`
/// is answered `not running` then, so a client may hide Stop. The next
/// detail is one of the `completed`, `failed` or `expired` ones.
pub const READING_ITS_ANSWER: &str = "turn ended; reading its answer";
/// `failed`: the turn ended interrupted, whoever interrupted it (Esc, a
/// denial at the agent's prompt, another viewer's interrupt, session-v1
/// `interrupt`, `work_interrupt`). Matchable.
pub const TURN_INTERRUPTED: &str = "turn interrupted";
/// `expired`: the deadline's interrupt ended the turn (delegated, design
/// I.4.4); host-work-v1 §11.6's text.
pub use crate::runtime::delegated::details::INTERRUPTED_AT_DEADLINE;

/// The beginning of the detail of a task whose explicit reply was refused
/// for good and replaced by its turn's final answer: the reason and `)`
/// follow ([`answer_replacing`]).
const REPLACING: &str = "turn done; its final answer is the reply (the agent's reply was refused: ";

/// `completed`: the turn's final answer replaced the agent's explicit
/// reply, refused for good (`reason`, its publication's refusal): the
/// reason cut at a character boundary so the detail stays within
/// [`MAX_DETAIL_BYTES`].
pub fn answer_replacing(reason: &str) -> String {
    let room = MAX_DETAIL_BYTES - REPLACING.len() - ")".len();
    let mut end = reason.len().min(room);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    format!("{REPLACING}{})", &reason[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// The contract texts of §1.12's vectors table, by their case's name in
    /// `requests-v1.json` (`turn_end_details`): (name, state, detail,
    /// whether `reply_query` answers `null`).
    const CONTRACT: [(&str, &str, &str, bool); 6] = [
        ("turn_interrupted", "failed", TURN_INTERRUPTED, false),
        (
            "interrupted_at_deadline",
            "expired",
            INTERRUPTED_AT_DEADLINE,
            false,
        ),
        (
            "turn_done_without_an_answer",
            "completed",
            WITHOUT_AN_ANSWER,
            true,
        ),
        ("answer_unreadable", "completed", ANSWER_UNREADABLE, true),
        ("answer_cut", "completed", ANSWER_CUT, false),
        ("reading_its_answer", "submitted", READING_ITS_ANSWER, false),
    ];

    /// designs/task-results.md §1.12: each contract text is the vectors',
    /// byte for byte, under its state, and the vectors have no other.
    #[test]
    fn the_contract_details_are_the_vectors() {
        let file: Value = serde_json::from_str(include_str!(
            "../../designs/protocol/fixtures/host-work/requests-v1.json"
        ))
        .unwrap();
        let cases = file["turn_end_details"].as_array().unwrap();
        let theirs: Vec<(&str, &str, &str, bool)> = cases
            .iter()
            .map(|c| {
                (
                    c["name"].as_str().unwrap(),
                    c["state"].as_str().unwrap(),
                    c["detail"].as_str().unwrap(),
                    c.get("reply").is_some_and(Value::is_null),
                )
            })
            .collect();
        assert_eq!(theirs, CONTRACT);
        // `cut to 16 KiB` is the text Astation matches.
        assert!(ANSWER_CUT.ends_with(", cut to 16 KiB"));
        assert_eq!(
            atem_client::session::host_work::MAX_REPLY_TEXT_BYTES,
            16 * 1024
        );
    }

    /// The design's own table (§1.4 "Details") has every text here, under
    /// its state.
    #[test]
    fn the_details_are_the_designs() {
        let design = include_str!("../../designs/task-results.md");
        let (_, table) = design
            .split_once("**Details** (display text, exact;")
            .expect("§1.4's details table");
        let rows: Vec<(String, String)> = table
            .lines()
            .skip_while(|l| !l.starts_with('|'))
            .take_while(|l| l.starts_with('|'))
            .skip(2)
            .map(|l| {
                let cells: Vec<&str> = l.split('|').map(str::trim).collect();
                (
                    cells[1].trim_matches('`').to_string(),
                    cells[2].trim_matches('`').to_string(),
                )
            })
            .collect();
        for (state, detail) in [
            ("completed", REPLY_IS_THE_RESULT),
            ("completed", ANSWER_IS_THE_REPLY),
            ("completed", ANSWER_CUT),
            ("completed", WITHOUT_AN_ANSWER),
            ("completed", ANSWER_UNREADABLE),
            ("submitted", READING_ITS_ANSWER),
            ("failed", TURN_INTERRUPTED),
            ("expired", INTERRUPTED_AT_DEADLINE),
        ] {
            assert!(
                rows.iter().any(|(s, d)| s == state && d == detail),
                "{state} {detail}: {rows:?}"
            );
        }
        let replacing = answer_replacing("<reason>");
        assert!(
            rows.iter()
                .any(|(s, d)| s == "completed" && *d == replacing),
            "{replacing}"
        );
    }

    /// The refusal's reason is cut so the detail fits a status (a longer
    /// one would make the status unreadable for its reader).
    #[test]
    fn a_replacing_detail_fits_a_status() {
        assert_eq!(
            answer_replacing("context changed"),
            "turn done; its final answer is the reply (the agent's reply was refused: \
             context changed)"
        );
        let long = answer_replacing(&"é".repeat(1024));
        assert!(long.len() <= MAX_DETAIL_BYTES, "{}", long.len());
        assert!(long.len() >= MAX_DETAIL_BYTES - 1);
        assert!(long.ends_with("é)"));
    }
}
