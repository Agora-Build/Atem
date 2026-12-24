//! Items of v0.20.0 (designs/messages-and-tasks.md) through the public API,
//! and `host-work/items-v1.json`: exactly what the core builds, every case
//! read back by the core's readers.
mod support;

use atem_client::session::items::{Kind, MAX_REASON_BYTES, Reason, Status};
use serde_json::{Map, Value, json};
use support::*;

const FILE: &str = "host-work/items-v1";

const SES_A: &str = "ses-aaaaaaaaaaaa";
const SES_B: &str = "ses-bbbbbbbbbbbb";
const SES_C: &str = "ses-cccccccccccc";

fn s(text: &str) -> String {
    text.to_owned()
}

// ------------------------------------------------- kinds and statuses

/// §5's table: the wire names in order, which are final, which a receipt
/// carries, and which a message can have.
const STATUSES: [(Status, &str, bool, bool, bool); 8] = [
    (Status::Sent, "sent", false, false, true),
    (Status::Relayed, "relayed", false, false, true),
    (Status::Delivered, "delivered", false, true, true),
    (Status::Consumed, "consumed", false, true, true),
    (Status::Working, "working", false, true, false),
    (Status::Paused, "paused", false, true, false),
    (Status::Completed, "completed", true, true, false),
    (Status::Cancelled, "cancelled", true, true, true),
];

#[test]
fn the_kinds_and_statuses() {
    assert_eq!(Kind::Message.as_str(), "message");
    assert_eq!(Kind::Task.as_str(), "task");
    for kind in Kind::ALL {
        assert_eq!(Kind::parse(kind.as_str()), Some(kind));
    }
    assert_eq!(Kind::parse("Task"), None);
    assert_eq!(Status::ALL.len(), STATUSES.len());
    for (i, (status, name, is_final, receipt, message)) in STATUSES.into_iter().enumerate() {
        assert_eq!(Status::ALL[i], status);
        assert_eq!(status.as_str(), name);
        assert_eq!(Status::parse(name), Some(status));
        assert_eq!(status.is_final(), is_final, "{name}");
        assert_eq!(status.in_receipt(), receipt, "{name}");
        assert_eq!(status.of(Kind::Message), message, "{name}");
        assert!(status.of(Kind::Task), "{name}");
    }
    for name in ["Sent", "failed", "", "queued", "sent "] {
        assert_eq!(Status::parse(name), None, "{name:?}");
    }
}

fn statuses() -> Value {
    Status::ALL
        .iter()
        .map(|s| {
            json!({
                "status": s.as_str(),
                "final": s.is_final(),
                "receipt": s.in_receipt(),
                "message": s.of(Kind::Message),
                "task": s.of(Kind::Task),
            })
        })
        .collect()
}

// ------------------------------------------------------------ reasons

/// §6's table, row by row: the status, the text and the reason.
fn table() -> Vec<(Status, &'static str, Reason)> {
    use Reason::*;
    use Status::*;
    vec![
        (
            Relayed,
            "Genie-dc1649f-956631ec is offline",
            HostOffline {
                host: s("Genie-dc1649f-956631ec"),
            },
        ),
        (Delivered, "no agent running", NoAgentRunning),
        (Delivered, "agent not ready", AgentNotReady),
        (Delivered, "agent working", AgentWorking),
        (Delivered, "host not ready", HostNotReady),
        (Delivered, "waiting for attachments", WaitingForAttachments),
        (Delivered, "sender on hold", SenderOnHold),
        (Delivered, "taken by 1 of 3 agents", TakenBy { k: 1, n: 3 }),
        (Paused, "waiting for approval", WaitingForApproval),
        (Paused, "waiting for an answer", WaitingForAnAnswer),
        (Paused, "interrupted", Interrupted),
        (Paused, "failed", Failed),
        (Paused, "needs a decision", NeedsADecision),
        (Paused, "answer not read", AnswerNotRead),
        (Cancelled, "by sender", BySender),
        (Cancelled, "by owner", ByOwner),
        (Cancelled, "expired", Expired),
        (Cancelled, "no decision", NoDecision),
        (
            Cancelled,
            "several agents match: ses-aaaaaaaaaaaa, ses-bbbbbbbbbbbb",
            SeveralAgentsMatch {
                sessions: vec![s(SES_A), s(SES_B)],
            },
        ),
        (Cancelled, "sender left the project", SenderLeftTheProject),
        (Cancelled, "messaging off", MessagingOff),
        (Cancelled, "sender removed", SenderRemoved),
        (Cancelled, "not accepted", NotAccepted),
    ]
}

/// More texts of the reasons with a varying part, at their bounds.
fn varying() -> Vec<(Status, String, Reason)> {
    let thirteen: Vec<String> = ('a'..='m')
        .map(|c| format!("ses-{}", s(&c.to_string()).repeat(12)))
        .collect();
    vec![
        (
            Status::Relayed,
            s("host.b:1-x is offline"),
            Reason::HostOffline {
                host: s("host.b:1-x"),
            },
        ),
        (
            Status::Relayed,
            format!("{} is offline", "h".repeat(128)),
            Reason::HostOffline {
                host: "h".repeat(128),
            },
        ),
        (
            Status::Delivered,
            s("taken by 0 of 1 agents"),
            Reason::TakenBy { k: 0, n: 1 },
        ),
        (
            Status::Delivered,
            s("taken by 31 of 32 agents"),
            Reason::TakenBy { k: 31, n: 32 },
        ),
        (
            Status::Cancelled,
            format!("several agents match: {}", thirteen.join(", ")),
            Reason::SeveralAgentsMatch { sessions: thirteen },
        ),
    ]
}

/// Texts that pass the hint detail's rules and are no reason of the table
/// beside their status: each reads as an unknown reason that keeps its text.
fn unknown() -> Vec<(Status, String)> {
    let at_the_bound = format!("{}é", "x".repeat(MAX_REASON_BYTES - 2));
    vec![
        (Status::Delivered, s("queued behind a backup")),
        (Status::Delivered, at_the_bound),
        // A reason of the table beside another status.
        (Status::Delivered, s("expired")),
        (Status::Cancelled, s("interrupted")),
        (Status::Delivered, s("host-b is offline")),
        (Status::Relayed, s("no agent running")),
        // The statuses that carry none.
        (Status::Sent, s("by sender")),
        (Status::Consumed, s("agent working")),
        (Status::Working, s("waiting for approval")),
        (Status::Completed, s("answer not read")),
        // Near a text of the table.
        (Status::Delivered, s("No agent running")),
        (Status::Delivered, s("no agent running ")),
        (Status::Cancelled, s("by  sender")),
        // A varying part outside its rule.
        (Status::Relayed, s("host b is offline")),
        (Status::Relayed, s(" is offline")),
        (Status::Relayed, format!("{} is offline", "h".repeat(129))),
        (Status::Delivered, s("taken by 2 of 2 agents")),
        (Status::Delivered, s("taken by 3 of 2 agents")),
        (Status::Delivered, s("taken by 01 of 3 agents")),
        (Status::Delivered, s("taken by 1 of 33 agents")),
        (Status::Delivered, s("taken by 1 of 3 agent")),
        (Status::Delivered, s("taken by -1 of 3 agents")),
        (Status::Cancelled, format!("several agents match: {SES_A}")),
        (
            Status::Cancelled,
            format!("several agents match: {SES_B}, {SES_A}"),
        ),
        (
            Status::Cancelled,
            format!("several agents match: {SES_A}, {SES_A}"),
        ),
        (
            Status::Cancelled,
            format!("several agents match: {SES_A},{SES_B}"),
        ),
        (
            Status::Cancelled,
            format!("several agents match: {SES_A}, ses-B"),
        ),
        (Status::Cancelled, s("several agents match: ")),
        (Status::Cancelled, s("several agents match")),
    ]
}

/// Texts that are no reason: empty, or outside the hint detail's rules.
fn refused_texts() -> Vec<(&'static str, String)> {
    vec![
        ("empty", s("")),
        ("over 256 bytes", "x".repeat(MAX_REASON_BYTES + 1)),
        (
            "over 256 bytes, a table text's start",
            format!("expired{}", " ".repeat(MAX_REASON_BYTES)),
        ),
        ("a line feed", s("by\nsender")),
        ("a tab", s("by\tsender")),
        ("a NUL", s("expired\u{0}")),
        ("a C1 control", s("expired\u{85}")),
        ("a zero width space (Cf)", s("ex\u{200b}pired")),
        ("a right-to-left override (Cf)", s("\u{202e}expired")),
        ("a soft hyphen (Cf)", s("ex\u{ad}pired")),
    ]
}

fn reason_json(reason: &Reason) -> Value {
    let mut o = json!({"name": reason.name()});
    match reason {
        Reason::HostOffline { host } => o["host"] = json!(host),
        Reason::TakenBy { k, n } => {
            o["k"] = json!(k);
            o["n"] = json!(n);
        }
        Reason::SeveralAgentsMatch { sessions } => o["sessions"] = json!(sessions),
        _ => {}
    }
    if let Some(over) = reason.turn_over() {
        o["turn_over"] = json!(over);
    }
    o
}

#[test]
fn the_reasons_table() {
    let table = table();
    assert_eq!(table.len(), 23);
    let mut names = std::collections::BTreeSet::new();
    for (status, text, reason) in &table {
        assert_eq!(reason.as_text(), *text);
        assert_eq!(reason.status(), Some(*status), "{text}");
        assert_eq!(Reason::parse(*status, text).as_ref(), Some(reason));
        assert!(reason.beside(*status));
        assert!(names.insert(reason.name()), "{text}");
        assert_ne!(reason.name(), "unknown");
        // Beside any other status the text is no reason of the table's.
        for other in Status::ALL.into_iter().filter(|o| o != status) {
            assert_eq!(
                Reason::parse(other, text),
                Some(Reason::Unknown { text: s(text) }),
                "{text} beside {}",
                other.as_str()
            );
            assert!(!reason.beside(other));
        }
        // Which way a task is paused: only its own reasons say.
        assert_eq!(
            reason.turn_over().is_some(),
            *status == Status::Paused,
            "{text}"
        );
    }
    assert_eq!(Reason::WaitingForApproval.turn_over(), Some(false));
    assert_eq!(Reason::WaitingForAnAnswer.turn_over(), Some(false));
    for over in [
        Reason::Interrupted,
        Reason::Failed,
        Reason::NeedsADecision,
        Reason::AnswerNotRead,
    ] {
        assert_eq!(over.turn_over(), Some(true));
    }
    // Every fixed reason is a row.
    for fixed in Reason::FIXED {
        assert!(table.iter().any(|(_, _, r)| *r == fixed), "{fixed:?}");
    }
    for (status, text, reason) in varying() {
        assert_eq!(reason.as_text(), text);
        assert_eq!(Reason::parse(status, &text), Some(reason));
    }
}

#[test]
fn a_text_outside_the_table_is_an_unknown_reason() {
    for (status, text) in unknown() {
        let reason = Reason::parse(status, &text).unwrap_or_else(|| panic!("{text:?}"));
        assert_eq!(reason, Reason::Unknown { text: text.clone() }, "{text:?}");
        assert_eq!(reason.as_text(), text);
        assert_eq!(reason.status(), None);
        assert_eq!(reason.turn_over(), None);
        assert_eq!(reason.name(), "unknown");
        assert!(reason.beside(status));
    }
    // One text, one reading: an unknown reason never hides one of the
    // table's.
    assert!(!Reason::Unknown { text: s("expired") }.beside(Status::Cancelled));
    assert!(Reason::Unknown { text: s("expired") }.beside(Status::Delivered));
    for (name, text) in refused_texts() {
        for status in Status::ALL {
            assert_eq!(Reason::parse(status, &text), None, "{name}");
            assert!(
                !Reason::Unknown { text: text.clone() }.beside(status),
                "{name}"
            );
        }
    }
    // What a builder could be handed and no reader would give back.
    for wrong in [
        Reason::TakenBy { k: 2, n: 2 },
        Reason::TakenBy { k: 0, n: 33 },
        Reason::HostOffline { host: s("host b") },
        Reason::HostOffline { host: s("") },
        Reason::SeveralAgentsMatch {
            sessions: vec![s(SES_A)],
        },
        Reason::SeveralAgentsMatch {
            sessions: vec![s(SES_B), s(SES_A)],
        },
    ] {
        let status = wrong.status().unwrap();
        assert!(!wrong.beside(status), "{wrong:?}");
    }
}

/// The agents a task's target matched, as the target host has them.
fn matched() -> Vec<String> {
    let mut ids: Vec<String> = ('a'..='o')
        .rev()
        .map(|c| format!("ses-{}", s(&c.to_string()).repeat(12)))
        .collect();
    ids.push(s(SES_C));
    ids
}

#[test]
fn several_agents_match_lists_as_many_as_fit() {
    let reason = Reason::several_agents_match(&matched()).unwrap();
    let Reason::SeveralAgentsMatch { sessions } = &reason else {
        panic!("{reason:?}");
    };
    // 15 agents, one named twice: the first 13 ascending fit.
    assert_eq!(sessions.len(), 13);
    assert_eq!(sessions[0], SES_A);
    assert_eq!(sessions[12], "ses-mmmmmmmmmmmm");
    assert!(reason.as_text().len() <= MAX_REASON_BYTES);
    assert!(reason.as_text().len() + 18 > MAX_REASON_BYTES);
    assert!(reason.beside(Status::Cancelled));
    assert_eq!(
        Reason::several_agents_match(&[s(SES_B), s(SES_A)]),
        Some(Reason::SeveralAgentsMatch {
            sessions: vec![s(SES_A), s(SES_B)]
        })
    );
    assert_eq!(Reason::several_agents_match(&[s(SES_A)]), None);
    assert_eq!(Reason::several_agents_match(&[s(SES_A), s(SES_A)]), None);
    assert_eq!(Reason::several_agents_match(&[s(SES_A), s("ses-B")]), None);
    assert_eq!(Reason::several_agents_match(&[]), None);
}

fn reasons() -> Map<String, Value> {
    let known: Vec<Value> = table()
        .into_iter()
        .map(|(status, text, reason)| (status, s(text), reason))
        .chain(varying())
        .map(|(status, text, reason)| {
            json!({"status": status.as_str(), "text": text, "reason": reason_json(&reason)})
        })
        .collect();
    let unknown: Vec<Value> = unknown()
        .into_iter()
        .map(|(status, text)| json!({"status": status.as_str(), "text": text}))
        .collect();
    let refused: Vec<Value> = refused_texts()
        .into_iter()
        .map(|(name, text)| json!({"name": name, "text": text}))
        .collect();
    let listed = Reason::several_agents_match(&matched()).unwrap();
    Map::from_iter([
        (s("reasons"), json!(known)),
        (s("reasons_unknown"), json!(unknown)),
        (s("reasons_refused"), json!(refused)),
        (
            s("several_agents_match"),
            json!({"matched": matched(), "text": listed.as_text()}),
        ),
    ])
}

// ------------------------------------------------------------ the file

const NOTE: &str = "Items of v0.20.0 (designs/messages-and-tasks.md), read and built by the shared core (crates/atem-client, session/items). statuses: the eight statuses in §5's order with their wire names; `final` (nothing follows), `receipt` (a receipt may carry it; the others only a sender records) and whether a message or a task can have it. reasons: every reason of §6's table and more texts of those with a varying part, each `text` beside its `status` reading as `reason` (`name` is the reason's name in code, never on the wire; `host`, `k` and `n`, `sessions` its varying parts; `turn_over` for a Paused task's reason: false while the turn is alive, true once it is over). reasons_unknown: texts under the hint detail's rules that are no reason of the table beside that status (another status's reason included): each reads as an unknown reason that keeps its text, and no reader refuses its status for it. reasons_refused: texts that are no reason beside any status (empty, over 256 bytes, a control or format character). several_agents_match: the agents `matched` give the reason `text`: the ids ascending, each once, as many as fit in 256 bytes.";

fn vectors() -> Value {
    let mut file = Map::new();
    file.insert(s("name"), json!("items-v1"));
    file.insert(s("note"), json!(NOTE));
    file.insert(s("statuses"), statuses());
    file.extend(reasons());
    Value::Object(file)
}

/// Writes `host-work/items-v1.json` from the core's builders.
#[test]
#[ignore = "writes host-work/items-v1.json"]
fn write_items_vectors() {
    let path = fixtures_dir().join(format!("{FILE}.json"));
    let mut text = serde_json::to_string_pretty(&vectors()).unwrap();
    text.push('\n');
    std::fs::write(path, text).unwrap();
}

/// The file holds exactly what the core builds, and every case reads as
/// the file says.
#[test]
fn the_items_file() {
    let file = load(FILE);
    assert_eq!(file, vectors(), "the file holds what the core builds");
    for case in file["statuses"].as_array().unwrap() {
        let status = Status::parse(case["status"].as_str().unwrap()).unwrap();
        assert_eq!(json!(status.is_final()), case["final"]);
        assert_eq!(json!(status.in_receipt()), case["receipt"]);
        assert_eq!(json!(status.of(Kind::Message)), case["message"]);
        assert_eq!(json!(status.of(Kind::Task)), case["task"]);
    }
    for case in file["reasons"].as_array().unwrap() {
        let status = Status::parse(case["status"].as_str().unwrap()).unwrap();
        let text = case["text"].as_str().unwrap();
        let reason = Reason::parse(status, text).unwrap();
        assert_eq!(reason_json(&reason), case["reason"], "{text}");
        assert_eq!(reason.as_text(), text);
    }
    for case in file["reasons_unknown"].as_array().unwrap() {
        let status = Status::parse(case["status"].as_str().unwrap()).unwrap();
        let text = case["text"].as_str().unwrap();
        assert_eq!(
            Reason::parse(status, text),
            Some(Reason::Unknown { text: s(text) })
        );
    }
    for case in file["reasons_refused"].as_array().unwrap() {
        for status in Status::ALL {
            assert_eq!(
                Reason::parse(status, case["text"].as_str().unwrap()),
                None,
                "{}",
                case["name"]
            );
        }
    }
    let listed = &file["several_agents_match"];
    let matched: Vec<String> = serde_json::from_value(listed["matched"].clone()).unwrap();
    assert_eq!(
        Reason::several_agents_match(&matched).unwrap().as_text(),
        listed["text"].as_str().unwrap()
    );
}
