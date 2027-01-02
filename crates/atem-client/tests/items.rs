//! Items of v0.20.0 (designs/messages-and-tasks.md) through the public API,
//! and `host-work/items-v1.json`: exactly what the core builds, every case
//! read back by the core's readers.
mod support;

use atem_client::session::host_work::{
    ContextKind, ContextSnapshot, HostTarget, INTERRUPT_ROLLBACK_FEATURE, ReplyState, ResultReply,
    WORK_FEATURE, digest, result_id,
};
use atem_client::session::items::{
    ACTIVITY_FEATURE, Activity, ActivityChanged, Address, Aim, Content, Entry, EntryFrom, EntryTo,
    GroupAddress, Item, Kind, MAX_ACTIVITY_ENTRIES, MAX_ADDRESS_BYTES, MAX_REASON_BYTES,
    MAX_RECEIPT_BYTES, MESSAGES_FEATURE, Message, Reason, Receipt, Request, Response, ResultBody,
    Status, Target, group_address_ok, replaces, repo_part_ok,
};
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

/// §5's table: the wire names in order, whether a message and a task with
/// it are finished, which a receipt carries, and which a message can have.
const STATUSES: [(Status, &str, (bool, bool), bool, bool); 8] = [
    (Status::Sent, "sent", (false, false), false, true),
    (Status::Relayed, "relayed", (false, false), false, true),
    (Status::Delivered, "delivered", (false, false), true, true),
    (Status::Consumed, "consumed", (true, false), true, true),
    (Status::Working, "working", (false, false), true, false),
    (Status::Paused, "paused", (false, false), true, false),
    (Status::Completed, "completed", (true, true), true, false),
    (Status::Cancelled, "cancelled", (true, true), true, true),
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
    for (i, (status, name, finished, receipt, message)) in STATUSES.into_iter().enumerate() {
        assert_eq!(Status::ALL[i], status);
        assert_eq!(status.as_str(), name);
        assert_eq!(Status::parse(name), Some(status));
        assert_eq!(
            (status.finished(Kind::Message), status.finished(Kind::Task)),
            finished,
            "{name}"
        );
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
                "finished_message": s.finished(Kind::Message),
                "finished_task": s.finished(Kind::Task),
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
        (Cancelled, "sender left the group", SenderLeftTheGroup),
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
            s("h is offline"),
            Reason::HostOffline { host: s("h") },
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
        // Within the device list's id rule, outside the host id rule.
        (Status::Relayed, s("host.b:1-x is offline")),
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
        Reason::HostOffline { host: s("host.b") },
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

// --------------------------------------------------- the status shape

const TASK: &str = "7d1c2b3a-4f5e-4d6c-8b7a-9f8e7d6c5b4a";
const MESSAGE: &str = "2c3d4e5f-6a7b-4c8d-a9e0-f1a2b3c4d5e6";
const AT: u64 = 1_793_264_005_000;

fn snapshot(id: &str, text: &str) -> ContextSnapshot {
    ContextSnapshot {
        kind: ContextKind::Memory,
        id: s(id),
        version: 3,
        digest: digest(text.as_bytes()),
        text: s(text),
    }
}

fn content(from_session: Option<&str>) -> Content {
    Content {
        text: s("The build is green; say when to tag."),
        context: vec![snapshot("mem_release", "Tag only after the smoke test.")],
        from_session: from_session.map(s),
    }
}

/// Items as a channel request is answered with them.
fn items() -> Vec<(&'static str, Item)> {
    let task = |status, reason, n| Item::new(TASK, Kind::Task, status, reason, n, AT).unwrap();
    let message =
        |status, reason, n| Item::new(MESSAGE, Kind::Message, status, reason, n, AT).unwrap();
    vec![
        (
            "an accepted request: delivered, n 1",
            task(Status::Delivered, None, 1),
        ),
        (
            "a task waiting for its agent",
            task(Status::Delivered, Some(Reason::AgentWorking), 2),
        ),
        ("a task consumed", task(Status::Consumed, None, 3)),
        ("a task working", task(Status::Working, None, 4)),
        (
            "a task paused, its turn alive",
            task(Status::Paused, Some(Reason::WaitingForApproval), 5),
        ),
        (
            "a task paused, its turn over",
            task(Status::Paused, Some(Reason::Interrupted), 6),
        ),
        ("a task completed", task(Status::Completed, None, 7)),
        (
            "a task cancelled",
            task(Status::Cancelled, Some(Reason::BySender), 2),
        ),
        (
            "a task cancelled: several agents match",
            task(
                Status::Cancelled,
                Reason::several_agents_match(&[s(SES_B), s(SES_A)]),
                2,
            ),
        ),
        ("a message delivered", message(Status::Delivered, None, 1)),
        (
            "a message some agents took",
            message(Status::Delivered, Some(Reason::TakenBy { k: 1, n: 3 }), 2),
        ),
        ("a message consumed", message(Status::Consumed, None, 4)),
        (
            "a message cancelled",
            message(Status::Cancelled, Some(Reason::Expired), 2),
        ),
        (
            "a message to astation, read",
            message(Status::Consumed, None, 1)
                .with_content(content(Some(SES_A)))
                .unwrap(),
        ),
        (
            "a message to astation from the owner's terminal, read",
            message(Status::Consumed, None, 1)
                .with_content(content(None))
                .unwrap(),
        ),
        (
            "a message to astation with text and no context, read",
            message(Status::Consumed, None, 1)
                .with_content(Content {
                    text: s("The build is green."),
                    context: vec![],
                    from_session: Some(s(SES_A)),
                })
                .unwrap(),
        ),
        (
            "a message to astation with a context snapshot and no text, read",
            message(Status::Consumed, None, 1)
                .with_content(Content {
                    text: s(""),
                    context: vec![snapshot("mem_release", "Tag only after the smoke test.")],
                    from_session: Some(s(SES_A)),
                })
                .unwrap(),
        ),
        (
            "the largest counter and time",
            Item::new(
                TASK,
                Kind::Task,
                Status::Working,
                None,
                (1 << 53) - 1,
                (1 << 53) - 1,
            )
            .unwrap(),
        ),
        // A sending host's own status of an item it sent, before the
        // target's first receipt: n 0.
        (
            "a sending host's own status: a task sent, n 0",
            task(Status::Sent, None, 0),
        ),
        (
            "a sending host's own status: a task relayed, n 0",
            task(Status::Relayed, None, 0),
        ),
        (
            "a sending host's own status: a task relayed, its host offline",
            task(
                Status::Relayed,
                Some(Reason::HostOffline {
                    host: s("Genie-dc1649f-956631ec"),
                }),
                0,
            ),
        ),
        (
            "a sending host's own status: a task its sender cancelled before any receipt",
            task(Status::Cancelled, Some(Reason::BySender), 0),
        ),
        (
            "a sending host's own status: a message sent, n 0",
            message(Status::Sent, None, 0),
        ),
        (
            "a sending host's own status: a message relayed, n 0",
            message(Status::Relayed, None, 0),
        ),
        (
            "a sending host's own status: a message that expired before any receipt",
            message(Status::Cancelled, Some(Reason::Expired), 0),
        ),
    ]
}

/// An `item` a host could send that a reader takes though no builder makes
/// it: a reason the table doesn't hold.
fn items_unknown_reason() -> Value {
    json!({"id": TASK, "kind": "task", "status": "delivered", "reason": "queued behind a backup", "n": 2, "at": AT})
}

/// `item` objects no reader takes, each with why.
fn items_refused() -> Vec<(&'static str, Value, &'static str)> {
    let base = || json!({"id": TASK, "kind": "task", "status": "delivered", "n": 1, "at": AT});
    let with = |key: &str, value: Value| {
        let mut o = base();
        o[key] = value;
        o
    };
    let without = |key: &str| {
        let mut o = base();
        o.as_object_mut().unwrap().remove(key);
        o
    };
    let read = |from: Value| {
        let mut o =
            json!({"id": MESSAGE, "kind": "message", "status": "consumed", "n": 1, "at": AT});
        for (k, v) in from.as_object().unwrap() {
            o[k] = v.clone();
        }
        o
    };
    let nine: Vec<ContextSnapshot> = (0..9).map(|i| snapshot(&format!("mem_{i}"), "x")).collect();
    let result = ContextSnapshot {
        kind: ContextKind::Result,
        ..snapshot("mem_1", "x")
    };
    vec![
        ("not an object", json!([base()]), "not an object"),
        ("no n", without("n"), "members"),
        ("no at", without("at"), "members"),
        ("no kind", without("kind"), "members"),
        (
            "an unknown member",
            with("answer", json!("done")),
            "members",
        ),
        ("a null reason", with("reason", Value::Null), "members"),
        ("an empty reason", with("reason", json!("")), "reason"),
        (
            "a reason with a line feed",
            with("reason", json!("agent\nworking")),
            "reason",
        ),
        (
            "a reason of 257 bytes",
            with("reason", json!("x".repeat(257))),
            "reason",
        ),
        (
            "a reason that is no text",
            with("reason", json!(7)),
            "reason",
        ),
        ("sent with n 1", with("status", json!("sent")), "n"),
        ("relayed with n 1", with("status", json!("relayed")), "n"),
        (
            "relayed with n 2 and its reason",
            json!({"id": TASK, "kind": "task", "status": "relayed", "reason": "Genie-dc1649f-956631ec is offline", "n": 2, "at": AT}),
            "n",
        ),
        ("no such status", with("status", json!("failed")), "status"),
        (
            "a status in another case",
            with("status", json!("Delivered")),
            "status",
        ),
        (
            "a message working",
            json!({"id": MESSAGE, "kind": "message", "status": "working", "n": 2, "at": AT}),
            "status",
        ),
        (
            "a message completed",
            json!({"id": MESSAGE, "kind": "message", "status": "completed", "n": 2, "at": AT}),
            "status",
        ),
        (
            "paused with no reason",
            with("status", json!("paused")),
            "reason",
        ),
        (
            "cancelled with no reason",
            with("status", json!("cancelled")),
            "reason",
        ),
        ("delivered with n 0", with("n", json!(0)), "n"),
        (
            "consumed with n 0",
            json!({"id": TASK, "kind": "task", "status": "consumed", "n": 0, "at": AT}),
            "n",
        ),
        (
            "working with n 0",
            json!({"id": TASK, "kind": "task", "status": "working", "n": 0, "at": AT}),
            "n",
        ),
        (
            "paused with n 0",
            json!({"id": TASK, "kind": "task", "status": "paused", "reason": "interrupted", "n": 0, "at": AT}),
            "n",
        ),
        (
            "completed with n 0",
            json!({"id": TASK, "kind": "task", "status": "completed", "n": 0, "at": AT}),
            "n",
        ),
        (
            "a message consumed with n 0",
            json!({"id": MESSAGE, "kind": "message", "status": "consumed", "n": 0, "at": AT}),
            "n",
        ),
        (
            "cancelled with n 0 and no reason",
            json!({"id": TASK, "kind": "task", "status": "cancelled", "n": 0, "at": AT}),
            "reason",
        ),
        ("n as text", with("n", json!("1")), "n"),
        ("n negative", with("n", json!(-1)), "n"),
        (
            "an id in upper case",
            with("id", json!(TASK.to_uppercase())),
            "id",
        ),
        (
            "an id that is no UUID v4",
            with("id", json!(result_id(TASK))),
            "id",
        ),
        ("no such kind", with("kind", json!("note")), "kind"),
        ("an at that is text", with("at", json!("now")), "at"),
        (
            "text with no context",
            read(json!({"text": "hello"})),
            "content",
        ),
        (
            "context with no text",
            read(json!({"context": []})),
            "content",
        ),
        (
            "from_session with no text",
            read(json!({"from_session": SES_A})),
            "content",
        ),
        (
            "a task with content",
            {
                let mut o = with("text", json!("hello"));
                o["context"] = json!([]);
                o
            },
            "content",
        ),
        (
            "nine context snapshots",
            read(json!({"text": "hello", "context": nine})),
            "content",
        ),
        (
            "a snapshot whose digest isn't its text's",
            read(
                json!({"text": "hello", "context": [{"kind": "memory", "id": "mem_1", "version": 1, "digest": digest(b"other"), "text": "x"}]}),
            ),
            "content",
        ),
        (
            "a snapshot with an unknown member",
            read(
                json!({"text": "hello", "context": [{"kind": "memory", "id": "mem_1", "version": 1, "digest": digest(b"x"), "text": "x", "note": 1}]}),
            ),
            "context",
        ),
        (
            "a from_session that is no session id",
            read(json!({"text": "hello", "context": [], "from_session": "ses-A"})),
            "content",
        ),
        (
            "a text with a control character",
            read(json!({"text": "hel\u{7}lo", "context": []})),
            "content",
        ),
        (
            "a text that is no text",
            read(json!({"text": 7, "context": []})),
            "text",
        ),
        (
            "a from_session that is no text",
            read(json!({"text": "hello", "context": [], "from_session": 7})),
            "from_session",
        ),
        (
            "a text over 16 KiB",
            read(json!({"text": "x".repeat(16 * 1024 + 1), "context": []})),
            "content",
        ),
        (
            "a context snapshot of kind result",
            read(json!({"text": "hello", "context": [result]})),
            "content",
        ),
        (
            "no text and no context snapshot",
            read(json!({"text": "", "context": []})),
            "content",
        ),
        (
            "a blank text and no context snapshot",
            read(json!({"text": " \n\t", "context": []})),
            "content",
        ),
    ]
}

#[test]
fn an_item_reads_as_it_was_built() {
    for (name, item) in items() {
        assert_eq!(Item::read(&item.to_json()).as_ref(), Ok(&item), "{name}");
    }
    let unknown = Item::read(&items_unknown_reason()).unwrap();
    assert_eq!(
        unknown.reason(),
        Some(&Reason::Unknown {
            text: s("queued behind a backup")
        })
    );
    assert_eq!(unknown.to_json(), items_unknown_reason());
    for (name, value, why) in items_refused() {
        assert_eq!(Item::read(&value), Err(why), "{name}");
    }
    // Beyond 2^53-1 (no strict JSON carries such a number).
    for key in ["n", "at"] {
        let mut large = items()[0].1.to_json();
        large[key] = json!(1u64 << 53);
        assert_eq!(Item::read(&large), Err(key));
    }
    // A builder makes nothing a reader refuses.
    let new = |kind, status, reason, n| Item::new(TASK, kind, status, reason, n, AT);
    // One rule for `n`: Sent and Relayed only with 0, and 0 only with Sent,
    // Relayed or Cancelled (a sending host's own status).
    for status in [Status::Sent, Status::Relayed] {
        assert!(new(Kind::Task, status, None, 0).is_ok());
        assert_eq!(new(Kind::Task, status, None, 1), Err("n"));
    }
    assert!(new(Kind::Task, Status::Cancelled, Some(Reason::BySender), 0).is_ok());
    assert!(new(Kind::Task, Status::Cancelled, Some(Reason::BySender), 1).is_ok());
    for status in [Status::Consumed, Status::Working, Status::Completed] {
        assert_eq!(new(Kind::Task, status, None, 0), Err("n"));
    }
    assert_eq!(
        new(Kind::Task, Status::Paused, Some(Reason::Failed), 0),
        Err("n")
    );
    assert_eq!(
        new(Kind::Message, Status::Paused, Some(Reason::Failed), 1),
        Err("status")
    );
    assert_eq!(new(Kind::Task, Status::Paused, None, 1), Err("reason"));
    assert_eq!(
        new(Kind::Task, Status::Delivered, Some(Reason::Expired), 1),
        Err("reason")
    );
    // The target's reason, outside this build's table, is shown as it came.
    let unknown = Reason::Unknown { text: s("queued") };
    assert_eq!(
        new(Kind::Task, Status::Delivered, Some(unknown.clone()), 1)
            .unwrap()
            .reason(),
        Some(&unknown)
    );
    assert_eq!(
        new(
            Kind::Task,
            Status::Delivered,
            Some(Reason::TakenBy { k: 3, n: 3 }),
            1
        ),
        Err("reason")
    );
    assert_eq!(new(Kind::Task, Status::Delivered, None, 0), Err("n"));
    assert_eq!(
        Item::new("task-1", Kind::Task, Status::Delivered, None, 1, AT),
        Err("id")
    );
    assert_eq!(
        Item::new(TASK, Kind::Task, Status::Delivered, None, 1, 1 << 53),
        Err("at")
    );
    let task = new(Kind::Task, Status::Consumed, None, 1).unwrap();
    assert_eq!(task.with_content(content(None)), Err("content"));
    let message = Item::new(MESSAGE, Kind::Message, Status::Consumed, None, 1, AT).unwrap();
    let mut large = content(None);
    large.text = "x".repeat(16 * 1024 + 1);
    assert_eq!(message.clone().with_content(large), Err("content"));
    // A message has text that isn't blank, or a context snapshot.
    let mut blank = content(None);
    blank.text = s("\u{a0} ");
    assert!(message.clone().with_content(blank.clone()).is_ok());
    blank.context.clear();
    assert_eq!(message.with_content(blank), Err("content"));
    // The higher counter is the one a reader keeps.
    assert!(replaces(2, 1));
    assert!(!replaces(1, 1));
    assert!(!replaces(1, 2));
}

// ---------------------------------------------------------- the receipt

fn answer(text: &str) -> ResultReply {
    ResultReply {
        result_id: result_id(TASK),
        state: ReplyState::Submitted,
        digest: digest(text.as_bytes()),
        text: s(text),
        context: vec![],
        submitted_at: Some(AT - 1_000),
        dropped: false,
    }
}

fn receipts() -> Vec<(&'static str, Receipt)> {
    let receipt =
        |status, reason, n, answer| Receipt::new(TASK, status, reason, AT, n, answer).unwrap();
    vec![
        (
            "the first receipt: delivered",
            receipt(Status::Delivered, None, 1, None),
        ),
        (
            "delivered, no agent running",
            receipt(Status::Delivered, Some(Reason::NoAgentRunning), 2, None),
        ),
        ("consumed", receipt(Status::Consumed, None, 3, None)),
        ("working", receipt(Status::Working, None, 4, None)),
        (
            "paused",
            receipt(Status::Paused, Some(Reason::NeedsADecision), 5, None),
        ),
        (
            "completed with its answer",
            receipt(
                Status::Completed,
                None,
                6,
                Some(answer("Tagged v0.20.0; the smoke test passed.")),
            ),
        ),
        (
            "completed with no answer",
            receipt(Status::Completed, None, 6, None),
        ),
        (
            "cancelled",
            receipt(Status::Cancelled, Some(Reason::SenderLeftTheGroup), 3, None),
        ),
    ]
}

/// Plaintexts no reader takes, each with why.
fn receipts_refused() -> Vec<(&'static str, String, &'static str)> {
    let canonical = |value: Value| atem_client::canonical::jcs(&value).unwrap();
    let base = || json!({"kind": "receipt", "id": TASK, "status": "delivered", "at": AT, "n": 1});
    let with = |key: &str, value: Value| {
        let mut o = base();
        o[key] = value;
        canonical(o)
    };
    let done = |answer: ResultReply| {
        let mut o = base();
        o["status"] = json!("completed");
        o["answer"] = json!(answer);
        canonical(o)
    };
    let mut other_task = answer("done");
    other_task.result_id = result_id(MESSAGE);
    let mut bad_digest = answer("done");
    bad_digest.digest = s("abc");
    let mut publishing = answer("done");
    publishing.state = ReplyState::Publishing;
    // Replies that are valid as `reply_query` returns them, and no answer.
    let unsubmitted = |state| ResultReply {
        state,
        submitted_at: None,
        ..answer("done")
    };
    let dropped = ResultReply {
        text: s(""),
        dropped: true,
        ..answer("done")
    };
    assert!(
        unsubmitted(ReplyState::Publishing).valid()
            && unsubmitted(ReplyState::Refused).valid()
            && dropped.valid()
    );
    vec![
        (
            "members in another order",
            format!(r#"{{"kind":"receipt","id":"{TASK}","status":"delivered","at":{AT},"n":1}}"#),
            "not canonical",
        ),
        (
            "white space",
            format!(r#"{{"at":{AT},"id":"{TASK}","kind":"receipt","n":1, "status":"delivered"}}"#),
            "not canonical",
        ),
        (
            "a member twice",
            format!(
                r#"{{"at":{AT},"id":"{TASK}","kind":"receipt","n":1,"n":1,"status":"delivered"}}"#
            ),
            "not strict JSON",
        ),
        ("not JSON", s("receipt"), "not strict JSON"),
        ("an array", canonical(json!([base()])), "not an object"),
        ("another kind", with("kind", json!("status")), "kind"),
        (
            "no kind",
            {
                let mut o = base();
                o.as_object_mut().unwrap().remove("kind");
                canonical(o)
            },
            "members",
        ),
        (
            "the item's kind beside it",
            with("item", json!("task")),
            "members",
        ),
        ("a null reason", with("reason", Value::Null), "members"),
        ("an empty reason", with("reason", json!("")), "reason"),
        ("sent", with("status", json!("sent")), "status"),
        ("relayed", with("status", json!("relayed")), "status"),
        // A sending host's own statuses read in an answer, never in a
        // receipt.
        (
            "sent with n 0",
            canonical(json!({"kind": "receipt", "id": TASK, "status": "sent", "at": AT, "n": 0})),
            "status",
        ),
        (
            "relayed with n 0",
            canonical(
                json!({"kind": "receipt", "id": TASK, "status": "relayed", "at": AT, "n": 0}),
            ),
            "status",
        ),
        (
            "cancelled by sender with n 0",
            canonical(
                json!({"kind": "receipt", "id": TASK, "status": "cancelled", "reason": "by sender", "at": AT, "n": 0}),
            ),
            "n",
        ),
        (
            "paused with no reason",
            with("status", json!("paused")),
            "reason",
        ),
        ("n 0", with("n", json!(0)), "n"),
        (
            "an id that is no UUID v4",
            with("id", json!("task-1")),
            "id",
        ),
        (
            "an answer beside delivered",
            with("answer", json!(answer("done"))),
            "answer",
        ),
        ("another task's answer", done(other_task), "answer"),
        (
            "an answer that isn't a valid reply",
            done(bad_digest),
            "answer",
        ),
        (
            "a reply still publishing with a submitted time",
            done(publishing),
            "answer",
        ),
        (
            "an answer with an unknown member",
            {
                let mut o = base();
                o["status"] = json!("completed");
                o["answer"] = json!(answer("done"));
                o["answer"]["note"] = json!(1);
                canonical(o)
            },
            "answer",
        ),
        (
            "an answer still publishing",
            done(unsubmitted(ReplyState::Publishing)),
            "answer",
        ),
        (
            "an answer the host refused",
            done(unsubmitted(ReplyState::Refused)),
            "answer",
        ),
        ("an answer the host dropped", done(dropped), "answer"),
        ("an at that is text", with("at", json!("now")), "at"),
        (
            "cancelled with no reason",
            with("status", json!("cancelled")),
            "reason",
        ),
        (
            "a plaintext one byte over the bound",
            over_the_bound(),
            "not strict JSON",
        ),
    ]
}

/// A receipt, canonical and within every rule but its size: one byte over a
/// host-to-host plaintext's bound.
fn over_the_bound() -> String {
    let plain = |bytes: usize| {
        let mut large = answer("done");
        large.context = vec![
            snapshot("mem_0", &"x".repeat(127 * 1024)),
            snapshot("mem_1", &"x".repeat(bytes)),
        ];
        assert!(large.valid());
        atem_client::canonical::jcs(&json!({
            "kind": "receipt", "id": TASK, "status": "completed", "at": AT, "n": 2, "answer": large,
        }))
        .unwrap()
    };
    let plain = plain(MAX_RECEIPT_BYTES + 2 - plain(1).len());
    assert_eq!(plain.len(), MAX_RECEIPT_BYTES + 1);
    plain
}

#[test]
fn a_receipt_is_its_canonical_plaintext() {
    for (name, receipt) in receipts() {
        let plain = receipt.to_bytes();
        assert_eq!(Receipt::parse(&plain).as_ref(), Ok(&receipt), "{name}");
    }
    let unknown = format!(
        r#"{{"at":{AT},"id":"{TASK}","kind":"receipt","n":2,"reason":"queued behind a backup","status":"delivered"}}"#
    );
    let read = Receipt::parse(unknown.as_bytes()).unwrap();
    assert_eq!(
        read.reason(),
        Some(&Reason::Unknown {
            text: s("queued behind a backup")
        })
    );
    assert_eq!(read.to_bytes(), unknown.as_bytes());
    for (name, plain, why) in receipts_refused() {
        assert_eq!(Receipt::parse(plain.as_bytes()), Err(why), "{name}");
    }
    let new = |status, reason, n, answer| Receipt::new(TASK, status, reason, AT, n, answer);
    assert_eq!(new(Status::Relayed, None, 1, None), Err("status"));
    // A sending host's own statuses are an answer's, never a receipt's.
    for status in [Status::Sent, Status::Relayed] {
        assert_eq!(new(status, None, 0, None), Err("status"));
    }
    assert_eq!(
        new(Status::Cancelled, Some(Reason::BySender), 0, None),
        Err("n")
    );
    assert_eq!(new(Status::Cancelled, None, 1, None), Err("reason"));
    assert_eq!(
        new(
            Status::Delivered,
            Some(Reason::Unknown { text: s("queued") }),
            1,
            None
        ),
        Err("reason")
    );
    assert_eq!(new(Status::Delivered, None, 0, None), Err("n"));
    assert_eq!(
        new(Status::Working, None, 2, Some(answer("done"))),
        Err("answer")
    );
    // An answer within its own rules that would pass the plaintext's bound.
    let mut large = answer("done");
    large.context = (0..2)
        .map(|i| snapshot(&format!("mem_{i}"), &"x".repeat(127 * 1024)))
        .collect();
    assert!(large.valid());
    assert_eq!(
        new(Status::Completed, None, 2, Some(large.clone())),
        Err("too large")
    );
    let plain = atem_client::canonical::jcs(&json!({
        "kind": "receipt", "id": TASK, "status": "completed", "at": AT, "n": 2, "answer": large,
    }))
    .unwrap();
    assert!(plain.len() > MAX_RECEIPT_BYTES);
    assert_eq!(Receipt::parse(plain.as_bytes()), Err("not strict JSON"));
}

// ---------------------------------------------------------- addresses

const REPO_KEY: &str = "github.com/agora-build/atem";

fn addresses() -> Vec<(String, Address)> {
    let group = |group: &str, host: Option<&str>, repo: Option<&str>, session: Option<&str>| {
        Address::Group(GroupAddress::new(group, host, repo, session).unwrap())
    };
    let host = "Genie-dc1649f-956631ec";
    vec![
        (s("astation"), Address::Astation),
        (s("atem"), group("atem", None, None, None)),
        (s("Atem-2"), group("Atem-2", None, None, None)),
        ("p".repeat(32), group(&"p".repeat(32), None, None, None)),
        (
            format!("atem/{host}"),
            group("atem", Some(host), None, None),
        ),
        (s("atem/Genie"), group("atem", Some("Genie"), None, None)),
        // With only two parts the second is the host, whatever its form.
        (
            format!("atem/{SES_A}"),
            group("atem", Some(SES_A), None, None),
        ),
        (
            s("atem/Genie/atem"),
            group("atem", Some("Genie"), Some("atem"), None),
        ),
        // A full repo key keeps its own `/`.
        (
            format!("atem/Genie/{REPO_KEY}"),
            group("atem", Some("Genie"), Some(REPO_KEY), None),
        ),
        (
            format!("atem/Genie/atem/{SES_A}"),
            group("atem", Some("Genie"), Some("atem"), Some(SES_A)),
        ),
        (
            format!("atem/Genie/{REPO_KEY}/{SES_A}"),
            group("atem", Some("Genie"), Some(REPO_KEY), Some(SES_A)),
        ),
        // A last part in the form of a session id is the session.
        (
            format!("atem/Genie/{SES_A}"),
            group("atem", Some("Genie"), None, Some(SES_A)),
        ),
        (
            format!("atem/Genie/{SES_A}/{SES_B}"),
            group("atem", Some("Genie"), Some(SES_A), Some(SES_B)),
        ),
        // Not a session id: a repo's name.
        (
            s("atem/Genie/ses-ABCDEFGHIJKL"),
            group("atem", Some("Genie"), Some("ses-ABCDEFGHIJKL"), None),
        ),
        (
            format!(
                "{}/{}/{}/{SES_A}",
                "p".repeat(32),
                "h".repeat(128),
                "r".repeat(256)
            ),
            group(
                &"p".repeat(32),
                Some(&"h".repeat(128)),
                Some(&"r".repeat(256)),
                Some(SES_A),
            ),
        ),
    ]
}

fn addresses_refused() -> Vec<(String, &'static str)> {
    vec![
        (s(""), "group"),
        (s("/"), "group"),
        (s("/Genie"), "group"),
        (s("my group"), "group"),
        (s("atem_2"), "group"),
        (s("atém"), "group"),
        ("p".repeat(33), "group"),
        // The reserved word is no group's address, in any case.
        (s("astation/Genie"), "group"),
        (s("Astation/Genie/atem"), "group"),
        (s("atem/"), "host"),
        (s("atem//atem"), "host"),
        (s("atem/Genie host"), "host"),
        (format!("atem/{}", "h".repeat(129)), "host"),
        (s("atem/Genie/"), "repo"),
        (s("atem/Genie//atem"), "repo"),
        (s("atem/Genie/atem/"), "repo"),
        (format!("atem/Genie/atem//{SES_A}"), "repo"),
        (format!("atem/Genie/{}", "r".repeat(257)), "repo"),
        (format!("atem/Genie/{}/{SES_A}", "r".repeat(257)), "repo"),
        // A repo part holds no control or format character and no white
        // space.
        (s("atem/Genie/my repo"), "repo"),
        (s("atem/Genie/at\u{7}em"), "repo"),
        (s("atem/Genie/atem\u{85}"), "repo"),
        (s("atem/Genie/at\u{200b}em"), "repo"),
        (s("atem/Genie/\u{202e}atem"), "repo"),
        (s("atem/Genie/at\u{3000}em"), "repo"),
        (
            format!("atem/Genie/github.com/agora build/atem/{SES_A}"),
            "repo",
        ),
        ("x".repeat(MAX_ADDRESS_BYTES + 1), "too long"),
    ]
}

#[test]
fn an_address_splits_by_the_rule() {
    for (text, address) in addresses() {
        assert_eq!(Address::parse(&text).as_ref(), Ok(&address), "{text}");
        assert_eq!(address.format(), text);
    }
    for (text, why) in addresses_refused() {
        assert_eq!(Address::parse(&text), Err(why), "{text:?}");
    }
    // The word in any case is the people in Astation.
    for word in ["Astation", "ASTATION"] {
        assert_eq!(Address::parse(word), Ok(Address::Astation));
    }
    assert_eq!(Address::Astation.format(), "astation");
    let Address::Group(full) = Address::parse(&format!("atem/Genie/{REPO_KEY}/{SES_A}")).unwrap()
    else {
        panic!("a group address");
    };
    assert_eq!(
        (full.group(), full.host(), full.repo(), full.session()),
        ("atem", Some("Genie"), Some(REPO_KEY), Some(SES_A))
    );
    // A builder makes no address that would read as another.
    let new = GroupAddress::new;
    assert_eq!(new("atem", None, Some("atem"), None), Err("host"));
    assert_eq!(new("atem", None, None, Some(SES_A)), Err("host"));
    assert_eq!(new("atem", Some("Genie"), Some(SES_A), None), Err("repo"));
    assert_eq!(
        new("atem", Some("Genie"), Some(&format!("atem/{SES_A}")), None),
        Err("repo")
    );
    assert_eq!(new("atem", Some("Genie"), Some("a//b"), None), Err("repo"));
    assert_eq!(
        new("atem", Some("Genie"), None, Some("ses-A")),
        Err("session")
    );
    assert_eq!(new("astation", None, None, None), Err("group"));
    assert_eq!(new("atem", Some("a/b"), None, None), Err("host"));
    assert!(group_address_ok("a") && !group_address_ok("AStation") && !group_address_ok(""));
    assert!(repo_part_ok(REPO_KEY) && !repo_part_ok("") && !repo_part_ok("/atem"));
    assert!(repo_part_ok("atém") && !repo_part_ok("at em") && !repo_part_ok("atem\n"));
}

// ------------------------------------------------------------ targets

const PROCESS: &str = "9b2e4c6d-8f0a-4b1c-9d3e-5f7a9b1c3d5e";
const GROUP: &str = "4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8";

fn host_triple() -> HostTarget {
    HostTarget {
        account_id: s(ACCOUNT),
        atem_device_id: s("host-a"),
        host_trust_gen: 1,
    }
}

fn targets() -> Vec<(&'static str, Target)> {
    let group = |repo: Option<&str>, session: Option<&str>| {
        Target::new(
            host_triple(),
            Aim::Group {
                group_id: s(GROUP),
                repo: repo.map(s),
                session: session.map(s),
            },
        )
        .unwrap()
    };
    vec![
        (
            "one session, named directly",
            Target::new(
                host_triple(),
                Aim::Session {
                    session_id: s(SES_A),
                    process_gen: s(PROCESS),
                },
            )
            .unwrap(),
        ),
        ("a group", group(None, None)),
        ("a group and a repo", group(Some("atem"), None)),
        ("a group and a full repo key", group(Some(REPO_KEY), None)),
        ("a group and a session", group(None, Some(SES_A))),
        (
            "a group, a repo and a session",
            group(Some("atem"), Some(SES_A)),
        ),
    ]
}

fn targets_refused() -> Vec<(&'static str, Value, &'static str)> {
    let direct = || json!({"account_id": ACCOUNT, "atem_device_id": "host-a", "host_trust_gen": 1, "session_id": SES_A, "process_gen": PROCESS});
    let group = || json!({"account_id": ACCOUNT, "atem_device_id": "host-a", "host_trust_gen": 1, "group_id": GROUP});
    let with = |mut o: Value, key: &str, value: Value| {
        o[key] = value;
        o
    };
    let without = |mut o: Value, key: &str| {
        o.as_object_mut().unwrap().remove(key);
        o
    };
    vec![
        ("not an object", json!("atem"), "not an object"),
        (
            "both forms",
            with(direct(), "group_id", json!(GROUP)),
            "members",
        ),
        ("neither form", without(group(), "group_id"), "members"),
        (
            "a session with no process_gen",
            without(direct(), "process_gen"),
            "members",
        ),
        (
            "a repo beside a session named directly",
            with(direct(), "repo", json!("atem")),
            "members",
        ),
        (
            "no host_trust_gen",
            without(group(), "host_trust_gen"),
            "members",
        ),
        (
            "an unknown member",
            with(group(), "host", json!("Genie")),
            "members",
        ),
        ("a null repo", with(group(), "repo", Value::Null), "members"),
        (
            "an empty account_id",
            with(group(), "account_id", json!("")),
            "host",
        ),
        (
            "a session_id that is no session id",
            with(direct(), "session_id", json!("ses-A")),
            "session_id",
        ),
        (
            "a process_gen that is no UUID v4",
            with(direct(), "process_gen", json!("gen-1")),
            "process_gen",
        ),
        (
            "a group_id that is no UUID v4",
            with(group(), "group_id", json!("atem")),
            "group_id",
        ),
        ("an empty repo", with(group(), "repo", json!("")), "repo"),
        (
            "a repo over 256 bytes",
            with(group(), "repo", json!("r".repeat(257))),
            "repo",
        ),
        (
            "a repo that is no text",
            with(group(), "repo", json!(7)),
            "repo",
        ),
        (
            "a session that is no session id",
            with(group(), "session", json!("atem")),
            "session",
        ),
        (
            "a repo with a space",
            with(group(), "repo", json!("my repo")),
            "repo",
        ),
        (
            "a repo with a control character",
            with(group(), "repo", json!("at\u{7}em")),
            "repo",
        ),
        (
            "a repo with a format character",
            with(group(), "repo", json!("at\u{200b}em")),
            "repo",
        ),
        (
            "an account_id that is no text",
            with(group(), "account_id", json!(7)),
            "account_id",
        ),
        (
            "an atem_device_id that is no text",
            with(direct(), "atem_device_id", json!(["host-a"])),
            "atem_device_id",
        ),
        (
            "a host_trust_gen that is text",
            with(group(), "host_trust_gen", json!("1")),
            "host_trust_gen",
        ),
    ]
}

#[test]
fn a_target_names_a_session_or_an_address() {
    for (name, target) in targets() {
        assert_eq!(
            Target::read(&target.to_json()).as_ref(),
            Ok(&target),
            "{name}"
        );
        assert_eq!(target.host(), &host_triple());
    }
    for (name, value, why) in targets_refused() {
        assert_eq!(Target::read(&value), Err(why), "{name}");
    }
    let mut large = targets()[0].1.to_json();
    large["host_trust_gen"] = json!(1u64 << 53);
    assert_eq!(Target::read(&large), Err("host_trust_gen"));
    let bad = Aim::Group {
        group_id: s(GROUP),
        repo: Some(s("a//b")),
        session: None,
    };
    assert_eq!(Target::new(host_triple(), bad), Err("repo"));
}

fn shapes() -> Map<String, Value> {
    let named = |name: &str, key: &str, value: Value| json!({"name": name, key: value});
    let refused = |cases: Vec<(&'static str, Value, &'static str)>, key: &str| -> Value {
        cases
            .into_iter()
            .map(|(name, value, why)| json!({"name": name, key: value, "why": why}))
            .collect()
    };
    let address = |text: String, address: Address| match address {
        Address::Astation => json!({"text": text, "astation": true}),
        Address::Group(a) => {
            let mut o = json!({"text": text, "group": a.group()});
            for (key, part) in [
                ("host", a.host()),
                ("repo", a.repo()),
                ("session", a.session()),
            ] {
                if let Some(part) = part {
                    o[key] = json!(part);
                }
            }
            o
        }
    };
    Map::from_iter([
        (
            s("items"),
            items()
                .into_iter()
                .map(|(name, item)| named(name, "result", json!({"kind": "item", "item": item.to_json()})))
                .chain([named(
                    "a reason the table doesn't hold",
                    "result",
                    json!({"kind": "item", "item": items_unknown_reason()}),
                )])
                .collect(),
        ),
        (
            s("items_refused"),
            items_refused()
                .into_iter()
                .map(|(name, item, why)| json!({"name": name, "result": {"kind": "item", "item": item}, "why": why}))
                .collect(),
        ),
        (
            s("receipts"),
            receipts()
                .into_iter()
                .map(|(name, receipt)| named(name, "plain", json!(String::from_utf8(receipt.to_bytes()).unwrap())))
                .collect(),
        ),
        (
            s("receipts_refused"),
            receipts_refused()
                .into_iter()
                .map(|(name, plain, why)| json!({"name": name, "plain": plain, "why": why}))
                .collect(),
        ),
        (
            s("addresses"),
            addresses().into_iter().map(|(text, a)| address(text, a)).collect(),
        ),
        (
            s("addresses_refused"),
            addresses_refused()
                .into_iter()
                .map(|(text, why)| json!({"text": text, "why": why}))
                .collect(),
        ),
        (
            s("targets"),
            targets()
                .into_iter()
                .map(|(name, target)| named(name, "target", target.to_json()))
                .collect(),
        ),
        (s("targets_refused"), refused(targets_refused(), "target")),
    ])
}

// ---------------------------------------- requests and the activity list

const MSG: &str = "11111111-1111-4111-8111-111111111111";
const DECISION: &str = "22222222-2222-4222-8222-222222222222";
const ANSWER: &str = "33333333-3333-4333-8333-333333333333";
const ATTACHMENT: &str = "44444444-4444-4444-8444-444444444444";
const OTHER_GROUP: &str = "5f6a7b8c-9d0e-4f1a-b2c3-d4e5f6a7b8c9";
const SES_D: &str = "ses-dddddddddddd";
/// A rollback task's id.
const ROLLBACK: &str = "55555555-5555-4555-8555-555555555555";
/// A schedule's id.
const SCHEDULE: &str = "66666666-6666-4666-8666-666666666666";

fn set(mut o: Value, key: &str, value: Value) -> Value {
    o[key] = value;
    o
}

fn unset(mut o: Value, key: &str) -> Value {
    o.as_object_mut().unwrap().remove(key);
    o
}

fn resume() -> Request {
    Request::work_resume(MSG, &host_triple(), TASK, DECISION)
}

fn done() -> Request {
    Request::work_done(MSG, &host_triple(), TASK, DECISION)
}

fn list(group_id: Option<&str>, after: u64) -> Request {
    Request::activity_list(MSG, &host_triple(), group_id, after)
}

/// A cancel of the task or the message `id`.
fn cancel(id: &str) -> Request {
    Request::work_cancel(MSG, &host_triple(), id)
}

fn query() -> Request {
    Request::work_query(MSG, &host_triple(), TASK)
}

fn message_query() -> Request {
    Request::message_query(MSG, &host_triple(), MESSAGE)
}

fn interrupt(rollback: Option<&str>) -> Request {
    Request::work_interrupt(MSG, &host_triple(), TASK, rollback)
}

/// A message from a member device to one session named directly.
fn message() -> Message {
    let content = content(None);
    Message {
        message_id: s(MESSAGE),
        workflow_id: s(DECISION),
        sender: s("member:phone-1"),
        created_at: AT,
        expires_at: AT + 24 * 60 * 60 * 1000,
        target: targets()[0].1.clone(),
        text: content.text,
        context: content.context,
    }
}

fn publish(message: Message) -> Request {
    Request::message_publish(MSG, &host_triple(), message)
}

/// A service's message to an address, its text blank beside a snapshot.
fn service_message() -> Message {
    Message {
        sender: s("service:ci"),
        target: Target::new(
            host_triple(),
            Aim::Group {
                group_id: s(GROUP),
                repo: None,
                session: None,
            },
        )
        .unwrap(),
        text: String::new(),
        ..message()
    }
}

fn requests() -> Vec<(&'static str, Request)> {
    vec![
        ("resume a task paused with its turn over", resume()),
        (
            "a task paused with its turn over is done as it stands",
            done(),
        ),
        ("the activity list from its start", list(None, 0)),
        ("one group's activity after a cursor", list(Some(GROUP), 41)),
        ("the largest cursor", list(None, (1 << 53) - 1)),
        ("cancel a task", cancel(TASK)),
        ("cancel a message", cancel(MESSAGE)),
        ("a task's status", query()),
        ("a message's status", message_query()),
        (
            "a member device's message to one session",
            publish(message()),
        ),
        (
            "a service's message to a group, a snapshot its only content",
            publish(service_message()),
        ),
        ("interrupt a task's running turn", interrupt(None)),
        (
            "interrupt a task's turn and queue its rollback task",
            interrupt(Some(ROLLBACK)),
        ),
    ]
}

/// Messages whose `data` no reader takes as one of the eight requests, each
/// with why.
fn requests_refused() -> Vec<(&'static str, Value, &'static str)> {
    let resume = || resume().to_json()["data"].clone();
    let list = || list(Some(GROUP), 41).to_json()["data"].clone();
    let cancel = || cancel(TASK).to_json()["data"].clone();
    let query = || query().to_json()["data"].clone();
    let message_query = || message_query().to_json()["data"].clone();
    let interrupt = || interrupt(None).to_json()["data"].clone();
    let rollback = |value: Value| set(interrupt(), "rollback", value);
    let publish = |edit: &dyn Fn(&mut Value)| {
        let mut data = publish(message()).to_json()["data"].clone();
        edit(&mut data["message"]);
        data
    };
    let long = snapshot("mem_release", &"c".repeat(17 * 1024));
    let mut no_gen = resume();
    no_gen["host"]
        .as_object_mut()
        .unwrap()
        .remove("host_trust_gen");
    vec![
        (
            "a decision without its request_id",
            unset(resume(), "request_id"),
            "members",
        ),
        (
            "a null request_id",
            set(resume(), "request_id", Value::Null),
            "members",
        ),
        (
            "a request_id that is no UUID v4",
            set(resume(), "request_id", json!("decision-1")),
            "request_id",
        ),
        (
            "a task_id that is a UUID v5",
            set(resume(), "task_id", json!(result_id(TASK))),
            "task_id",
        ),
        (
            "a member a decision doesn't have",
            set(resume(), "detail", json!("try again")),
            "members",
        ),
        ("v 2", set(resume(), "v", json!(2)), "v"),
        (
            "an id that is no UUID v4",
            set(resume(), "id", json!("1")),
            "id",
        ),
        ("a host triple without its generation", no_gen, "host"),
        (
            "an op that is none of the eight",
            set(resume(), "op", json!("work_retry")),
            "op",
        ),
        ("no op", unset(resume(), "op"), "op"),
        ("not an object", json!([resume()]), "not an object"),
        (
            "a list without its cursor",
            unset(list(), "after"),
            "members",
        ),
        (
            "a null group_id",
            set(list(), "group_id", Value::Null),
            "members",
        ),
        (
            "a group_id that is no UUID v4",
            set(list(), "group_id", json!("atem")),
            "group_id",
        ),
        (
            "a negative cursor",
            set(list(), "after", json!(-1)),
            "after",
        ),
        (
            "a cursor as text",
            set(list(), "after", json!("41")),
            "after",
        ),
        (
            "a list with a limit",
            set(list(), "limit", json!(64)),
            "members",
        ),
        (
            "a list with a request_id",
            set(list(), "request_id", json!(DECISION)),
            "members",
        ),
        (
            "a cancel without its task_id",
            unset(cancel(), "task_id"),
            "members",
        ),
        (
            "a cancel with a request_id",
            set(cancel(), "request_id", json!(DECISION)),
            "members",
        ),
        (
            "a cancel naming its message by message_id",
            set(unset(cancel(), "task_id"), "message_id", json!(MESSAGE)),
            "members",
        ),
        (
            "a cancel of a UUID v5",
            set(cancel(), "task_id", json!(result_id(TASK))),
            "task_id",
        ),
        (
            "a cancel with a rollback",
            set(cancel(), "rollback", json!({"task_id": ROLLBACK})),
            "members",
        ),
        (
            "a query of a UUID v5",
            set(query(), "task_id", json!(result_id(TASK))),
            "task_id",
        ),
        (
            "a query with a null task_id",
            set(query(), "task_id", Value::Null),
            "members",
        ),
        (
            "a message query naming a task_id",
            set(
                unset(message_query(), "message_id"),
                "task_id",
                json!(MESSAGE),
            ),
            "members",
        ),
        (
            "a message_id that is no UUID v4",
            set(message_query(), "message_id", json!("message-1")),
            "message_id",
        ),
        (
            "a message without its message",
            unset(publish(&|_| {}), "message"),
            "members",
        ),
        (
            "a message with recipients",
            publish(&|m| m["recipients"] = json!([])),
            "message",
        ),
        (
            "a message with a mark",
            publish(&|m| m["mark"] = json!({"mark_id": "mark-1"})),
            "message",
        ),
        (
            "a message naming the message it answers",
            publish(&|m| m["reply_to"] = json!(TASK)),
            "message",
        ),
        (
            "a message whose id is no UUID v4",
            publish(&|m| m["message_id"] = json!(result_id(TASK))),
            "message",
        ),
        (
            "a message from a browser grant",
            publish(&|m| m["sender"] = json!("browser:grant-1")),
            "message",
        ),
        (
            "a message from a host",
            publish(&|m| m["sender"] = json!("host:host-a")),
            "message",
        ),
        (
            "a message that expires when it was created",
            publish(&|m| m["expires_at"] = json!(AT)),
            "message",
        ),
        (
            "a message that lives longer than a day",
            publish(&|m| m["expires_at"] = json!(AT + 24 * 60 * 60 * 1000 + 1)),
            "message",
        ),
        (
            "a message to another host",
            publish(&|m| m["target"]["atem_device_id"] = json!("host-z")),
            "message",
        ),
        (
            "a blank message with no snapshot",
            publish(&|m| {
                m["text"] = json!(" \n");
                m["context"] = json!([]);
            }),
            "message",
        ),
        (
            "a message's text over 16 KiB",
            publish(&|m| m["text"] = json!("t".repeat(16 * 1024 + 1))),
            "message",
        ),
        (
            "a message whose prompt is over 32 KiB",
            publish(&|m| {
                m["text"] = json!("t".repeat(16 * 1024));
                m["context"] = json!([long]);
            }),
            "message",
        ),
        ("a null rollback", rollback(Value::Null), "members"),
        (
            "a rollback that is an id, not an object",
            rollback(json!(ROLLBACK)),
            "rollback",
        ),
        (
            "a rollback without its task_id",
            rollback(json!({})),
            "rollback",
        ),
        (
            "a rollback with a member it doesn't have",
            rollback(json!({"task_id": ROLLBACK, "prompt": "undo it"})),
            "rollback",
        ),
        (
            "a rollback id that is no UUID v4",
            rollback(json!({"task_id": "undo-1"})),
            "rollback",
        ),
        (
            "a rollback under the interrupted task's own id",
            rollback(json!({"task_id": TASK})),
            "rollback",
        ),
        (
            "an interrupt of a UUID v5, with a rollback no reader takes",
            set(
                rollback(json!({"task_id": "undo-1"})),
                "task_id",
                json!(result_id(TASK)),
            ),
            "task_id",
        ),
    ]
}

#[test]
fn the_requests_read_as_they_were_built() {
    for (name, request) in requests() {
        assert!(request.valid(), "{name}");
        let message = request.to_json();
        assert_eq!(message["type"], "session", "{name}");
        assert_eq!(
            Request::from_data(&message["data"]).as_ref(),
            Ok(&request),
            "{name}"
        );
        assert_eq!(request.id(), MSG);
        assert_eq!(request.host(), &host_triple());
    }
    for (name, data, why) in requests_refused() {
        assert_eq!(Request::from_data(&data), Err(why), "{name}");
    }
    // What a builder can hold and no reader takes isn't valid.
    for (request, why) in [
        (
            Request::work_resume("1", &host_triple(), TASK, DECISION),
            "id",
        ),
        (
            Request::work_resume(MSG, &host_triple(), "task", DECISION),
            "task_id",
        ),
        (
            Request::work_done(MSG, &host_triple(), TASK, "again"),
            "request_id",
        ),
        (
            Request::work_done(MSG, &host_triple(), &result_id(TASK), DECISION),
            "task_id",
        ),
        (list(Some("atem"), 0), "group_id"),
        (list(None, 1 << 53), "after"),
        (cancel("task"), "task_id"),
        (cancel(&result_id(TASK)), "task_id"),
        (Request::work_query(MSG, &host_triple(), "task"), "task_id"),
        (
            Request::message_query(MSG, &host_triple(), "message"),
            "message_id",
        ),
        (
            Request::work_interrupt(MSG, &host_triple(), "task", None),
            "task_id",
        ),
        (interrupt(Some("undo-1")), "rollback"),
        (interrupt(Some(TASK)), "rollback"),
    ] {
        assert!(!request.valid(), "{request:?}");
        assert_eq!(Request::from_data(&request.to_json()["data"]), Err(why));
    }
    // Over host work's request bound.
    let large = set(
        resume().to_json()["data"].clone(),
        "pad",
        json!("x".repeat(256 * 1024)),
    );
    assert_eq!(Request::from_data(&large), Err("too large"));
    // A decision is host work's; the list has its own feature. A cancel, a
    // query and an interrupt are host work's too, a message and its query
    // host messages'.
    assert_eq!(WORK_FEATURE, "host.work");
    assert_eq!(ACTIVITY_FEATURE, "host.activity");
    assert_eq!(MESSAGES_FEATURE, "host.messages");
    assert_eq!(INTERRUPT_ROLLBACK_FEATURE, "host.interrupt_rollback");
    for (request, feature) in [
        (resume(), WORK_FEATURE),
        (done(), WORK_FEATURE),
        (list(None, 0), ACTIVITY_FEATURE),
        (cancel(TASK), WORK_FEATURE),
        (cancel(MESSAGE), WORK_FEATURE),
        (query(), WORK_FEATURE),
        (publish(message()), MESSAGES_FEATURE),
        (message_query(), MESSAGES_FEATURE),
        (interrupt(None), WORK_FEATURE),
    ] {
        assert_eq!(request.feature(), feature);
        assert!(request.available_in(&[feature]));
        assert!(request.available_in(&["chat.history", feature]));
        assert!(!request.available_in::<&str>(&[]));
    }
    assert!(!resume().available_in(&[ACTIVITY_FEATURE]));
    assert!(!list(None, 0).available_in(&[WORK_FEATURE]));
    assert!(!message_query().available_in(&[WORK_FEATURE]));
    assert!(!query().available_in(&[MESSAGES_FEATURE]));
    // An interrupt with a rollback needs host.interrupt_rollback too.
    let rollback = interrupt(Some(ROLLBACK));
    assert_eq!(rollback.feature(), WORK_FEATURE);
    assert!(!rollback.available_in(&[WORK_FEATURE]));
    assert!(!rollback.available_in(&[INTERRUPT_ROLLBACK_FEATURE]));
    assert!(rollback.available_in(&[INTERRUPT_ROLLBACK_FEATURE, WORK_FEATURE]));
}

/// Whether a request is a `work_interrupt` with `rollback`: what a gate's
/// `rollback: true` says.
fn asks_rollback(request: &Request) -> bool {
    request.to_json()["data"].get("rollback").is_some()
}

fn gates() -> Value {
    [
        (resume(), vec![WORK_FEATURE]),
        (resume(), vec![ACTIVITY_FEATURE]),
        (done(), vec![WORK_FEATURE, ACTIVITY_FEATURE]),
        (done(), vec![]),
        (list(None, 0), vec![ACTIVITY_FEATURE]),
        (list(None, 0), vec![WORK_FEATURE]),
        (list(None, 0), vec!["host.reply", "host.messages"]),
        (cancel(TASK), vec![WORK_FEATURE]),
        (cancel(TASK), vec![MESSAGES_FEATURE, ACTIVITY_FEATURE]),
        (query(), vec![WORK_FEATURE]),
        (query(), vec![]),
        (publish(message()), vec![MESSAGES_FEATURE]),
        (publish(message()), vec![WORK_FEATURE]),
        (message_query(), vec![MESSAGES_FEATURE]),
        (message_query(), vec![WORK_FEATURE]),
        (interrupt(None), vec![WORK_FEATURE]),
        (
            interrupt(None),
            vec!["host.reply", INTERRUPT_ROLLBACK_FEATURE],
        ),
        (
            interrupt(Some(ROLLBACK)),
            vec![WORK_FEATURE, INTERRUPT_ROLLBACK_FEATURE],
        ),
        (interrupt(Some(ROLLBACK)), vec![WORK_FEATURE]),
        (
            interrupt(Some(ROLLBACK)),
            vec!["host.reply", INTERRUPT_ROLLBACK_FEATURE],
        ),
    ]
    .into_iter()
    .map(|(request, features)| {
        let mut gate = json!({
            "request": request.to_json()["data"]["op"],
            "features": features,
            "available": request.available_in(&features),
        });
        if asks_rollback(&request) {
            gate["rollback"] = json!(true);
        }
        gate
    })
    .collect()
}

fn from(sender: &str, session: Option<&str>) -> EntryFrom {
    EntryFrom {
        sender: s(sender),
        session: session.map(s),
    }
}

fn to_host(host_id: &str, sessions: &[&str]) -> EntryTo {
    EntryTo::Host {
        host_id: s(host_id),
        sessions: sessions.iter().map(|id| s(id)).collect(),
    }
}

/// The id of the activity examples' item `i`.
fn item_id(i: u64) -> String {
    format!("aaaaaaaa-0000-4000-8000-{i:012x}")
}

/// A host's activity list: entry `i` has `seq` `i + 1`.
fn entries() -> Vec<(&'static str, Entry)> {
    let host_a = |session| from("host:host-a", Some(session));
    let rows: Vec<(
        &'static str,
        String,
        Kind,
        Option<&str>,
        EntryFrom,
        EntryTo,
        Status,
        Option<Reason>,
        u64,
    )> = vec![
        (
            "a task a phone sent, working",
            s(TASK),
            Kind::Task,
            Some(GROUP),
            from("member:dev-phone", None),
            to_host("host-a", &[SES_A]),
            Status::Working,
            None,
            4,
        ),
        (
            "a message an agent on another host sent to three agents, one took it",
            s(MESSAGE),
            Kind::Message,
            Some(GROUP),
            from("host:host-b", Some(SES_D)),
            to_host("host-a", &[SES_A, SES_B, SES_C]),
            Status::Delivered,
            Some(Reason::TakenBy { k: 1, n: 3 }),
            2,
        ),
        (
            "a message this host sent, before Station took it",
            item_id(3),
            Kind::Message,
            Some(GROUP),
            host_a(SES_A),
            to_host("host-b", &[]),
            Status::Sent,
            None,
            0,
        ),
        (
            "a task this host sent, its target offline",
            item_id(4),
            Kind::Task,
            Some(GROUP),
            host_a(SES_A),
            to_host("host-b", &[]),
            Status::Relayed,
            Some(Reason::HostOffline { host: s("host-b") }),
            0,
        ),
        (
            "a message to the people in Astation, read",
            item_id(5),
            Kind::Message,
            Some(GROUP),
            host_a(SES_B),
            EntryTo::Astation,
            Status::Consumed,
            None,
            1,
        ),
        (
            "an item with no group",
            item_id(6),
            Kind::Task,
            None,
            from("member:dev-mac", None),
            to_host("host-a", &[SES_B]),
            Status::Delivered,
            Some(Reason::AgentWorking),
            2,
        ),
        (
            "a service's task that needs a decision",
            item_id(7),
            Kind::Task,
            Some(OTHER_GROUP),
            from("service:ci-bot", None),
            to_host("host-a", &[SES_A]),
            Status::Paused,
            Some(Reason::NeedsADecision),
            5,
        ),
        (
            "a task its sender cancelled before an agent took it",
            item_id(8),
            Kind::Task,
            Some(OTHER_GROUP),
            from("member:dev-phone", None),
            to_host("host-a", &[]),
            Status::Cancelled,
            Some(Reason::BySender),
            2,
        ),
        (
            "a task completed",
            item_id(9),
            Kind::Task,
            Some(GROUP),
            from("browser:grant-1", None),
            to_host("host-a", &[SES_C]),
            Status::Completed,
            None,
            7,
        ),
    ];
    rows.into_iter()
        .zip(1u64..)
        .map(
            |((name, id, kind, group, from, to, status, reason, n), seq)| {
                let entry = Entry::new(
                    seq,
                    &id,
                    kind,
                    group,
                    from,
                    to,
                    status,
                    reason,
                    n,
                    AT,
                    AT + seq * 1_000,
                )
                .unwrap_or_else(|why| panic!("{name}: {why}"));
                (name, entry)
            },
        )
        .collect()
}

/// What a sending host records itself, before any receipt: a Cancelled
/// with `n` 0. Not one of the pages' entries.
fn entry_own_cancel() -> Entry {
    Entry::new(
        10,
        &item_id(10),
        Kind::Task,
        Some(GROUP),
        from("host:host-a", Some(SES_A)),
        to_host("host-b", &[]),
        Status::Cancelled,
        Some(Reason::Expired),
        0,
        AT,
        AT + 10_000,
    )
    .unwrap()
}

/// A run of a schedule (§16): a task its member device sent, with the
/// schedule's id. Not one of the pages' entries.
fn entry_run() -> Entry {
    Entry::new(
        11,
        &item_id(11),
        Kind::Task,
        Some(GROUP),
        from("member:dev-phone", None),
        to_host("host-a", &[SES_A]),
        Status::Working,
        None,
        3,
        AT,
        AT + 11_000,
    )
    .unwrap()
    .of_schedule(SCHEDULE)
    .unwrap()
}

/// An entry a host could send that a reader takes though no builder makes
/// it: a reason the table doesn't hold.
fn entry_unknown_reason() -> Value {
    set(
        entries()[5].1.to_json(),
        "reason",
        json!("queued behind a backup"),
    )
}

/// 33 session ids.
fn too_many_sessions() -> Vec<String> {
    let digits = b"abcdefghijklmnopqrstuvwxyz234567";
    (0..33)
        .map(|i| {
            format!(
                "ses-aaaaaaaaaa{}{}",
                digits[i / 32] as char,
                digits[i % 32] as char
            )
        })
        .collect()
}

/// Entries no reader takes, each with why.
fn entries_refused() -> Vec<(&'static str, Value, &'static str)> {
    let task = || entries()[0].1.to_json();
    let message = || entries()[1].1.to_json();
    let run = || entry_run().to_json();
    let to = |entry: Value, to: Value| set(entry, "to", to);
    // Entry `i` with the counter `n`.
    let counted = |i: usize, n: u64| set(entries()[i].1.to_json(), "n", json!(n));
    vec![
        ("seq 0", set(task(), "seq", json!(0)), "seq"),
        ("no seq", unset(task(), "seq"), "members"),
        (
            "a member an entry doesn't have",
            set(task(), "text", json!("hello")),
            "members",
        ),
        (
            "a null group_id",
            set(task(), "group_id", Value::Null),
            "members",
        ),
        (
            "a group_id that is no UUID v4",
            set(task(), "group_id", json!("atem")),
            "group_id",
        ),
        (
            "an id that is no UUID v4",
            set(task(), "id", json!("task-1")),
            "id",
        ),
        (
            "a kind that is neither",
            set(task(), "kind", json!("note")),
            "kind",
        ),
        (
            "a status no item has",
            set(task(), "status", json!("failed")),
            "status",
        ),
        (
            "a message working",
            set(task(), "kind", json!("message")),
            "status",
        ),
        (
            "paused without its reason",
            set(task(), "status", json!("paused")),
            "reason",
        ),
        (
            "an empty reason",
            set(task(), "reason", json!("")),
            "reason",
        ),
        (
            "sent with a counter",
            set(task(), "status", json!("sent")),
            "n",
        ),
        ("a negative counter", set(task(), "n", json!(-1)), "n"),
        ("relayed with a counter", counted(3, 1), "n"),
        // Only Sent, Relayed and a Cancelled the host recorded itself come
        // before the target's first receipt.
        ("delivered with no counter", counted(5, 0), "n"),
        ("consumed with no counter", counted(4, 0), "n"),
        ("working with no counter", counted(0, 0), "n"),
        ("paused with no counter", counted(6, 0), "n"),
        ("completed with no counter", counted(8, 0), "n"),
        ("no created_at", unset(task(), "created_at"), "members"),
        (
            "a created_at as text",
            set(task(), "created_at", json!("now")),
            "created_at",
        ),
        (
            "a changed_at as text",
            set(task(), "changed_at", json!("now")),
            "changed_at",
        ),
        (
            "a sender that is no principal",
            set(task(), "from", json!({"sender": "dev-phone"})),
            "from",
        ),
        (
            "a sender of a form no principal has",
            set(task(), "from", json!({"sender": "agent:dev-phone"})),
            "from",
        ),
        (
            "a sender whose id is outside the id rule",
            set(task(), "from", json!({"sender": "member:dev phone"})),
            "from",
        ),
        (
            "a host sender whose id is outside the host id rule",
            set(task(), "from", json!({"sender": "host:host.b"})),
            "from",
        ),
        (
            "a sending session that is no session id",
            set(
                task(),
                "from",
                json!({"sender": "host:host-b", "session": "claude"}),
            ),
            "from",
        ),
        (
            "a from with a member it doesn't have",
            set(
                task(),
                "from",
                json!({"sender": "host:host-b", "host": "host-b"}),
            ),
            "from",
        ),
        (
            "a from that is text",
            set(task(), "from", json!("member:dev-phone")),
            "from",
        ),
        (
            "a task that reached two agents",
            to(
                task(),
                json!({"host_id": "host-a", "sessions": [SES_A, SES_B]}),
            ),
            "to",
        ),
        (
            "the same agent twice",
            to(
                message(),
                json!({"host_id": "host-a", "sessions": [SES_A, SES_A]}),
            ),
            "to",
        ),
        (
            "an empty sessions list",
            to(message(), json!({"host_id": "host-a", "sessions": []})),
            "to",
        ),
        (
            "a message that reached 33 agents",
            to(
                message(),
                json!({"host_id": "host-a", "sessions": too_many_sessions()}),
            ),
            "to",
        ),
        (
            "an agent that is no session id",
            to(
                message(),
                json!({"host_id": "host-a", "sessions": ["claude"]}),
            ),
            "to",
        ),
        (
            "sessions that is no list",
            to(message(), json!({"host_id": "host-a", "sessions": SES_A})),
            "to",
        ),
        (
            "a host_id outside the id rule",
            to(message(), json!({"host_id": "host a"})),
            "to",
        ),
        (
            "a task to the people in Astation",
            to(task(), json!({"astation": true})),
            "to",
        ),
        (
            "astation false",
            to(message(), json!({"astation": false})),
            "to",
        ),
        (
            "astation beside a host",
            to(message(), json!({"astation": true, "host_id": "host-a"})),
            "to",
        ),
        ("a to with neither", to(message(), json!({})), "to"),
        (
            "a schedule_id that is no UUID v4",
            set(run(), "schedule_id", json!("nightly")),
            "schedule_id",
        ),
        (
            "a null schedule_id",
            set(run(), "schedule_id", Value::Null),
            "members",
        ),
        (
            "a message with a schedule_id",
            set(message(), "schedule_id", json!(SCHEDULE)),
            "schedule_id",
        ),
        (
            "a service's task with a schedule_id",
            set(entries()[6].1.to_json(), "schedule_id", json!(SCHEDULE)),
            "schedule_id",
        ),
    ]
}

#[test]
fn an_activity_entry_reads_as_it_was_built() {
    for (name, entry) in entries() {
        let value = entry.to_json();
        assert_eq!(Entry::read(&value).as_ref(), Ok(&entry), "{name}");
        // No text, context or answer.
        for key in ["text", "context", "answer", "from_session", "at"] {
            assert!(value.get(key).is_none(), "{name}: {key}");
        }
        assert_eq!(value.get("reason").is_some(), entry.reason().is_some());
        assert_eq!(value.get("group_id").is_some(), entry.group_id().is_some());
        assert_eq!(entry.schedule_id(), None);
        assert!(value.get("schedule_id").is_none(), "{name}");
    }
    let unknown = Entry::read(&entry_unknown_reason()).unwrap();
    assert_eq!(
        unknown.reason(),
        Some(&Reason::Unknown {
            text: s("queued behind a backup")
        })
    );
    assert_eq!(unknown.to_json(), entry_unknown_reason());
    let own = entry_own_cancel();
    assert_eq!(Entry::read(&own.to_json()).as_ref(), Ok(&own));
    assert_eq!((own.status(), own.n()), (Status::Cancelled, 0));
    let run = entry_run();
    assert_eq!(Entry::read(&run.to_json()).as_ref(), Ok(&run));
    assert_eq!(run.schedule_id(), Some(SCHEDULE));
    let of_schedule = |i: usize, id| entries()[i].1.clone().of_schedule(id).err();
    assert_eq!(of_schedule(0, SCHEDULE), None, "a member device's task");
    assert_eq!(of_schedule(0, "nightly"), Some("schedule_id"));
    for (i, other) in [(1, "a message"), (3, "a host's"), (6, "a service's")] {
        assert_eq!(of_schedule(i, SCHEDULE), Some("schedule_id"), "{other}");
    }
    for (name, value, why) in entries_refused() {
        assert_eq!(Entry::read(&value).err(), Some(why), "{name}");
    }
    let (_, first) = entries().remove(0);
    assert_eq!(first.seq(), 1);
    assert_eq!(first.id(), TASK);
    assert_eq!(first.kind(), Kind::Task);
    assert_eq!(first.group_id(), Some(GROUP));
    assert_eq!(first.from(), &from("member:dev-phone", None));
    assert_eq!(first.to(), &to_host("host-a", &[SES_A]));
    assert_eq!(first.status(), Status::Working);
    assert_eq!(first.n(), 4);
    assert_eq!((first.created_at(), first.changed_at()), (AT, AT + 1_000));

    // What the file can't hold: a number beyond 2^53-1.
    let large = 1u64 << 53;
    for (key, why) in [
        ("seq", "seq"),
        ("n", "n"),
        ("created_at", "created_at"),
        ("changed_at", "changed_at"),
    ] {
        let value = set(first.to_json(), key, json!(large));
        assert_eq!(Entry::read(&value).err(), Some(why));
    }
    let build = |kind, to, status, reason: Option<Reason>, n| {
        Entry::new(
            1,
            TASK,
            kind,
            Some(GROUP),
            from("member:dev-phone", None),
            to,
            status,
            reason,
            n,
            AT,
            AT,
        )
        .err()
    };
    let host = || to_host("host-a", &[SES_A]);
    assert_eq!(
        build(Kind::Task, EntryTo::Astation, Status::Delivered, None, 1),
        Some("to")
    );
    assert_eq!(
        build(Kind::Message, host(), Status::Completed, None, 1),
        Some("status")
    );
    assert_eq!(
        build(Kind::Task, host(), Status::Relayed, None, 1),
        Some("n")
    );
    // Before the target's first receipt an entry's counter is 0: with Sent
    // and Relayed always, with a Cancelled this host recorded itself, and
    // with no other status.
    assert_eq!(
        build(Kind::Task, host(), Status::Delivered, None, 0),
        Some("n")
    );
    assert_eq!(build(Kind::Task, host(), Status::Sent, None, 1), Some("n"));
    for n in [0, 1] {
        assert_eq!(
            build(
                Kind::Task,
                host(),
                Status::Cancelled,
                Some(Reason::BySender),
                n
            ),
            None
        );
    }
}

fn page(range: std::ops::Range<usize>, next: u64, more: bool) -> Activity {
    let entries = entries()[range].iter().map(|(_, e)| e.clone()).collect();
    Activity::new(entries, next, more).unwrap()
}

/// Only the group's entries of the examples, in order.
fn group_page(group: &str, after: u64, next: u64) -> Activity {
    let entries = entries()
        .into_iter()
        .map(|(_, e)| e)
        .filter(|e| e.seq() > after && e.group_id() == Some(group))
        .collect();
    Activity::new(entries, next, false).unwrap()
}

fn response(request: &Request, result: ResultBody) -> Response {
    Response {
        id: s(ANSWER),
        re: s(request.id()),
        host: request.host().clone(),
        attachment_gen: s(ATTACHMENT),
        channel_id: s("channel"),
        result,
    }
}

fn result_data(response: &Response) -> Value {
    response.to_json()["data"].clone()
}

fn task_item(status: Status, reason: Option<Reason>, n: u64) -> ResultBody {
    ResultBody::Item(Item::new(TASK, Kind::Task, status, reason, n, AT).unwrap())
}

fn message_item(status: Status, reason: Option<Reason>, n: u64) -> ResultBody {
    ResultBody::Item(Item::new(MESSAGE, Kind::Message, status, reason, n, AT).unwrap())
}

/// A message to `astation` as a member device's `message_query` reads it:
/// Consumed by that read, with its content (§4.3).
fn message_read() -> ResultBody {
    let item = Item::new(MESSAGE, Kind::Message, Status::Consumed, None, 1, AT).unwrap();
    ResultBody::Item(item.with_content(content(Some(SES_A))).unwrap())
}

/// `host_work_result`s that read.
fn results() -> Vec<(&'static str, Response)> {
    vec![
        (
            "a resumed task, delivered to its agent again",
            response(&resume(), task_item(Status::Delivered, None, 7)),
        ),
        (
            "a task done as it stands",
            response(&done(), task_item(Status::Completed, None, 7)),
        ),
        (
            "the first page, more to come",
            response(&list(None, 0), ResultBody::Activity(page(0..4, 4, true))),
        ),
        (
            "the last page",
            response(&list(None, 4), ResultBody::Activity(page(4..9, 9, false))),
        ),
        (
            "one group's entries, the cursor past the ones left out",
            response(
                &list(Some(OTHER_GROUP), 0),
                ResultBody::Activity(group_page(OTHER_GROUP, 0, 9)),
            ),
        ),
        (
            "nothing new",
            response(&list(None, 9), ResultBody::Activity(page(9..9, 9, false))),
        ),
        (
            "a cancelled task",
            response(
                &cancel(TASK),
                task_item(Status::Cancelled, Some(Reason::ByOwner), 8),
            ),
        ),
        (
            "a cancelled message",
            response(
                &cancel(MESSAGE),
                message_item(Status::Cancelled, Some(Reason::BySender), 3),
            ),
        ),
        (
            "a task's status",
            response(&query(), task_item(Status::Working, None, 3)),
        ),
        (
            "a message's status",
            response(&message_query(), message_item(Status::Consumed, None, 2)),
        ),
        (
            "a message to astation, read with its content",
            response(&message_query(), message_read()),
        ),
        (
            "an interrupted task",
            response(
                &interrupt(None),
                task_item(Status::Paused, Some(Reason::Interrupted), 5),
            ),
        ),
        (
            "an interrupted task, its rollback task queued",
            response(
                &interrupt(Some(ROLLBACK)),
                task_item(Status::Paused, Some(Reason::Interrupted), 5),
            ),
        ),
        // A sending host answers for an item it sent, before the target's
        // first receipt, with the status it has: n 0.
        (
            "a sending host's own status: a task sent",
            response(&query(), task_item(Status::Sent, None, 0)),
        ),
        (
            "a sending host's own status: a task relayed, its host offline",
            response(
                &query(),
                task_item(
                    Status::Relayed,
                    Some(Reason::HostOffline {
                        host: s("Genie-dc1649f-956631ec"),
                    }),
                    0,
                ),
            ),
        ),
        (
            "a sending host's own status: a message relayed",
            response(&message_query(), message_item(Status::Relayed, None, 0)),
        ),
        (
            "a sending host's own status: a task cancelled before any receipt",
            response(
                &cancel(TASK),
                task_item(Status::Cancelled, Some(Reason::BySender), 0),
            ),
        ),
        (
            "a sending host's own status: a message cancelled before any receipt",
            response(
                &cancel(MESSAGE),
                message_item(Status::Cancelled, Some(Reason::BySender), 0),
            ),
        ),
    ]
}

/// `host_work_result` data no reader takes, each with why.
fn results_refused() -> Vec<(&'static str, Value, &'static str)> {
    let item = || result_data(&results()[0].1);
    let list = || result_data(&results()[2].1);
    let result = |mut data: Value, key: &str, value: Value| {
        data["result"][key] = value;
        data
    };
    let entry = |mut data: Value, i: usize, key: &str, value: Value| {
        data["result"]["entries"][i][key] = value;
        data
    };
    let bad = "invalid host work result";
    vec![
        ("no attachment_gen", unset(item(), "attachment_gen"), bad),
        ("v 2", set(item(), "v", json!(2)), bad),
        (
            "an re that is no UUID v4",
            set(item(), "re", json!("1")),
            bad,
        ),
        (
            "an empty channel_id",
            set(item(), "channel_id", json!("")),
            bad,
        ),
        (
            "a member a result doesn't have",
            set(item(), "detail", json!("resumed")),
            bad,
        ),
        ("another op", set(item(), "op", json!("work_result")), bad),
        (
            "a result of a kind this reader doesn't have",
            result(item(), "kind", json!("task")),
            "kind",
        ),
        (
            "a member beside the item",
            result(item(), "detail", json!("resumed")),
            "members",
        ),
        (
            "an item no reader takes",
            result(item(), "item", json!({"id": TASK})),
            "members",
        ),
        (
            "a sent status with n 1",
            result(
                item(),
                "item",
                json!({"id": TASK, "kind": "task", "status": "sent", "n": 1, "at": AT}),
            ),
            "n",
        ),
        (
            "a delivered status with n 0",
            result(
                item(),
                "item",
                json!({"id": TASK, "kind": "task", "status": "delivered", "n": 0, "at": AT}),
            ),
            "n",
        ),
        ("a page without more", unset_in(list(), "more"), "members"),
        (
            "a member a page doesn't have",
            result(list(), "limit", json!(64)),
            "members",
        ),
        ("more as text", result(list(), "more", json!("yes")), "more"),
        (
            "entries that is no list",
            result(list(), "entries", json!({})),
            "entries",
        ),
        (
            "entries out of order",
            entry(list(), 1, "seq", json!(1)),
            "entries",
        ),
        (
            "a cursor behind the page's last entry",
            result(list(), "next", json!(3)),
            "next",
        ),
        (
            "a negative cursor",
            result(list(), "next", json!(-1)),
            "next",
        ),
        (
            "an entry no reader takes",
            entry(list(), 0, "kind", json!("note")),
            "kind",
        ),
    ]
}

fn unset_in(mut data: Value, key: &str) -> Value {
    data["result"].as_object_mut().unwrap().remove(key);
    data
}

/// A request, a result that reads, and whether it answers the request.
fn answers() -> Vec<(&'static str, Request, Response, bool)> {
    let item = |id: &str, kind| {
        ResultBody::Item(Item::new(id, kind, Status::Delivered, None, 7, AT).unwrap())
    };
    let pages = |range, next, more| ResultBody::Activity(page(range, next, more));
    let group = |group, after, next| ResultBody::Activity(group_page(group, after, next));
    let other_host = HostTarget {
        host_trust_gen: 2,
        ..host_triple()
    };
    let mut cases: Vec<(&'static str, Request, Response, bool)> = results()
        .into_iter()
        .zip([
            resume(),
            done(),
            list(None, 0),
            list(None, 4),
            list(Some(OTHER_GROUP), 0),
            list(None, 9),
            cancel(TASK),
            cancel(MESSAGE),
            query(),
            message_query(),
            message_query(),
            interrupt(None),
            interrupt(Some(ROLLBACK)),
            query(),
            query(),
            message_query(),
            cancel(TASK),
            cancel(MESSAGE),
        ])
        .map(|((name, response), request)| (name, request, response, true))
        .collect();
    let mut another_re = response(&resume(), task_item(Status::Delivered, None, 7));
    another_re.re = s(DECISION);
    cases.extend([
        ("another request's answer", resume(), another_re, false),
        (
            "another host generation's answer",
            resume(),
            response(
                &Request::work_resume(MSG, &other_host, TASK, DECISION),
                task_item(Status::Delivered, None, 7),
            ),
            false,
        ),
        (
            "another task's status",
            resume(),
            response(&resume(), item(&item_id(4), Kind::Task)),
            false,
        ),
        (
            "a message's status for a decision about a task",
            done(),
            response(&done(), item(TASK, Kind::Message)),
            false,
        ),
        (
            "a page for a decision",
            resume(),
            response(&resume(), pages(0..4, 4, true)),
            false,
        ),
        (
            "a status for the list",
            list(None, 0),
            response(&list(None, 0), task_item(Status::Delivered, None, 7)),
            false,
        ),
        (
            "a page that starts at the cursor",
            list(None, 1),
            response(&list(None, 1), pages(0..4, 4, true)),
            false,
        ),
        (
            "a page that starts before the cursor",
            list(None, 6),
            response(&list(None, 6), pages(4..9, 9, false)),
            false,
        ),
        (
            "a cursor behind the one asked with",
            list(None, 9),
            response(&list(None, 9), pages(9..9, 4, false)),
            false,
        ),
        (
            "more to come and the cursor not moved",
            list(None, 9),
            response(&list(None, 9), pages(9..9, 9, true)),
            false,
        ),
        (
            "a page that skips ahead of the cursor",
            list(None, 2),
            response(&list(None, 2), pages(4..9, 9, false)),
            true,
        ),
        (
            "another group's entries",
            list(Some(GROUP), 0),
            response(&list(Some(GROUP), 0), group(OTHER_GROUP, 0, 9)),
            false,
        ),
        (
            "an entry with no group in one group's list",
            list(Some(GROUP), 5),
            response(&list(Some(GROUP), 5), pages(5..6, 6, false)),
            false,
        ),
        (
            "one group's entries for the whole list",
            list(None, 0),
            response(&list(None, 0), group(GROUP, 0, 9)),
            true,
        ),
        (
            "an empty page for one group, the cursor moved",
            list(Some(OTHER_GROUP), 8),
            response(&list(Some(OTHER_GROUP), 8), pages(9..9, 9, false)),
            true,
        ),
        (
            "another item's status for a cancel",
            cancel(TASK),
            response(&cancel(TASK), item(&item_id(4), Kind::Task)),
            false,
        ),
        (
            "a message's content for a cancel",
            cancel(MESSAGE),
            response(&cancel(MESSAGE), message_read()),
            false,
        ),
        (
            "a page for a cancel",
            cancel(TASK),
            response(&cancel(TASK), pages(0..4, 4, true)),
            false,
        ),
        (
            "a message's status for a task's query",
            query(),
            response(&query(), item(TASK, Kind::Message)),
            false,
        ),
        (
            "another task's status for a query",
            query(),
            response(&query(), item(&item_id(4), Kind::Task)),
            false,
        ),
        (
            "a task's status for a message's query",
            message_query(),
            response(&message_query(), item(MESSAGE, Kind::Task)),
            false,
        ),
        (
            "another message's status",
            message_query(),
            response(&message_query(), item(&item_id(4), Kind::Message)),
            false,
        ),
        (
            "a message's first status",
            publish(message()),
            response(&publish(message()), item(MESSAGE, Kind::Message)),
            true,
        ),
        (
            "another message's status for a message sent",
            publish(message()),
            response(&publish(message()), item(&item_id(4), Kind::Message)),
            false,
        ),
        (
            "a task's status for a message sent",
            publish(message()),
            response(&publish(message()), item(MESSAGE, Kind::Task)),
            false,
        ),
        (
            "a message's content for a message sent",
            publish(message()),
            response(&publish(message()), message_read()),
            false,
        ),
        (
            "a page for a message's query",
            message_query(),
            response(&message_query(), pages(0..4, 4, true)),
            false,
        ),
        (
            "the rollback task's status for an interrupt",
            interrupt(Some(ROLLBACK)),
            response(&interrupt(Some(ROLLBACK)), item(ROLLBACK, Kind::Task)),
            false,
        ),
        (
            "a message's status for an interrupt",
            interrupt(None),
            response(&interrupt(None), item(TASK, Kind::Message)),
            false,
        ),
        (
            "a status for the list, from a query's answer",
            list(None, 0),
            response(&list(None, 0), message_item(Status::Consumed, None, 2)),
            false,
        ),
    ]);
    cases
}

#[test]
fn a_result_answers_its_request() {
    for (name, response) in results() {
        let data = result_data(&response);
        assert_eq!(Response::from_data(&data).as_ref(), Ok(&response), "{name}");
        assert_eq!(response.to_json()["type"], "session");
    }
    for (name, data, why) in results_refused() {
        assert_eq!(Response::from_data(&data).err(), Some(why), "{name}");
    }
    for (name, request, response, verdict) in answers() {
        assert_eq!(response.answers(&request), verdict, "{name}");
    }
    // A page: at most 64 entries, ascending, its cursor at or past the last.
    let all: Vec<Entry> = entries().into_iter().map(|(_, e)| e).collect();
    let numbered = |count: u64| -> Vec<Entry> {
        (1..=count)
            .map(|seq| Entry::read(&set(all[0].to_json(), "seq", json!(seq))).unwrap())
            .collect()
    };
    assert_eq!(MAX_ACTIVITY_ENTRIES, 64);
    let full = Activity::new(numbered(64), 64, true).unwrap();
    assert_eq!(full.entries().len(), 64);
    assert_eq!((full.next(), full.more()), (64, true));
    assert_eq!(Activity::new(numbered(65), 65, true), Err("entries"));
    let mut over = result_data(&response(&list(None, 0), ResultBody::Activity(full)));
    assert!(Response::from_data(&over).is_ok());
    let extra = set(all[0].to_json(), "seq", json!(65));
    over["result"]["entries"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    over["result"]["next"] = json!(65);
    assert_eq!(Response::from_data(&over).err(), Some("entries"));
    let twice = vec![all[0].clone(), all[0].clone()];
    assert_eq!(Activity::new(twice, 9, false), Err("entries"));
    assert_eq!(Activity::new(all.clone(), 8, false), Err("next"));
    assert_eq!(Activity::new(all.clone(), 1 << 53, false), Err("next"));
    let whole = Activity::new(all, 9, false).unwrap();
    assert!(whole.follows(0, None));
    assert!(!whole.follows(1, None));
    assert!(!whole.follows(0, Some(GROUP)));
    let empty = Activity::new(Vec::new(), 0, false).unwrap();
    assert!(empty.follows(0, None) && empty.follows(0, Some(GROUP)));
    assert!(!empty.follows(1, None));
}

/// The unsolicited `activity_changed`.
fn changes() -> Vec<(&'static str, ActivityChanged)> {
    let changed = |i: usize| ActivityChanged {
        id: s(ANSWER),
        entry: entries()[i].1.clone(),
    };
    vec![
        ("a task's change", changed(0)),
        ("a message to the people in Astation, read", changed(4)),
        ("an item with no group", changed(5)),
    ]
}

/// `activity_changed` data no reader takes, each with why.
fn changes_refused() -> Vec<(&'static str, Value, &'static str)> {
    let data = || changes()[0].1.to_json()["data"].clone();
    let bad = "invalid activity_changed";
    let mut entry = data();
    entry["entry"]["seq"] = json!(0);
    vec![
        ("no entry", unset(data(), "entry"), bad),
        (
            "an id that is no UUID v4",
            set(data(), "id", json!("1")),
            bad,
        ),
        ("v 2", set(data(), "v", json!(2)), bad),
        (
            "an re: it answers nothing",
            set(data(), "re", json!(MSG)),
            bad,
        ),
        (
            "a host triple",
            set(data(), "host", json!(host_triple())),
            bad,
        ),
        ("another op", set(data(), "op", json!("activity_list")), bad),
        ("an entry no reader takes", entry, "seq"),
        (
            "entries instead of one",
            set(unset(data(), "entry"), "entries", json!([])),
            bad,
        ),
    ]
}

#[test]
fn an_activity_change_carries_one_entry() {
    for (name, change) in changes() {
        let message = change.to_json();
        assert_eq!(message["type"], "session", "{name}");
        assert_eq!(message["data"]["op"], "activity_changed", "{name}");
        assert_eq!(
            ActivityChanged::from_data(&message["data"]).as_ref(),
            Ok(&change),
            "{name}"
        );
    }
    for (name, data, why) in changes_refused() {
        assert_eq!(ActivityChanged::from_data(&data).err(), Some(why), "{name}");
    }
}

fn calls() -> Map<String, Value> {
    Map::from_iter([
        (
            s("requests"),
            requests()
                .into_iter()
                .map(|(name, request)| json!({"name": name, "message": request.to_json(), "feature": request.feature()}))
                .collect(),
        ),
        (
            s("requests_refused"),
            requests_refused()
                .into_iter()
                .map(|(name, data, why)| json!({"name": name, "message": {"type": "session", "data": data}, "why": why}))
                .collect(),
        ),
        (s("gates"), gates()),
        (
            s("entries"),
            entries()
                .into_iter()
                .map(|(name, entry)| json!({"name": name, "entry": entry.to_json()}))
                .chain([
                    json!({"name": "a task this host sent, expired before any receipt", "entry": entry_own_cancel().to_json()}),
                    json!({"name": "a reason the table doesn't hold", "entry": entry_unknown_reason()}),
                    json!({"name": "a run of a schedule", "entry": entry_run().to_json()}),
                ])
                .collect(),
        ),
        (
            s("entries_refused"),
            entries_refused()
                .into_iter()
                .map(|(name, entry, why)| json!({"name": name, "entry": entry, "why": why}))
                .collect(),
        ),
        (
            s("results"),
            results()
                .into_iter()
                .map(|(name, response)| json!({"name": name, "result": result_data(&response)}))
                .collect(),
        ),
        (
            s("results_refused"),
            results_refused()
                .into_iter()
                .map(|(name, data, why)| json!({"name": name, "result": data, "why": why}))
                .collect(),
        ),
        (
            s("answers"),
            answers()
                .into_iter()
                .map(|(name, request, response, verdict)| {
                    json!({
                        "name": name,
                        "request": request.to_json(),
                        "result": result_data(&response),
                        "answers": verdict,
                    })
                })
                .collect(),
        ),
        (
            s("activity_changed"),
            changes()
                .into_iter()
                .map(|(name, change)| json!({"name": name, "message": change.to_json()}))
                .collect(),
        ),
        (
            s("activity_changed_refused"),
            changes_refused()
                .into_iter()
                .map(|(name, data, why)| json!({"name": name, "message": {"type": "session", "data": data}, "why": why}))
                .collect(),
        ),
    ])
}

// ------------------------------------------------------------ the file

const NOTE: &str = "Items of v0.20.0 (designs/messages-and-tasks.md), read and built by the shared core (crates/atem-client, session/items). statuses: the eight statuses in §5's order with their wire names; `finished_message` and `finished_task` (whether an item of that kind with the status is finished: Completed or Cancelled, or, for a message, Consumed), `receipt` (a receipt may carry it; the others are a sending host's own) and whether a message or a task can have it. reasons: every reason of §6's table and more texts of those with a varying part, each `text` beside its `status` reading as `reason` (`name` is the reason's name in code, never on the wire; `host`, `k` and `n`, `sessions` its varying parts; `turn_over` for a Paused task's reason: false while the turn is alive, true once it is over). reasons_unknown: texts under the hint detail's rules that are no reason of the table beside that status (another status's reason included): each reads as an unknown reason that keeps its text, and no reader refuses its status for it. reasons_refused: texts that are no reason beside any status (empty, over 256 bytes, a control or format character). several_agents_match: the agents `matched` give the reason `text`: the ids ascending, each once, as many as fit in 256 bytes. items: `host_work_result` results `{kind: item, item}` that read (§4.2, with §4.3's `text`, `context` and `from_session` of a message to astation that a member device reads), a sending host's own status among them, the one it has of an item it sent before the target's first receipt: `sent` and `relayed` only with `n` 0, and `n` 0 only with `sent`, `relayed` or `cancelled`; items_refused: ones no reader takes, each with `why` (the member or rule that refuses it). receipts: a receipt's sealed plaintext as text, the jcs of `{kind: receipt, …}` (§7), its `answer` a reply in state `submitted` that isn't dropped, its status never `sent` or `relayed` and its `n` from 1; receipts_refused with `why`. addresses: texts that parse by §3's splitting rule into `group`, `host`, `repo` and `session` (an absent part has no member), or the word `astation`; each formats back to its text; addresses_refused with `why`. targets: a channel request's `target` (§4.2), the host triple with `session_id` and `process_gen`, or with `group_id` and an optional `repo` and `session`; targets_refused with `why`. requests: the `session` messages `work_resume` and `work_done` (§9: a person's decision about a task Paused with its turn over; `request_id` makes a repeat return the status and do nothing more), `activity_list` (§12), `message_publish` with its `message` (§4.2: its text and context within a prompt's 32,768 bytes, as a task's are checked), and `work_cancel` (its `task_id` the id of a task or of a message), `work_query`, `message_query` and `work_interrupt` with its optional `rollback` (§4.2, §10; host-work-v1 §11.2), each with the `feature` a host lists to serve it; requests_refused: messages no reader takes as one of them, each with `why` (a host answers every one `invalid_request`). gates: whether a host whose welcome lists `features` is sent the `request` (its op; `rollback: true` for a `work_interrupt` that carries a `rollback`, which needs `host.interrupt_rollback` too). entries: activity entries that read (§12: no text, context or answer; `n` 0 before the target host's first receipt, always with `sent` and `relayed` and with a `cancelled` the sending host recorded itself, every other status with `n` from 1; `sessions` left out while no agent was reached; `schedule_id` on a run of a schedule, §16: a member device's task only); entries_refused with `why`. results: `host_work_result` data answering the eight requests, `{kind: item, item}` for every one but the list and `{kind: activity, entries, next, more}` for the list; results_refused with `why`. answers: a `request`, a `result` that reads, and whether it answers the request: its `re` and host triple; then the status of the item the request names (a task's for a decision, a `work_query` and a `work_interrupt`, never its rollback task's; a task's or a message's for a `work_cancel`; a message's for a `message_publish` and a `message_query`, which alone may come with the message's content), or a page whose entries all come after the cursor and belong to the group asked for, its `next` never behind the cursor and ahead of it when `more`. activity_changed: the unsolicited `session` message a host sends a channel after it answered an `activity_list` there, one entry each; activity_changed_refused with `why`.";

fn vectors() -> Value {
    let mut file = Map::new();
    file.insert(s("name"), json!("items-v1"));
    file.insert(s("note"), json!(NOTE));
    file.insert(s("statuses"), statuses());
    file.extend(reasons());
    file.extend(shapes());
    file.extend(calls());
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
        assert_eq!(
            json!(status.finished(Kind::Message)),
            case["finished_message"]
        );
        assert_eq!(json!(status.finished(Kind::Task)), case["finished_task"]);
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
    for case in file["items"].as_array().unwrap() {
        assert_eq!(case["result"]["kind"], "item");
        let item = Item::read(&case["result"]["item"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(item.to_json(), case["result"]["item"], "{}", case["name"]);
    }
    for case in file["items_refused"].as_array().unwrap() {
        assert_eq!(
            Item::read(&case["result"]["item"]).err(),
            case["why"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in file["receipts"].as_array().unwrap() {
        let plain = case["plain"].as_str().unwrap().as_bytes();
        let receipt = Receipt::parse(plain).unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(receipt.to_bytes(), plain, "{}", case["name"]);
    }
    for case in file["receipts_refused"].as_array().unwrap() {
        assert_eq!(
            Receipt::parse(case["plain"].as_str().unwrap().as_bytes()).err(),
            case["why"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in file["addresses"].as_array().unwrap() {
        let text = case["text"].as_str().unwrap();
        let address = Address::parse(text).unwrap();
        assert_eq!(address.format(), text);
        match &address {
            Address::Astation => assert_eq!(case["astation"], true),
            Address::Group(a) => {
                let part = |part: Option<&str>| part.map_or(Value::Null, |p| json!(p));
                assert_eq!(json!(a.group()), case["group"], "{text}");
                assert_eq!(part(a.host()), case["host"], "{text}");
                assert_eq!(part(a.repo()), case["repo"], "{text}");
                assert_eq!(part(a.session()), case["session"], "{text}");
            }
        }
    }
    for case in file["addresses_refused"].as_array().unwrap() {
        assert_eq!(
            Address::parse(case["text"].as_str().unwrap()).err(),
            case["why"].as_str(),
            "{}",
            case["text"]
        );
    }
    for case in file["targets"].as_array().unwrap() {
        let target =
            Target::read(&case["target"]).unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(target.to_json(), case["target"], "{}", case["name"]);
    }
    for case in file["targets_refused"].as_array().unwrap() {
        assert_eq!(
            Target::read(&case["target"]).err(),
            case["why"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in file["requests"].as_array().unwrap() {
        assert_eq!(case["message"]["type"], "session");
        let request = Request::from_data(&case["message"]["data"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(request.to_json(), case["message"], "{}", case["name"]);
        assert_eq!(
            json!(request.feature()),
            case["feature"],
            "{}",
            case["name"]
        );
    }
    for case in file["requests_refused"].as_array().unwrap() {
        assert_eq!(
            Request::from_data(&case["message"]["data"]).err(),
            case["why"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in file["gates"].as_array().unwrap() {
        let features: Vec<String> = serde_json::from_value(case["features"].clone()).unwrap();
        let rollback = case.get("rollback").is_some();
        assert!(!rollback || case["rollback"] == true, "{case}");
        let request = requests()
            .into_iter()
            .map(|(_, request)| request)
            .find(|request| {
                request.to_json()["data"]["op"] == case["request"]
                    && asks_rollback(request) == rollback
            })
            .unwrap();
        assert_eq!(
            json!(request.available_in(&features)),
            case["available"],
            "{case}"
        );
    }
    for case in file["entries"].as_array().unwrap() {
        let entry =
            Entry::read(&case["entry"]).unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(entry.to_json(), case["entry"], "{}", case["name"]);
    }
    for case in file["entries_refused"].as_array().unwrap() {
        assert_eq!(
            Entry::read(&case["entry"]).err(),
            case["why"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in file["results"].as_array().unwrap() {
        let response = Response::from_data(&case["result"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(
            response.to_json()["data"],
            case["result"],
            "{}",
            case["name"]
        );
    }
    for case in file["results_refused"].as_array().unwrap() {
        assert_eq!(
            Response::from_data(&case["result"]).err(),
            case["why"].as_str(),
            "{}",
            case["name"]
        );
    }
    for case in file["answers"].as_array().unwrap() {
        let request = Request::from_data(&case["request"]["data"]).unwrap();
        let response = Response::from_data(&case["result"]).unwrap();
        assert_eq!(
            json!(response.answers(&request)),
            case["answers"],
            "{}",
            case["name"]
        );
    }
    for case in file["activity_changed"].as_array().unwrap() {
        let change = ActivityChanged::from_data(&case["message"]["data"])
            .unwrap_or_else(|why| panic!("{}: {why}", case["name"]));
        assert_eq!(change.to_json(), case["message"], "{}", case["name"]);
    }
    for case in file["activity_changed_refused"].as_array().unwrap() {
        assert_eq!(
            ActivityChanged::from_data(&case["message"]["data"]).err(),
            case["why"].as_str(),
            "{}",
            case["name"]
        );
    }
}
