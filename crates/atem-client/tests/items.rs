//! Items of v0.20.0 (designs/messages-and-tasks.md) through the public API,
//! and `host-work/items-v1.json`: exactly what the core builds, every case
//! read back by the core's readers.
mod support;

use atem_client::session::host_work::{
    ContextKind, ContextSnapshot, HostTarget, ReplyState, ResultReply, digest, result_id,
};
use atem_client::session::items::{
    Address, Aim, Content, Item, Kind, MAX_ADDRESS_BYTES, MAX_REASON_BYTES, MAX_RECEIPT_BYTES,
    ProjectAddress, Reason, Receipt, Status, Target, project_address_ok, replaces, repo_part_ok,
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
        (
            "sent: only a sender records it",
            with("status", json!("sent")),
            "status",
        ),
        (
            "relayed: only a sender records it",
            with("status", json!("relayed")),
            "status",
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
        ("n 0", with("n", json!(0)), "n"),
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
    assert_eq!(new(Kind::Task, Status::Sent, None, 1), Err("status"));
    assert_eq!(
        new(Kind::Message, Status::Paused, Some(Reason::Failed), 1),
        Err("status")
    );
    assert_eq!(new(Kind::Task, Status::Paused, None, 1), Err("reason"));
    assert_eq!(
        new(Kind::Task, Status::Delivered, Some(Reason::Expired), 1),
        Err("reason")
    );
    assert_eq!(
        new(
            Kind::Task,
            Status::Delivered,
            Some(Reason::Unknown { text: s("queued") }),
            1
        ),
        Err("reason")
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
    assert_eq!(message.with_content(large), Err("content"));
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
            receipt(
                Status::Cancelled,
                Some(Reason::SenderLeftTheProject),
                3,
                None,
            ),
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
    ]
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
    let project = |project: &str, host: Option<&str>, repo: Option<&str>, session: Option<&str>| {
        Address::Project(ProjectAddress::new(project, host, repo, session).unwrap())
    };
    let host = "Genie-dc1649f-956631ec";
    vec![
        (s("astation"), Address::Astation),
        (s("atem"), project("atem", None, None, None)),
        (s("Atem-2"), project("Atem-2", None, None, None)),
        ("p".repeat(32), project(&"p".repeat(32), None, None, None)),
        (
            format!("atem/{host}"),
            project("atem", Some(host), None, None),
        ),
        (s("atem/Genie"), project("atem", Some("Genie"), None, None)),
        // With only two parts the second is the host, whatever its form.
        (
            format!("atem/{SES_A}"),
            project("atem", Some(SES_A), None, None),
        ),
        (
            s("atem/Genie/atem"),
            project("atem", Some("Genie"), Some("atem"), None),
        ),
        // A full repo key keeps its own `/`.
        (
            format!("atem/Genie/{REPO_KEY}"),
            project("atem", Some("Genie"), Some(REPO_KEY), None),
        ),
        (
            format!("atem/Genie/atem/{SES_A}"),
            project("atem", Some("Genie"), Some("atem"), Some(SES_A)),
        ),
        (
            format!("atem/Genie/{REPO_KEY}/{SES_A}"),
            project("atem", Some("Genie"), Some(REPO_KEY), Some(SES_A)),
        ),
        // A last part in the form of a session id is the session.
        (
            format!("atem/Genie/{SES_A}"),
            project("atem", Some("Genie"), None, Some(SES_A)),
        ),
        (
            format!("atem/Genie/{SES_A}/{SES_B}"),
            project("atem", Some("Genie"), Some(SES_A), Some(SES_B)),
        ),
        // Not a session id: a repo's name.
        (
            s("atem/Genie/ses-ABCDEFGHIJKL"),
            project("atem", Some("Genie"), Some("ses-ABCDEFGHIJKL"), None),
        ),
        (
            format!(
                "{}/{}/{}/{SES_A}",
                "p".repeat(32),
                "h".repeat(128),
                "r".repeat(256)
            ),
            project(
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
        (s(""), "project"),
        (s("/"), "project"),
        (s("/Genie"), "project"),
        (s("my project"), "project"),
        (s("atem_2"), "project"),
        (s("atém"), "project"),
        ("p".repeat(33), "project"),
        // The reserved word is no project's address, in any case.
        (s("astation/Genie"), "project"),
        (s("Astation/Genie/atem"), "project"),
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
    let Address::Project(full) = Address::parse(&format!("atem/Genie/{REPO_KEY}/{SES_A}")).unwrap()
    else {
        panic!("a project address");
    };
    assert_eq!(
        (full.project(), full.host(), full.repo(), full.session()),
        ("atem", Some("Genie"), Some(REPO_KEY), Some(SES_A))
    );
    // A builder makes no address that would read as another.
    let new = ProjectAddress::new;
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
    assert_eq!(new("astation", None, None, None), Err("project"));
    assert_eq!(new("atem", Some("a/b"), None, None), Err("host"));
    assert!(project_address_ok("a") && !project_address_ok("AStation") && !project_address_ok(""));
    assert!(repo_part_ok(REPO_KEY) && !repo_part_ok("") && !repo_part_ok("/atem"));
}

// ------------------------------------------------------------ targets

const PROCESS: &str = "9b2e4c6d-8f0a-4b1c-9d3e-5f7a9b1c3d5e";
const PROJECT: &str = "4e5f6a7b-8c9d-4e0f-a1b2-c3d4e5f6a7b8";

fn host_triple() -> HostTarget {
    HostTarget {
        account_id: s(ACCOUNT),
        atem_device_id: s("host-a"),
        host_trust_gen: 1,
    }
}

fn targets() -> Vec<(&'static str, Target)> {
    let project = |repo: Option<&str>, session: Option<&str>| {
        Target::new(
            host_triple(),
            Aim::Project {
                project_id: s(PROJECT),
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
        ("a project", project(None, None)),
        ("a project and a repo", project(Some("atem"), None)),
        (
            "a project and a full repo key",
            project(Some(REPO_KEY), None),
        ),
        ("a project and a session", project(None, Some(SES_A))),
        (
            "a project, a repo and a session",
            project(Some("atem"), Some(SES_A)),
        ),
    ]
}

fn targets_refused() -> Vec<(&'static str, Value, &'static str)> {
    let direct = || json!({"account_id": ACCOUNT, "atem_device_id": "host-a", "host_trust_gen": 1, "session_id": SES_A, "process_gen": PROCESS});
    let project = || json!({"account_id": ACCOUNT, "atem_device_id": "host-a", "host_trust_gen": 1, "project_id": PROJECT});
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
            with(direct(), "project_id", json!(PROJECT)),
            "members",
        ),
        ("neither form", without(project(), "project_id"), "members"),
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
            without(project(), "host_trust_gen"),
            "members",
        ),
        (
            "an unknown member",
            with(project(), "host", json!("Genie")),
            "members",
        ),
        (
            "a null repo",
            with(project(), "repo", Value::Null),
            "members",
        ),
        (
            "an empty account_id",
            with(project(), "account_id", json!("")),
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
            "a project_id that is no UUID v4",
            with(project(), "project_id", json!("atem")),
            "project_id",
        ),
        ("an empty repo", with(project(), "repo", json!("")), "repo"),
        (
            "a repo over 256 bytes",
            with(project(), "repo", json!("r".repeat(257))),
            "repo",
        ),
        (
            "a repo that is no text",
            with(project(), "repo", json!(7)),
            "repo",
        ),
        (
            "a session that is no session id",
            with(project(), "session", json!("atem")),
            "session",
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
    let bad = Aim::Project {
        project_id: s(PROJECT),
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
        Address::Project(a) => {
            let mut o = json!({"text": text, "project": a.project()});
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

// ------------------------------------------------------------ the file

const NOTE: &str = "Items of v0.20.0 (designs/messages-and-tasks.md), read and built by the shared core (crates/atem-client, session/items). statuses: the eight statuses in §5's order with their wire names; `final` (nothing follows), `receipt` (a receipt may carry it; the others only a sender records) and whether a message or a task can have it. reasons: every reason of §6's table and more texts of those with a varying part, each `text` beside its `status` reading as `reason` (`name` is the reason's name in code, never on the wire; `host`, `k` and `n`, `sessions` its varying parts; `turn_over` for a Paused task's reason: false while the turn is alive, true once it is over). reasons_unknown: texts under the hint detail's rules that are no reason of the table beside that status (another status's reason included): each reads as an unknown reason that keeps its text, and no reader refuses its status for it. reasons_refused: texts that are no reason beside any status (empty, over 256 bytes, a control or format character). several_agents_match: the agents `matched` give the reason `text`: the ids ascending, each once, as many as fit in 256 bytes. items: `host_work_result` results `{kind: item, item}` that read (§4.2, with §4.3's `text`, `context` and `from_session` of a message to astation that a member device reads); items_refused: ones no reader takes, each with `why` (the member or rule that refuses it). receipts: a receipt's sealed plaintext as text, the jcs of `{kind: receipt, …}` (§7); receipts_refused with `why`. addresses: texts that parse by §3's splitting rule into `project`, `host`, `repo` and `session` (an absent part has no member), or the word `astation`; each formats back to its text; addresses_refused with `why`. targets: a channel request's `target` (§4.2), the host triple with `session_id` and `process_gen`, or with `project_id` and an optional `repo` and `session`; targets_refused with `why`.";

fn vectors() -> Value {
    let mut file = Map::new();
    file.insert(s("name"), json!("items-v1"));
    file.insert(s("note"), json!(NOTE));
    file.insert(s("statuses"), statuses());
    file.extend(reasons());
    file.extend(shapes());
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
            Address::Project(a) => {
                let part = |part: Option<&str>| part.map_or(Value::Null, |p| json!(p));
                assert_eq!(json!(a.project()), case["project"], "{text}");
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
}
