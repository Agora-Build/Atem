//! Commands of the agent's own (`/`) sent from the chat
//! (designs/agent-chat-api.md §3.7): what refuses one, its message, the turn
//! one may start, and the open menu in the status.
use super::*;
use crate::chat::wire;
use crate::session_protocol::host::DETAIL_APPROVAL_WAITING;
use std::path::PathBuf;

const T0: i64 = 1_798_646_400_000;

fn started() -> AgentEvent {
    AgentEvent::SessionStarted {
        session_id: "s".into(),
        log_path: PathBuf::from("/x"),
        source: "startup".into(),
        same_log: false,
    }
}

fn ready() -> ChatSession {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s
}

fn command(request_id: &str, text: &str, at_ms: i64) -> LogItem {
    LogItem::Command {
        request_id: request_id.into(),
        text: text.into(),
        at_ms,
    }
}

fn hook(text: &str, at_ms: i64) -> AgentEvent {
    AgentEvent::PromptSubmitted {
        text: text.into(),
        turn_id: None,
        at_ms: Some(at_ms),
    }
}

fn user(id: &str, turn: &str, text: &str, at_ms: i64) -> LogItem {
    LogItem::UserMessage {
        id: id.into(),
        turn_id: turn.into(),
        text: text.into(),
        created_at_ms: at_ms,
    }
}

/// Each user message: its text, turn, request, and whether it is a command.
fn users(s: &ChatSession) -> Vec<(String, String, Option<String>, bool)> {
    s.retained()
        .filter(|m| m.role == Role::User)
        .map(|m| {
            let Part::Text { markdown, .. } = &m.parts[0] else {
                panic!("{m:?}")
            };
            let turn = m.turn_id.clone();
            (markdown.clone(), turn, m.request_id.clone(), m.command)
        })
        .collect()
}

fn body(out: &Out) -> serde_json::Value {
    serde_json::to_value(wire::event("c1", "claude", "g1", 1, out)).unwrap()
}

/// Agreed point 1: a user message of the device's, `command: true`, with a
/// `turnId` that is no turn's; nothing else comes of it, and the pages have
/// it as it came.
#[test]
fn a_command_is_a_message_with_a_turn_id_of_its_own() {
    let mut s = ready();
    assert_eq!(s.submit_command("r1", "g1", "/context", 0, false), Ok(()));
    let outs = s.on_log(command("r1", "/context", T0), 2, 0);
    let [Out::Message(message)] = &outs[..] else {
        panic!("{outs:?}")
    };
    let sent = body(&outs[0]);
    assert_eq!(sent["op"], "message");
    for (key, value) in [
        ("role", "user"),
        ("origin", "remote"),
        ("requestId", "r1"),
        ("turnId", "command-r1"),
    ] {
        assert_eq!(sent[key], value, "{sent}");
    }
    assert_eq!(sent["command"], true);
    assert_eq!(sent["createdAt"], T0);
    assert_eq!(&s.history(None, 10, usize::MAX)[0], message);
    assert_eq!(s.status().state, State::Ready);
    // It ran at once: the next prompt goes in.
    s.submit("r2", "g1", "go", 0, false).unwrap();
}

/// A command that starts a turn (a skill, a command of the project) is
/// followed by that turn, without a second user message.
#[test]
fn the_turn_a_command_starts_has_no_second_message() {
    let mut s = ready();
    s.on_log(command("r1", "/hello", T0), 2, 0);
    s.on_event(hook("/hello", T0 + 40), 2, 0);
    let mut outs = s.on_log(user("u1", "t1", "/hello", T0 + 45), 2, 0);
    assert_eq!(s.status().state, State::Working);
    outs.extend(s.on_log(
        LogItem::AssistantPart {
            message_id: "m1".into(),
            turn_id: "t1".into(),
            created_at_ms: T0 + 60,
            part: Part::Text {
                id: "p1".into(),
                markdown: "Hello.".into(),
            },
            error: false,
        },
        3,
        0,
    ));
    let end = LogItem::TurnEnded {
        turn_id: "t1".into(),
        outcome: Outcome::Done,
        at_ms: T0 + 70,
    };
    outs.extend(s.on_log(end, 4, 0));
    let one = (
        "/hello".to_string(),
        "command-r1".to_string(),
        Some("r1".to_string()),
        true,
    );
    assert_eq!(users(&s), std::slice::from_ref(&one));
    let messages = outs.iter().filter(|o| matches!(o, Out::Message(_))).count();
    assert_eq!(messages, 1, "the answer alone: {outs:?}");
    assert!(outs.contains(&Out::Complete {
        turn_id: "t1".into(),
        request_id: None,
        outcome: Outcome::Done,
    }));
    assert_eq!(s.status().state, State::Ready);
    // The same typed at the terminal afterwards is the user's own message.
    s.on_event(hook("/hello", T0 + 900), 5, 0);
    s.on_log(user("u2", "t2", "/hello", T0 + 905), 5, 0);
    assert_eq!(
        users(&s),
        [one, ("/hello".into(), "t2".into(), None, false)]
    );
}

/// A prompt that waits for its record isn't taken for the command's, nor
/// closed by it.
#[test]
fn a_commands_hook_leaves_a_waiting_prompt_alone() {
    let mut s = ready();
    s.submit("r1", "g1", "go", 0, false).unwrap();
    s.mark_pasted("r1", Instant::now(), T0);
    s.on_log(command("r2", "/hello", T0 + 1), 2, 0);
    s.on_event(hook("/hello", T0 + 2), 2, 0);
    s.on_log(user("u1", "t1", "/hello", T0 + 3), 2, 0);
    s.on_event(hook("go", T0 + 4), 3, 0);
    let outs = s.on_log(user("u2", "t2", "go", T0 + 5), 3, 0);
    let accepted = Out::Accepted {
        request_id: "r1".into(),
    };
    assert!(outs.contains(&accepted), "{outs:?}");
    let requests: Vec<_> = users(&s).into_iter().map(|u| u.2.unwrap()).collect();
    assert_eq!(requests, ["r2", "r1"]);
}

/// What shows nothing before a command or `!` hides neither, whoever sends it;
/// a command is one line, typed without what is around it.
#[test]
fn nothing_hides_a_command() {
    for blank in [
        "",
        " \n",
        "\u{feff}",
        "\u{200b}",
        "\u{2060}",
        "\u{feff} \u{200b}",
    ] {
        let text = format!("{blank}/x one\n{blank}");
        assert!(is_command(&text), "{text:?}");
        assert_eq!(clean_prompt(&text, false), Err(NO_COMMANDS));
        assert_eq!(clean_command(&text), Ok("/x one"));
        let shell = format!("{blank}!ls");
        let why = "shell commands (!) are not available from the chat";
        assert_eq!(clean_prompt(&shell, false), Err(why), "{shell:?}");
    }
    // Nor does what an agent doesn't skip; a selector at the end stays.
    let text = "\u{2800}\u{fe0f}/x \u{2764}\u{fe0f}";
    assert!(is_command(text));
    assert_eq!(clean_command(text), Ok("/x \u{2764}\u{fe0f}"));
    assert!(!is_command("see /x"));
    assert_eq!(clean_command("/x one\ntwo"), Err("a command is one line"));
}

/// A command is refused where a mid-turn message is, working or not.
#[test]
fn what_refuses_a_command() {
    let err = |r: Result<(), Vec<Out>>| match r.unwrap_err().remove(0) {
        Out::Error { text, .. } => text,
        other => panic!("{other:?}"),
    };
    let mut s = ready();
    assert_eq!(
        err(s.submit_command("r", "g0", "/x", 0, false)),
        "the agent was restarted; reopen the chat"
    );
    let draft = "the terminal has unsent input; finish or clear it there";
    assert_eq!(err(s.submit_command("r", "g1", "/x", 1, false)), draft);
    let viewer = "a terminal viewer has control; release it first";
    assert_eq!(err(s.submit_command("r", "g1", "/x", 0, true)), viewer);
    let long = format!("/{}", "x".repeat(MAX_PROMPT_BYTES));
    assert_eq!(
        err(s.submit_command("r", "g1", &long, 0, false)),
        "prompt too long (max 32768 bytes)"
    );
    s.on_event(hook("go", T0), 2, 0);
    s.on_log(user("u1", "t1", "go", T0), 2, 0);
    assert_eq!(s.status().state, State::Working);
    s.submit_command("r", "g1", "/x", 0, false).unwrap();
    let waiting = AgentEvent::WaitingForPermission {
        detail: "Bash".into(),
        outlasts_turn: false,
    };
    s.on_event(waiting, 3, 0);
    assert_eq!(
        err(s.submit_command("r2", "g1", "/x", 0, false)),
        DETAIL_APPROVAL_WAITING
    );
    let mut s = ChatSession::new("g1".into(), 0);
    assert_eq!(
        err(s.submit_command("r", "g1", "/x", 0, false)),
        "chat is not ready yet"
    );
}

/// Agreed point 3: `menu` stands beside the state, whatever that is, until
/// the menu closes or the agent exits; absent when none is open.
#[test]
fn an_open_menu_is_in_the_status_whatever_the_state() {
    let mut s = ready();
    let told = s.set_menu(true).expect("a change");
    let sent = body(&told);
    assert_eq!(
        (&sent["state"], &sent["menu"]),
        (&"ready".into(), &true.into())
    );
    assert_eq!(s.set_menu(true), None);
    s.on_event(hook("go", T0), 2, 0);
    let outs = s.on_log(user("u1", "t1", "go", T0), 2, 0);
    let state = outs.iter().find(|o| matches!(o, Out::Status(_)));
    let working = state.cloned().unwrap_or(Out::Status(s.status().clone()));
    let sent = body(&working);
    assert_eq!(
        (&sent["state"], &sent["menu"]),
        (&"working".into(), &true.into())
    );
    let closed = body(&s.set_menu(false).expect("a change"));
    assert_eq!(closed["state"], "working");
    assert_eq!(closed.get("menu"), None);
    s.set_menu(true);
    s.on_process_exit(9);
    assert!(!s.status().menu);
}

/// A new broker takes the menu and the commands over with the worker's
/// history, and so does one that fell behind.
#[test]
fn a_snapshot_keeps_the_menu_and_the_commands() {
    let mut worker = ready();
    worker.on_log(command("r1", "/hello", T0), 2, 0);
    worker.set_menu(true);
    let snapshot = worker.snapshot(100, usize::MAX);
    let line = serde_json::to_string(&snapshot).unwrap();
    let snapshot: ChatSnapshot = serde_json::from_str(&line).unwrap();
    let mut adopted = ChatSession::restore("g1".into(), snapshot.clone());
    let mut behind = ready();
    behind.reload(snapshot.history.clone());
    let outs = behind.catch_up(&snapshot);
    assert!(
        outs.contains(&Out::Status(worker.status().clone())),
        "{outs:?}"
    );
    for s in [&mut adopted, &mut behind] {
        assert!(s.status().menu);
        s.on_event(hook("/hello", T0 + 1), 3, 0);
        s.on_log(user("u1", "t1", "/hello", T0 + 2), 3, 0);
        assert_eq!(users(s).len(), 1, "{:?}", users(s));
    }
}
