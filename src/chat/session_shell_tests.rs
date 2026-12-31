//! `!` commands as the agents record them (designs/agent-chat-api.md §3.7):
//! the person's message and its part `output`, live, in the history and after
//! a restart.
use super::*;
use crate::chat::shell::MAX_OUTPUT;
use crate::chat::wire;
use serde_json::{Value, json};
use std::path::PathBuf;

const T0: i64 = 1_798_697_257_297;

fn ready() -> ChatSession {
    let mut s = ChatSession::new("g1".into(), 0);
    let started = AgentEvent::SessionStarted {
        session_id: "s".into(),
        log_path: PathBuf::from("/x"),
        source: "startup".into(),
        same_log: false,
    };
    s.on_event(started, 1, 0);
    s
}

fn shell(id: &str, turn: &str, text: &str) -> LogItem {
    LogItem::Shell {
        id: id.into(),
        turn_id: turn.into(),
        text: text.into(),
        created_at_ms: T0,
    }
}

fn printed(id: &str, text: &str, exit_code: Option<u8>) -> LogItem {
    LogItem::ShellOutput {
        id: id.into(),
        text: text.into(),
        exit_code,
    }
}

fn prompt(id: &str, turn: &str, text: &str) -> LogItem {
    LogItem::UserMessage {
        id: id.into(),
        turn_id: turn.into(),
        text: text.into(),
        created_at_ms: T0,
    }
}

fn answer(id: &str, turn: &str) -> LogItem {
    LogItem::AssistantPart {
        message_id: id.into(),
        part: Part::Text {
            id: "p".into(),
            markdown: "It ran.".into(),
        },
        turn_id: turn.into(),
        created_at_ms: T0,
        error: false,
    }
}

fn end(turn: &str, outcome: Outcome) -> LogItem {
    LogItem::TurnEnded {
        turn_id: turn.into(),
        outcome,
        at_ms: T0 + 5000,
    }
}

/// What `items` send.
fn read(s: &mut ChatSession, items: impl IntoIterator<Item = LogItem>) -> Vec<Out> {
    (items.into_iter())
        .flat_map(|item| s.on_log(item, 2, 0))
        .collect()
}

fn body(out: &Out) -> Value {
    serde_json::to_value(wire::event("c1", "claude", "g1", 1, out)).unwrap()
}

fn completes(outs: &[Out]) -> Vec<(&str, Outcome)> {
    (outs.iter())
        .filter_map(|out| match out {
            Out::Complete {
                turn_id, outcome, ..
            } => Some((turn_id.as_str(), *outcome)),
            _ => None,
        })
        .collect()
}

/// Claude's: the message, the same one with its output, then the answer in
/// the same turn, with its `complete`.
#[test]
fn a_command_comes_with_its_output_as_one_more_part() {
    let mut s = ready();
    let outs = read(&mut s, [shell("u1", "u1", "!cargo test")]);
    let message = json!({
        "v": 1, "op": "message", "conversationId": "c1", "agentId": "claude",
        "generation": "g1", "sequence": 1,
        "messageId": "u1", "role": "user", "origin": "local", "turnId": "u1", "createdAt": T0,
        "command": true,
        "parts": [{"kind": "text", "id": "text", "markdown": "!cargo test"}],
    });
    assert_eq!((outs.len(), body(&outs[0])), (1, message.clone()));

    let outs = read(&mut s, [printed("u1", "ok\n", Some(0))]);
    let mut whole = message;
    let output = json!({"kind": "output", "id": "output", "text": "ok\n", "exit_code": 0});
    whole["parts"].as_array_mut().unwrap().push(output);
    assert_eq!(outs.iter().map(body).collect::<Vec<_>>(), [whole.clone()]);
    // Once.
    assert_eq!(read(&mut s, [printed("u1", "again", None)]), []);

    let outs = read(&mut s, [answer("a1", "u1"), end("u1", Outcome::Done)]);
    assert_eq!(completes(&outs), [("u1", Outcome::Done)]);
    assert_eq!(s.retained().count(), 2);
    // A page has it as it came last.
    let page = wire::history_message(
        "c1",
        "claude",
        "g1",
        1,
        s.retained().next().unwrap(),
        Some("p1"),
    );
    whole["history"] = json!(true);
    whole["page_id"] = json!("p1");
    assert_eq!(serde_json::to_value(page).unwrap(), whole);
}

#[test]
fn an_output_without_text_or_code_says_so() {
    let mut s = ready();
    let outs = read(
        &mut s,
        [shell("u1", "u1", "!true"), printed("u1", "", None)],
    );
    assert_eq!(
        body(&outs[1])["parts"][1],
        json!({"kind": "output", "id": "output", "text": ""})
    );
}

/// Codex's: a turn with no answer, and one that was stopped.
#[test]
fn a_codex_command_is_a_turn_that_completes() {
    let mut s = ready();
    for (turn, outcome) in [("t1", Outcome::Done), ("t2", Outcome::Interrupted)] {
        let started = LogItem::TurnStarted {
            turn_id: turn.into(),
        };
        let outs = read(&mut s, [started]);
        assert_eq!(s.status().state, State::Working);
        assert_eq!(completes(&outs), []);
        let id = format!("i-{turn}");
        let outs = read(
            &mut s,
            [
                shell(&id, turn, "!sleep 4"),
                printed(&id, "", None),
                end(turn, outcome),
            ],
        );
        assert_eq!(completes(&outs), [(turn, outcome)]);
        assert_eq!(s.status().state, State::Ready);
    }
}

/// Codex runs one in the middle of a turn: that goes on.
#[test]
fn a_command_in_a_running_turn_ends_nothing() {
    let mut s = ready();
    read(&mut s, [prompt("u1", "t1", "hi")]);
    let outs = read(
        &mut s,
        [shell("i1", "t1", "!ls"), printed("i1", "a", Some(0))],
    );
    assert_eq!(completes(&outs), []);
    assert_eq!(s.current_turn_id(), Some("t1"));
    let outs = read(&mut s, [answer("a1", "t1"), end("t1", Outcome::Done)]);
    assert_eq!(completes(&outs), [("t1", Outcome::Done)]);
}

/// A command from the terminal is no prompt: one sent from the chat meanwhile
/// is still waited for.
#[test]
fn a_command_is_taken_for_no_prompt() {
    let mut s = ready();
    s.submit("r1", "g1", "hi", 0, false).unwrap();
    s.mark_pasted("r1", Instant::now(), T0 - 1);
    read(&mut s, [shell("u1", "u1", "!ls"), printed("u1", "a", None)]);
    let hook = AgentEvent::PromptSubmitted {
        text: "hi".into(),
        turn_id: None,
        at_ms: Some(T0 + 1),
    };
    s.on_event(hook, 3, 0);
    let outs = read(&mut s, [prompt("u2", "t2", "hi")]);
    let accepted = Out::Accepted {
        request_id: "r1".into(),
    };
    assert!(outs.contains(&accepted), "{outs:?}");
}

/// A broker that comes back, and one that reads an older log, show the same.
#[test]
fn a_restart_and_an_older_log_have_the_same_messages() {
    let items = [
        shell("u1", "u1", "!ls"),
        printed("u1", "a", Some(2)),
        answer("a1", "u1"),
    ];
    let mut live = ready();
    read(&mut live, items.clone());
    let messages: Vec<ChatMessage> = live.retained().cloned().collect();

    let restored = ChatSession::restore("g2".into(), live.snapshot(100, usize::MAX));
    assert!(restored.retained().eq(&messages));

    let mut backfilled = ready();
    for _ in 0..2 {
        for item in items.clone() {
            backfilled.on_backfill(item);
        }
    }
    assert!(backfilled.retained().eq(&messages));
    assert_eq!(backfilled.current_turn_id(), None);
}

#[test]
fn an_output_counts_in_its_messages_size() {
    let mut s = ready();
    read(&mut s, [shell("u1", "u1", "!ls")]);
    let before = s.retained().next().unwrap().bytes();
    read(&mut s, [printed("u1", &"x".repeat(MAX_OUTPUT), None)]);
    let after = s.retained().next().unwrap().bytes();
    assert_eq!(after - before, MAX_OUTPUT + "output".len() + PART_OVERHEAD);
    assert_eq!(s.history_bytes, after);

    // One that no longer fits beside a very long command.
    let long = format!("!{}", "x".repeat(MAX_MESSAGE_BYTES - 1000));
    let output = "y".repeat(2000);
    read(
        &mut s,
        [shell("u2", "u2", &long), printed("u2", &output, None)],
    );
    let message = s.retained().last().unwrap();
    assert_eq!(message.parts[1..], [truncated_marker()]);
    assert_eq!(read(&mut s, [printed("u2", "", None)]), []);
}

/// Its turn is one: what is left of an evicted one's counts as partial.
#[test]
fn a_commands_turn_can_be_evicted() {
    let mut s = ready();
    read(&mut s, [shell("u1", "u1", "!ls"), answer("a1", "u1")]);
    s.evict(1);
    assert_eq!(s.last_evicted_turn(), Some("u1"));
}
