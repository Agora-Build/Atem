//! `!` commands as the agents record them (designs/agent-chat-api.md §3.8):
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

/// What the last command of the turn `id` printed, whose record is its turn's
/// (Claude), or `i-` and that (Codex).
fn printed(id: &str, text: &str, exit_code: Option<u8>) -> LogItem {
    LogItem::ShellOutput {
        id: id.into(),
        turn_id: id.strip_prefix("i-").unwrap_or(id).into(),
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
            by_user: false,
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
        [shell("i-t1", "t1", "!ls"), printed("i-t1", "a", Some(0))],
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

// ── Sent from the chat ──

/// The worker's word that `text` of the request `id` was typed at `T0`.
fn sent(id: &str, text: &str) -> LogItem {
    LogItem::Command {
        request_id: id.into(),
        text: text.into(),
        at_ms: T0,
    }
}

/// The messages in `outs`: id, turn, request and how many parts.
fn messages(outs: &[Out]) -> Vec<(&str, &str, Option<&str>, usize)> {
    (outs.iter())
        .filter_map(|out| match out {
            Out::Message(m) => Some((
                m.message_id.as_str(),
                m.turn_id.as_str(),
                m.request_id.as_deref(),
                m.parts.len(),
            )),
            _ => None,
        })
        .collect()
}

/// The `!` command from the chat runs, and no record tells its end.
fn runs(s: &ChatSession) -> bool {
    s.open_shell().is_some_and(|(_, recorded)| !recorded)
}

/// It is there at once and works until its end; the record joins it, and the
/// answer's end, whichever log or hook tells it, is its `complete`.
#[test]
fn a_sent_command_runs_until_its_answer_ends() {
    let mut s = ready();
    let outs = read(&mut s, [sent("r1", "!cargo test")]);
    let id = "command-r1";
    assert_eq!(messages(&outs), [(id, id, Some("r1"), 1)]);
    let Out::Message(m) = &outs[0] else {
        panic!("{outs:?}")
    };
    assert!(m.command && m.origin == Some(Origin::Remote) && m.created_at_ms == T0);
    assert_eq!(s.status().state, State::Working);
    assert_eq!(s.open_shell(), Some((id.to_string(), false)));

    let outs = read(&mut s, [shell("u1", "u1", "!cargo test")]);
    assert_eq!(messages(&outs), [(id, "u1", Some("r1"), 1)]);
    assert!(runs(&s), "its output comes next");
    let outs = read(&mut s, [printed("u1", "ok", None)]);
    assert_eq!(messages(&outs), [(id, "u1", Some("r1"), 2)]);
    assert_eq!(s.open_shell(), Some(("u1".to_string(), true)));
    assert_eq!(s.status().state, State::Working, "it answers");

    let outs = read(&mut s, [answer("a1", "u1"), end("u1", Outcome::Done)]);
    let complete = Out::Complete {
        turn_id: "u1".into(),
        request_id: Some("r1".into()),
        outcome: Outcome::Done,
    };
    assert!(outs.contains(&complete), "{outs:?}");
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(s.open_shell(), None);
    assert_eq!(s.retained().count(), 2);
    let bytes: usize = s.retained().map(ChatMessage::bytes).sum();
    assert_eq!(s.history_bytes, bytes);
}

/// Codex names the turn when it begins, and the record as an item of it.
#[test]
fn a_sent_commands_turn_gets_codexs_name() {
    let started = |turn: &str| LogItem::TurnStarted {
        turn_id: turn.into(),
        by_user: false,
    };
    for (outcome, code) in [(Outcome::Done, Some(1)), (Outcome::Interrupted, None)] {
        let mut s = ready();
        let outs = read(&mut s, [sent("r1", "! sleep 4"), started("t1")]);
        assert_eq!(messages(&outs)[1], ("command-r1", "t1", Some("r1"), 1));
        assert!(runs(&s));
        let outs = read(
            &mut s,
            [
                shell("i-t1", "t1", "!sleep 4"),
                printed("i-t1", "", code),
                end("t1", outcome),
            ],
        );
        assert_eq!(messages(&outs), [("command-r1", "t1", Some("r1"), 2)]);
        assert_eq!(completes(&outs), [("t1", outcome)]);
        assert_eq!(s.status().state, State::Ready);
        // A message's turn is none of a command's, nor is the next one.
        read(&mut s, [sent("r2", "!ls")]);
        let by_user = LogItem::TurnStarted {
            turn_id: "t3".into(),
            by_user: true,
        };
        assert_eq!(messages(&read(&mut s, [by_user])), []);
        assert_eq!(s.open_shell(), Some(("command-r2".to_string(), false)));
        read(&mut s, [end("command-r2", Outcome::Interrupted)]);
        let outs = read(&mut s, [started("t2")]);
        assert_eq!(messages(&outs), []);
    }
}

/// A command that nothing was recorded of, and the same text run again at the
/// terminal: that is another one.
#[test]
fn a_record_joins_only_the_command_that_runs() {
    let mut s = ready();
    read(&mut s, [sent("r1", "!ls")]);
    let outs = read(&mut s, [end("command-r1", Outcome::Interrupted)]);
    assert_eq!(completes(&outs), [("command-r1", Outcome::Interrupted)]);
    assert_eq!(s.status().state, State::Ready);
    let outs = read(&mut s, [shell("u1", "u1", "!ls"), printed("u1", "a", None)]);
    assert_eq!(
        messages(&outs),
        [("u1", "u1", None, 1), ("u1", "u1", None, 2)]
    );

    // Nor one from before it was typed, nor another text.
    read(&mut s, [sent("r2", "!ls -l")]);
    let mut early = shell("u2", "u2", "!ls -l");
    if let LogItem::Shell { created_at_ms, .. } = &mut early {
        *created_at_ms = T0 - 1;
    }
    let outs = read(&mut s, [early]);
    assert_eq!(messages(&outs), [("u2", "u2", None, 1)]);
}

/// An end that belongs to the turn before, read late, ends nothing.
#[test]
fn an_earlier_turns_end_leaves_the_command_running() {
    let mut s = ready();
    read(&mut s, [prompt("u0", "t0", "hi"), answer("a0", "t0")]);
    let stop = |at_ms| AgentEvent::TurnEnded { at_ms: Some(at_ms) };
    s.on_event(stop(T0 - 100), 2, 0);
    read(&mut s, [sent("r1", "!sleep 60")]);
    assert_eq!(read(&mut s, [end("t0", Outcome::Done)]), []);
    assert_eq!(s.on_event(stop(T0 - 50), 3, 0), []);
    assert_eq!(s.status().state, State::Working);
    assert!(runs(&s));
}

/// The text back in the input is a draft until the input is seen empty.
#[test]
fn a_text_left_in_the_input_is_a_draft() {
    let mut s = ready();
    let ended = [
        sent("r1", "!ls"),
        end("command-r1", Outcome::Interrupted),
        LogItem::LeftInInput,
    ];
    read(&mut s, ended);
    assert!(s.has_unsent_input(0));
    let snapshot = s.snapshot(100, usize::MAX);
    let mut restored = ChatSession::restore("g2".into(), snapshot.clone());
    assert!(restored.has_unsent_input(0));
    restored.input_is_empty(0);
    assert!(!restored.has_unsent_input(0));
    restored.catch_up(&snapshot);
    assert!(restored.has_unsent_input(0));
}

/// A broker that comes back while it runs still knows whose it is, and one
/// that missed something catches up without ending it.
#[test]
fn a_restart_keeps_the_running_command() {
    let mut worker = ready();
    read(&mut worker, [sent("r1", "!sleep 60")]);
    let snapshot = worker.snapshot(100, usize::MAX);
    let snapshot = serde_json::from_str(&serde_json::to_string(&snapshot).unwrap()).unwrap();
    let mut broker = ChatSession::restore("g2".into(), snapshot);
    assert!(runs(&broker));
    assert_eq!(broker.current_request_id(), Some("r1"));

    // The record is lost on the way to it.
    let items = [
        shell("u1", "u1", "!sleep 60"),
        printed("u1", "", None),
        answer("a1", "u1"),
    ];
    read(&mut worker, items);
    let mut ended = ChatSession::restore("g3".into(), worker.snapshot(100, usize::MAX));
    let snapshot = worker.snapshot(100, usize::MAX);
    broker.reload(snapshot.history.clone());
    let outs = broker.catch_up(&snapshot);
    assert_eq!(completes(&outs), []);
    for s in [&mut broker, &mut ended] {
        let outs = read(s, [end("u1", Outcome::Done)]);
        let complete = Out::Complete {
            turn_id: "u1".into(),
            request_id: Some("r1".into()),
            outcome: Outcome::Done,
        };
        assert!(outs.contains(&complete), "{outs:?}");
    }
}

/// Only a ready agent with an empty input gets one.
#[test]
fn a_command_goes_only_to_a_ready_agent() {
    let refused = |s: &mut ChatSession, id: &str, text: &str, inputs| {
        let outs = s.submit_shell(id, "g1", text, inputs).unwrap_err();
        match &outs[..] {
            [Out::Error { text, .. }] => text.clone(),
            other => panic!("{other:?}"),
        }
    };
    let mut s = ready();
    assert_eq!(
        refused(&mut s, "r1", "!ls", 1),
        "the terminal has unsent input; finish or clear it there"
    );
    assert_eq!(
        refused(&mut s, "r1", " !ls", 0),
        "a ! command starts with the !"
    );
    s.submit_shell("r1", "g1", "!ls", 0).unwrap();
    read(&mut s, [sent("r1", "!ls")]);
    let busy = "the agent is busy; wait for the current turn to finish";
    assert_eq!(refused(&mut s, "r2", "!ls", 0), busy);
    // A prompt that nobody has recorded yet.
    let mut s = ready();
    s.submit("r1", "g1", "hi", 0, false).unwrap();
    assert_eq!(refused(&mut s, "r2", "!ls", 0), busy);
    // Every other way refuses one.
    let outs = s.submit_message("r3", "g1", "!ls", 0, false).unwrap_err();
    assert!(matches!(&outs[..], [Out::Error { .. }]));
}
