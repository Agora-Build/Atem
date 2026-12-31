//! Input the agent takes during a turn, as the real CLIs record it
//! (captured 2026-12-14 with Claude Code 2.1.302 and Codex CLI 0.173.0:
//! `tests/fixtures/chat/claude/queued-during-{tool,text}.jsonl`,
//! `designs/fixtures/codex-hooks/rollout-steered.jsonl`, each read by its
//! real reader; the hook events' times are the captured event files'):
//! a message taken into the running turn neither starts nor ends a turn and
//! leaves the turn's own prompt the one its end completes; one queued until
//! the turn's end starts a turn of its own; no hook is left waiting.
use super::*;
use crate::chat::adapter::{AgentEvent, LogItem, Outcome};
use std::path::PathBuf;
use std::time::Duration;

fn fixture(path: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path)
}

fn claude_items(name: &str) -> Vec<LogItem> {
    let mut r = crate::chat::claude::transcript::TranscriptReader::new(fixture(&format!(
        "tests/fixtures/chat/claude/{name}.jsonl"
    )));
    r.poll()
}

fn codex_items(name: &str) -> Vec<LogItem> {
    let mut r = crate::chat::codex::rollout::RolloutReader::new(fixture(&format!(
        "designs/fixtures/codex-hooks/{name}.jsonl"
    )));
    r.poll()
}

fn started() -> AgentEvent {
    AgentEvent::SessionStarted {
        session_id: "s".into(),
        log_path: PathBuf::from("/x"),
        source: "startup".into(),
        same_log: false,
    }
}

fn hook(text: &str, turn: Option<&str>, at: i64) -> AgentEvent {
    AgentEvent::PromptSubmitted {
        text: text.into(),
        turn_id: turn.map(str::to_string),
        at_ms: Some(at),
    }
}

/// One pass as the worker and the broker feed it: the hook events but
/// turn ends, then the log, then the hook turn ends.
fn pass(s: &mut ChatSession, events: Vec<AgentEvent>, log: Vec<LogItem>, now: i64) -> Vec<Out> {
    let (ends, others): (Vec<_>, Vec<_>) = events
        .into_iter()
        .partition(|e| matches!(e, AgentEvent::TurnEnded { .. }));
    let mut out = Vec::new();
    for e in others {
        out.extend(s.on_event(e, now, 0));
    }
    for item in log {
        out.extend(s.on_log(item, now, 0));
    }
    for e in ends {
        out.extend(s.on_event(e, now, 0));
    }
    out
}

/// The items up to and including the first that `last` picks.
fn take_through(items: &mut Vec<LogItem>, last: impl Fn(&LogItem) -> bool) -> Vec<LogItem> {
    let at = items.iter().position(last).expect("in the fixture");
    items.drain(..=at).collect()
}

fn completes(outs: &[Out]) -> Vec<(String, Option<String>, Outcome)> {
    outs.iter()
        .filter_map(|o| match o {
            Out::Complete {
                turn_id,
                request_id,
                outcome,
            } => Some((turn_id.clone(), request_id.clone(), *outcome)),
            _ => None,
        })
        .collect()
}

fn user_texts(s: &ChatSession) -> Vec<(String, String, Option<Origin>, Option<String>)> {
    s.retained()
        .filter(|m| m.role == Role::User)
        .map(|m| {
            let text = match &m.parts[0] {
                Part::Text { markdown, .. } => markdown.clone(),
                _ => String::new(),
            };
            (m.turn_id.clone(), text, m.origin, m.request_id.clone())
        })
        .collect()
}

const FIRST_CODEX: &str = "Count from 1 to 200 in words, one per line, then write the single word FIRST. Do not use any tools.";
const SECOND: &str = "Also answer with the single word SECOND.";
const CODEX_TURN: &str = "01a27367-29a0-77b2-9e97-00657240d1ca";

/// Codex 0.173 steers input typed during a turn into it: its hook names the
/// running turn and its user message is in that turn. The remote prompt
/// that began the turn completes at the turn's `task_complete` (before,
/// the steered message took the turn over and the receipt stayed
/// `executing`); the steered message is the user's own (`local`) in the
/// running turn; no hook waits.
#[test]
fn a_steered_message_stays_in_the_turn_and_its_prompt_completes() {
    let mut items = codex_items("rollout-steered");
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", FIRST_CODEX, 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_797_232_470_399);
    let first = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    let outs = pass(
        &mut s,
        vec![hook(FIRST_CODEX, Some(CODEX_TURN), 1_797_232_470_445)],
        first,
        1,
    );
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::Accepted { request_id } if request_id == "r1"))
    );
    let steered = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    let outs = pass(
        &mut s,
        vec![hook(SECOND, Some(CODEX_TURN), 1_797_232_590_656)],
        steered,
        2,
    );
    assert!(completes(&outs).is_empty(), "{outs:?}");
    assert_eq!(s.current_request_id(), Some("r1"), "the turn is still r1's");
    assert_eq!(s.status().state, State::Working);
    let outs = pass(&mut s, vec![], std::mem::take(&mut items), 3);
    assert_eq!(
        completes(&outs),
        [(
            CODEX_TURN.to_string(),
            Some("r1".to_string()),
            Outcome::Done
        )]
    );
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(
        user_texts(&s),
        [
            (
                CODEX_TURN.into(),
                FIRST_CODEX.into(),
                Some(Origin::Remote),
                Some("r1".into())
            ),
            (CODEX_TURN.into(), SECOND.into(), Some(Origin::Local), None),
        ]
    );
    assert!(s.snapshot(10, 1 << 20).waiting_prompts.is_empty());
}

const FIRST_TOOL: &str =
    "Use the Bash tool to run `sleep 20`, then answer with the single word FIRST.";
const TOOL_TURN: &str = "b7ad3e93-f25e-43d2-b796-e146d589e2f6";

/// Claude Code 2.1.302 queues input typed during a tool: its hook fires at
/// once, and at the next tool boundary Claude takes it into the running
/// turn (a `queued_command` record, no user entry). It shows as the user's
/// message in that turn; its hook waits no longer; the turn's prompt
/// completes at its end, once.
#[test]
fn claudes_input_taken_at_a_tool_boundary_is_a_message_in_the_turn() {
    let mut items = claude_items("queued-during-tool");
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", FIRST_TOOL, 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_797_229_465_945);
    let first = take_through(&mut items, |i| matches!(i, LogItem::AssistantPart { .. }));
    let outs = pass(
        &mut s,
        vec![
            hook(FIRST_TOOL, None, 1_797_229_466_104),
            AgentEvent::ToolStarted,
        ],
        first,
        1,
    );
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::Accepted { request_id } if request_id == "r1"))
    );
    pass(
        &mut s,
        vec![hook(SECOND, None, 1_797_229_470_374)],
        vec![],
        2,
    );
    assert_eq!(
        s.snapshot(10, 1 << 20).waiting_prompts.len(),
        1,
        "the queued input's hook"
    );
    assert_eq!(s.status().state, State::Working);
    let outs = pass(
        &mut s,
        vec![
            AgentEvent::ToolFinished,
            AgentEvent::TurnEnded {
                at_ms: Some(1_797_229_488_320),
            },
        ],
        std::mem::take(&mut items),
        3,
    );
    assert_eq!(
        completes(&outs),
        [(TOOL_TURN.to_string(), Some("r1".to_string()), Outcome::Done)]
    );
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(
        user_texts(&s),
        [
            (
                TOOL_TURN.into(),
                FIRST_TOOL.into(),
                Some(Origin::Remote),
                Some("r1".into())
            ),
            (TOOL_TURN.into(), SECOND.into(), Some(Origin::Local), None),
        ]
    );
    assert!(s.snapshot(10, 1 << 20).waiting_prompts.is_empty());
}

const FIRST_TEXT: &str = "Count from 1 to 200 in words, one per line, then write the single word FIRST. Do not use any tools.";
const TEXT_TURN: &str = "d3219b4f-31db-43c3-95f4-299014051c38";
const QUEUED_TURN: &str = "af19ed3c-4eb2-43b2-b6c4-aff356387a15";

/// Input queued while Claude writes text waits for the turn's end, then is
/// a user entry of its own (a new turn, no hook of its own: its hook fired
/// at the enqueue). The first turn completes its prompt; the queued one
/// pairs with that early hook (none is left waiting) and runs its own turn.
#[test]
fn claudes_input_queued_during_text_is_the_next_turn() {
    let mut items = claude_items("queued-during-text");
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", FIRST_TEXT, 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_797_229_500_549);
    let first = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    pass(
        &mut s,
        vec![hook(FIRST_TEXT, None, 1_797_229_500_596)],
        first,
        1,
    );
    pass(
        &mut s,
        vec![hook(SECOND, None, 1_797_229_503_731)],
        vec![],
        2,
    );
    let turn_one = take_through(
        &mut items,
        |i| matches!(i, LogItem::TurnEnded { at_ms, .. } if *at_ms > 1_797_229_504_000),
    );
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_797_229_507_602),
        }],
        turn_one,
        3,
    );
    assert_eq!(
        completes(&outs),
        [(TEXT_TURN.to_string(), Some("r1".to_string()), Outcome::Done)]
    );
    let queued = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    pass(&mut s, vec![], queued, 4);
    assert!(s.snapshot(10, 1 << 20).waiting_prompts.is_empty(), "paired");
    assert_eq!(s.current_turn_id(), Some(QUEUED_TURN));
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_797_229_508_574),
        }],
        std::mem::take(&mut items),
        5,
    );
    assert_eq!(
        completes(&outs),
        [(QUEUED_TURN.to_string(), None, Outcome::Done)]
    );
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(
        user_texts(&s),
        [
            (
                TEXT_TURN.into(),
                FIRST_TEXT.into(),
                Some(Origin::Remote),
                Some("r1".into())
            ),
            (QUEUED_TURN.into(), SECOND.into(), Some(Origin::Local), None),
        ]
    );
}

// ── Mid-turn messages (`deliver: "queue"`) ──

/// A mid-turn message while the agent works: written (`Submitted::Busy`), nothing
/// pending; ready and nothing pending: today's prompt (`Turn`).
fn message(s: &mut ChatSession, rid: &str, text: &str, sent_ms: i64) -> Submitted {
    let submitted = s.submit_message(rid, "g1", text, 0, false).unwrap();
    match &submitted {
        Submitted::Busy(_) => s.mark_delivered(rid, std::time::Instant::now(), sent_ms),
        Submitted::Turn(_) => s.mark_pasted(rid, std::time::Instant::now(), sent_ms),
    }
    submitted
}

/// Codex steers a mid-turn message into the running turn: its message is the
/// user's (`remote`, the mid-turn message's request) in that turn; the turn's
/// own prompt completes at its end, the mid-turn message's nothing (its receipt
/// followed its write).
#[test]
fn a_mid_turn_message_steered_into_a_codex_turn_is_the_users_message_there() {
    let mut items = codex_items("rollout-steered");
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", FIRST_CODEX, 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_797_232_470_399);
    let first = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    pass(
        &mut s,
        vec![hook(FIRST_CODEX, Some(CODEX_TURN), 1_797_232_470_445)],
        first,
        1,
    );
    assert_eq!(
        message(&mut s, "f1", SECOND, 1_797_232_590_400),
        Submitted::Busy(SECOND.into())
    );
    let steered = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    let outs = pass(
        &mut s,
        vec![hook(SECOND, Some(CODEX_TURN), 1_797_232_590_656)],
        steered,
        2,
    );
    assert!(outs.iter().any(|o| matches!(o, Out::Message(m)
        if m.request_id.as_deref() == Some("f1") && m.origin == Some(Origin::Remote))));
    assert!(!outs.iter().any(|o| matches!(o, Out::Accepted { .. })));
    let outs = pass(&mut s, vec![], std::mem::take(&mut items), 3);
    assert_eq!(
        completes(&outs),
        [(
            CODEX_TURN.to_string(),
            Some("r1".to_string()),
            Outcome::Done
        )]
    );
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(
        user_texts(&s)[1],
        (
            CODEX_TURN.into(),
            SECOND.into(),
            Some(Origin::Remote),
            Some("f1".into())
        )
    );
    let snap = s.snapshot(10, 1 << 20);
    assert!(snap.delivered.is_empty() && snap.waiting_prompts.is_empty());
}

/// Claude takes a mid-turn message written during a tool at the next tool
/// boundary: the user's message in the running turn, its hook never left
/// waiting.
#[test]
fn a_mid_turn_message_claude_takes_at_a_tool_boundary_is_in_the_turn() {
    let mut items = claude_items("queued-during-tool");
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", FIRST_TOOL, 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_797_229_465_945);
    let first = take_through(&mut items, |i| matches!(i, LogItem::AssistantPart { .. }));
    pass(
        &mut s,
        vec![
            hook(FIRST_TOOL, None, 1_797_229_466_104),
            AgentEvent::ToolStarted,
        ],
        first,
        1,
    );
    message(&mut s, "f1", SECOND, 1_797_229_470_300);
    pass(
        &mut s,
        vec![hook(SECOND, None, 1_797_229_470_374)],
        vec![],
        2,
    );
    assert!(
        s.snapshot(10, 1 << 20).waiting_prompts.is_empty(),
        "a delivered mark, not a hook"
    );
    let outs = pass(
        &mut s,
        vec![
            AgentEvent::ToolFinished,
            AgentEvent::TurnEnded {
                at_ms: Some(1_797_229_488_320),
            },
        ],
        std::mem::take(&mut items),
        3,
    );
    assert_eq!(
        completes(&outs),
        [(TOOL_TURN.to_string(), Some("r1".to_string()), Outcome::Done)]
    );
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(
        user_texts(&s)[1],
        (
            TOOL_TURN.into(),
            SECOND.into(),
            Some(Origin::Remote),
            Some("f1".into())
        )
    );
}

/// Claude makes a mid-turn message written during its text the next turn's
/// prompt as the turn ends: the session stays working across that end (it
/// never reads ready while Claude runs the queued turn), the new turn is
/// the mid-turn message's, and it then ends ready.
#[test]
fn a_mid_turn_message_queued_during_claudes_text_keeps_it_working_into_its_turn() {
    let mut items = claude_items("queued-during-text");
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", FIRST_TEXT, 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_797_229_500_549);
    let first = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    pass(
        &mut s,
        vec![hook(FIRST_TEXT, None, 1_797_229_500_596)],
        first,
        1,
    );
    message(&mut s, "f1", SECOND, 1_797_229_503_700);
    pass(
        &mut s,
        vec![hook(SECOND, None, 1_797_229_503_731)],
        vec![],
        2,
    );
    let turn_one = take_through(
        &mut items,
        |i| matches!(i, LogItem::TurnEnded { at_ms, .. } if *at_ms > 1_797_229_504_000),
    );
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_797_229_507_602),
        }],
        turn_one,
        3,
    );
    assert_eq!(
        completes(&outs),
        [(TEXT_TURN.to_string(), Some("r1".to_string()), Outcome::Done)]
    );
    assert!(
        !outs
            .iter()
            .any(|o| matches!(o, Out::Status(st) if st.state == State::Ready))
    );
    assert_eq!(s.status().state, State::Working, "the queued turn comes");
    let queued = take_through(&mut items, |i| matches!(i, LogItem::UserMessage { .. }));
    pass(&mut s, vec![], queued, 4);
    assert_eq!(s.current_turn_id(), Some(QUEUED_TURN));
    assert_eq!(s.current_request_id(), Some("f1"));
    assert_eq!(s.status().state, State::Working);
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_797_229_508_574),
        }],
        std::mem::take(&mut items),
        5,
    );
    assert_eq!(
        completes(&outs),
        [(
            QUEUED_TURN.to_string(),
            Some("f1".to_string()),
            Outcome::Done
        )]
    );
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(
        user_texts(&s)[1],
        (
            QUEUED_TURN.into(),
            SECOND.into(),
            Some(Origin::Remote),
            Some("f1".into())
        )
    );
    let snap = s.snapshot(10, 1 << 20);
    assert!(snap.delivered.is_empty() && !snap.delivery_hold);
}

/// A taken mid-turn message whose record never comes (Esc cleared Claude's
/// queue) holds a turn's end for `DELIVERY_HOLD` only; one the agent never
/// took (no hook) is forgotten after it, holding nothing.
#[test]
fn a_mid_turn_message_without_its_record_holds_nothing_for_long() {
    let t = std::time::Instant::now();
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    pass(
        &mut s,
        vec![hook("first", None, 1_000)],
        vec![LogItem::UserMessage {
            id: "u1".into(),
            turn_id: "t1".into(),
            text: "first".into(),
            created_at_ms: 1_001,
        }],
        2,
    );
    message(&mut s, "f1", "second", 2_000);
    pass(&mut s, vec![hook("second", None, 2_100)], vec![], 3);
    message(&mut s, "f2", "never taken", 2_200);
    pass(
        &mut s,
        vec![AgentEvent::TurnEnded { at_ms: Some(3_000) }],
        vec![LogItem::TurnEnded {
            turn_id: "t1".into(),
            outcome: Outcome::Done,
            at_ms: 2_999,
        }],
        4,
    );
    assert_eq!(s.status().state, State::Working);
    assert!(s.delivery_tick(t, 5).is_empty());
    assert!(s.delivery_tick(t + Duration::from_secs(9), 6).is_empty());
    let outs = s.delivery_tick(t + Duration::from_secs(11), 7);
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::Status(st) if st.state == State::Ready))
    );
    let snap = s.snapshot(10, 1 << 20);
    assert!(snap.delivered.is_empty(), "{:?}", snap.delivered);
    assert!(!snap.delivery_hold);
}

/// `submit_message`'s refusals, as a prompt's but for a busy agent: before
/// the first prompt (its detail), while an approval waits, with unsent
/// terminal input. A busy agent takes it; a ready one runs it as today.
#[test]
fn a_mid_turn_message_is_refused_only_where_its_enter_would_land_wrongly() {
    let err = |r: Result<Submitted, Vec<Out>>| match r {
        Err(outs) => outs
            .into_iter()
            .find_map(|o| match o {
                Out::Error { text, .. } => Some(text),
                _ => None,
            })
            .unwrap(),
        Ok(s) => panic!("{s:?}"),
    };
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(
        AgentEvent::NotReady {
            detail: "type a first prompt in the terminal".into(),
        },
        1,
        0,
    );
    assert_eq!(
        err(s.submit_message("f0", "g1", "hi", 0, false)),
        "type a first prompt in the terminal"
    );
    s.on_event(started(), 2, 0);
    assert_eq!(
        s.submit_message("f1", "g1", "hi", 0, false).unwrap(),
        Submitted::Turn("hi".into())
    );
    // Pending: written as a mid-turn message.
    assert_eq!(
        s.submit_message("f2", "g1", "and more", 0, false).unwrap(),
        Submitted::Busy("and more".into())
    );
    assert_eq!(
        err(s.submit_message("f3", "g1", "x", 1, false)),
        "the terminal has unsent input; finish or clear it there"
    );
    s.on_event(
        AgentEvent::WaitingForPermission {
            detail: "approve".into(),
            outlasts_turn: false,
        },
        3,
        0,
    );
    assert_eq!(
        err(s.submit_message("f4", "g1", "x", 0, false)),
        crate::session_protocol::host::DETAIL_APPROVAL_WAITING
    );
    assert_eq!(
        err(s.submit_message("f5", "g1", "/compact", 0, false)),
        "commands and shell mode are not available from chat"
    );
}

// ── Fix round 1 ──

fn user_entry(id: &str, turn: &str, text: &str, at: i64) -> LogItem {
    LogItem::UserMessage {
        id: id.into(),
        turn_id: turn.into(),
        text: text.into(),
        created_at_ms: at,
    }
}

fn log_end(turn: &str, at: i64) -> LogItem {
    LogItem::TurnEnded {
        turn_id: turn.into(),
        outcome: Outcome::Done,
        at_ms: at,
    }
}

/// Claude: terminal input queued during T1's text becomes T2 (its hook
/// fired at the enqueue). A remote prompt pasted as T1 ended, before T2's
/// entry was read (the status said ready), is queued by Claude and taken
/// into T2 at its first tool boundary: it completes at T2's end (before, it
/// was accepted and never completed, holding every later prompt), and T2
/// reads working from its entry on.
#[test]
fn a_pending_prompt_taken_mid_turn_completes_with_that_turn() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", "first", 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_000_000);
    pass(
        &mut s,
        vec![hook("first", None, 1_000_100)],
        vec![user_entry("u1", "T1", "first", 1_000_050)],
        1,
    );
    pass(&mut s, vec![hook("terminal", None, 1_002_000)], vec![], 2);
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_005_010),
        }],
        vec![log_end("T1", 1_005_000)],
        3,
    );
    assert_eq!(completes(&outs).len(), 1);
    assert_eq!(s.status().state, State::Ready);
    s.submit("r2", "g1", "second", 0, false).unwrap();
    s.mark_pasted("r2", std::time::Instant::now(), 1_005_100);
    pass(
        &mut s,
        vec![],
        vec![user_entry("u2", "T2", "terminal", 1_005_050)],
        4,
    );
    assert_eq!(s.status().state, State::Working, "T2 runs");
    let o1 = pass(&mut s, vec![hook("second", None, 1_005_200)], vec![], 5);
    let o2 = pass(
        &mut s,
        vec![AgentEvent::ToolStarted],
        vec![user_entry("q1", "T2", "second", 1_005_190)],
        6,
    );
    assert!(
        o1.iter()
            .chain(o2.iter())
            .any(|o| matches!(o, Out::Accepted { request_id } if request_id == "r2"))
    );
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_009_010),
        }],
        vec![log_end("T2", 1_009_000)],
        7,
    );
    assert_eq!(
        completes(&outs),
        [("T2".to_string(), Some("r2".to_string()), Outcome::Done)]
    );
    assert_eq!(s.status().state, State::Ready);
    assert!(s.submit("r3", "g1", "third", 0, false).is_ok(), "not held");
}

/// A task pasted as a turn ends, just after a mid-turn message whose hook comes
/// late: the mid-turn message's hook pairs its mark, never closing the task's
/// own pairing; Claude runs the mid-turn message's turn, takes the task into it
/// at a tool boundary, and both complete with that turn.
#[test]
fn a_task_pasted_as_a_turn_ends_after_a_mid_turn_message_completes_with_it() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", "first", 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_000_000);
    pass(
        &mut s,
        vec![hook("first", None, 1_000_100)],
        vec![user_entry("u1", "T1", "first", 1_000_050)],
        1,
    );
    message(&mut s, "f1", "also this", 1_004_900);
    // T1 ends before the mid-turn message's hook is read: nothing holds.
    pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_005_010),
        }],
        vec![log_end("T1", 1_005_000)],
        2,
    );
    assert_eq!(s.status().state, State::Ready);
    s.submit("t1", "g1", "the task", 0, false).unwrap();
    s.mark_pasted("t1", std::time::Instant::now(), 1_005_100);
    let outs = pass(
        &mut s,
        vec![hook("also this", None, 1_005_150)],
        vec![user_entry("u2", "T2", "also this", 1_005_160)],
        3,
    );
    assert!(outs.iter().any(|o| matches!(o, Out::Message(m)
        if m.request_id.as_deref() == Some("f1") && m.origin == Some(Origin::Remote))));
    assert_eq!(s.status().state, State::Working);
    let outs = pass(
        &mut s,
        vec![hook("the task", None, 1_005_300), AgentEvent::ToolStarted],
        vec![user_entry("q1", "T2", "the task", 1_005_290)],
        4,
    );
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::Accepted { request_id } if request_id == "t1"))
    );
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_009_010),
        }],
        vec![log_end("T2", 1_009_000)],
        5,
    );
    assert_eq!(
        completes(&outs),
        [
            ("T2".to_string(), Some("f1".to_string()), Outcome::Done),
            ("T2".to_string(), Some("t1".to_string()), Outcome::Done),
        ]
    );
    assert_eq!(s.status().state, State::Ready);
}

/// A mid-turn message's record read after its turn's end (a log lagging the
/// hooks): a message in that ended turn, the turn-end hold released at
/// once; nothing is left working.
#[test]
fn a_mid_turn_message_record_after_its_turn_ended_releases_the_hold() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", "first", 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_000_000);
    pass(
        &mut s,
        vec![hook("first", None, 1_000_100), AgentEvent::ToolStarted],
        vec![user_entry("u1", "T1", "first", 1_000_050)],
        1,
    );
    assert!(matches!(
        message(&mut s, "f1", "second", 1_001_000),
        Submitted::Busy(_)
    ));
    pass(&mut s, vec![hook("second", None, 1_001_200)], vec![], 2);
    pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_009_010),
        }],
        vec![log_end("T1", 1_009_000)],
        3,
    );
    assert_eq!(s.status().state, State::Working, "held for the record");
    let outs = pass(
        &mut s,
        vec![],
        vec![user_entry("q1", "T1", "second", 1_001_190)],
        4,
    );
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::Status(st) if st.state == State::Ready))
    );
    assert_eq!(s.status().state, State::Ready);
    assert_eq!(
        user_texts(&s)[1],
        (
            "T1".into(),
            "second".into(),
            Some(Origin::Remote),
            Some("f1".into())
        )
    );
    assert!(!s.snapshot(10, 1 << 20).delivery_hold);
}

/// Two mid-turn messages during Claude's text that Claude dequeues as one user
/// entry (their texts joined by a newline): one message each, its own
/// sender's, and no extra hold.
#[test]
fn two_mid_turn_messages_folded_into_one_entry_are_two_messages() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", "first", 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_000_000);
    pass(
        &mut s,
        vec![hook("first", None, 1_000_100)],
        vec![user_entry("u1", "T1", "first", 1_000_050)],
        1,
    );
    message(&mut s, "f1", "a", 1_001_000);
    message(&mut s, "f2", "b", 1_001_500);
    pass(
        &mut s,
        vec![hook("a", None, 1_001_200), hook("b", None, 1_001_700)],
        vec![],
        2,
    );
    pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_005_010),
        }],
        vec![log_end("T1", 1_005_000)],
        3,
    );
    assert_eq!(s.status().state, State::Working);
    pass(
        &mut s,
        vec![],
        vec![user_entry("u2", "T2", "a\nb", 1_005_050)],
        4,
    );
    let snap = s.snapshot(10, 1 << 20);
    assert!(snap.delivered.is_empty() && !snap.delivery_hold, "{snap:?}");
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_006_010),
        }],
        vec![log_end("T2", 1_006_000)],
        5,
    );
    assert_eq!(completes(&outs).len(), 1);
    assert_eq!(s.status().state, State::Ready);
    let texts = user_texts(&s);
    assert_eq!(
        texts[1..],
        [
            (
                "T2".into(),
                "a".into(),
                Some(Origin::Remote),
                Some("f1".into())
            ),
            (
                "T2".into(),
                "b".into(),
                Some(Origin::Remote),
                Some("f2".into())
            ),
        ]
    );
}

/// A turn's start is its first user message, never a later one taken into
/// it: a Stop recorded after the first and before a later one (stamped at
/// its enqueue) still ends the turn.
#[test]
fn a_turn_starts_at_its_first_message() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    pass(
        &mut s,
        vec![hook("first", None, 1_000_100)],
        vec![
            user_entry("u1", "T1", "first", 1_000_050),
            user_entry("q1", "T1", "later", 1_005_000),
        ],
        1,
    );
    let outs = pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_003_000),
        }],
        vec![],
        2,
    );
    assert_eq!(completes(&outs).len(), 1, "{outs:?}");
    assert_eq!(s.status().state, State::Ready);
}

/// A turn starting on a prompt the agent took (its hook waiting: Claude
/// queued it during the last turn's text) reads working from its entry; a
/// transcript turn no hook announced and no prompt pairs changes no status
/// (the shared fixtures' runner writes such turns, their status events
/// exactly as listed).
#[test]
fn only_a_turn_on_a_prompt_the_agent_took_reads_working_from_its_entry() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    let ready = s.status().state;
    let outs = pass(
        &mut s,
        vec![],
        vec![user_entry("u1", "T1", "written", 1_000_050)],
        1,
    );
    assert_eq!(s.status().state, ready, "{outs:?}");
    assert!(
        !outs.iter().any(|o| matches!(o, Out::Status(_))),
        "{outs:?}"
    );
    pass(&mut s, vec![hook("typed", None, 1_000_500)], vec![], 2);
    pass(
        &mut s,
        vec![AgentEvent::TurnEnded {
            at_ms: Some(1_001_010),
        }],
        vec![log_end("T1", 1_001_000)],
        3,
    );
    assert_eq!(s.status().state, State::Ready);
    pass(
        &mut s,
        vec![],
        vec![user_entry("u2", "T2", "typed", 1_001_050)],
        4,
    );
    assert_eq!(s.status().state, State::Working, "T2 runs");
}

/// A record stamped 0 (its time unknown) never pairs a mid-turn message by its
/// text alone; one the worker wrote carries its request (an adopted
/// worker's mid-turn messages are the sender's).
#[test]
fn a_mid_turn_messages_record_needs_its_time_and_the_worker_knows_its_request() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    pass(
        &mut s,
        vec![hook("first", None, 1_000_100)],
        vec![user_entry("u1", "T1", "first", 1_000_050)],
        1,
    );
    s.delivered_write(
        "more",
        1_001_000,
        std::time::Instant::now(),
        Some("f9".into()),
    );
    pass(&mut s, vec![], vec![user_entry("q0", "T1", "more", 0)], 2);
    assert_eq!(
        user_texts(&s)[1],
        ("T1".into(), "more".into(), Some(Origin::Local), None)
    );
    pass(
        &mut s,
        vec![],
        vec![user_entry("q1", "T1", "more", 1_001_100)],
        3,
    );
    assert_eq!(
        user_texts(&s)[2],
        (
            "T1".into(),
            "more".into(),
            Some(Origin::Remote),
            Some("f9".into())
        )
    );
}

// ── A turn with no end recorded ──

/// A session whose turn `t1`, the remote prompt `r1`'s, runs.
fn in_a_remote_turn() -> ChatSession {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", "go", 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_000);
    let outs = pass(
        &mut s,
        vec![hook("go", None, 1_010)],
        vec![entry("u1", "t1", "go", 1_020)],
        1,
    );
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::Accepted { request_id } if request_id == "r1"))
    );
    s
}

fn entry(id: &str, turn: &str, text: &str, at: i64) -> LogItem {
    LogItem::UserMessage {
        id: id.into(),
        turn_id: turn.into(),
        text: text.into(),
        created_at_ms: at,
    }
}

fn ended(turn: &str, at: i64) -> LogItem {
    LogItem::TurnEnded {
        turn_id: turn.into(),
        outcome: Outcome::Done,
        at_ms: at,
    }
}

/// Claude Code 2.1.35x, Esc before the first word of an answer: the prompt
/// is back in its input box, no record ends its turn, and what is sent next
/// is a turn of its own. The remote prompt was interrupted; before, its
/// receipt stayed `executing` and nothing more was sent to the session.
#[test]
fn a_turn_another_one_follows_before_its_end_was_interrupted() {
    let mut s = in_a_remote_turn();
    let outs = pass(
        &mut s,
        vec![hook("go now", None, 2_010)],
        vec![entry("u2", "t2", "go now", 2_020)],
        2,
    );
    assert_eq!(completes(&outs), [remote("t1", Outcome::Interrupted)]);
    assert_eq!(s.status().state, State::Working);
    let outs = pass(&mut s, vec![], vec![ended("t2", 3_000)], 3);
    assert_eq!(completes(&outs), [("t2".into(), None, Outcome::Done)]);
    assert_eq!(s.status().state, State::Ready);
}

/// `turn` completes `r1`.
fn remote(turn: &str, outcome: Outcome) -> (String, Option<String>, Outcome) {
    (turn.into(), Some("r1".into()), outcome)
}

/// The same, seen only through a reload of the worker's chat.
#[test]
fn a_reload_that_shows_another_turn_ends_the_one_open_here() {
    let caught_up = |last: Option<&str>| {
        let mut worker = in_a_remote_turn().snapshot(0, 0);
        worker.current_turn = Some("t2".into());
        worker.last_completed = last.map(str::to_string);
        worker.last_outcome = last.map(|_| Outcome::Done);
        let mut s = in_a_remote_turn();
        let outs = s.catch_up(&worker);
        assert_eq!(s.current_turn_id(), Some("t2"));
        completes(&outs)
    };
    let interrupted = remote("t1", Outcome::Interrupted);
    assert_eq!(caught_up(None), [interrupted.clone()]);
    let next = ("t2".into(), None, Outcome::Done);
    assert_eq!(caught_up(Some("t2")), [interrupted, next]);
    // The worker saw its end.
    assert_eq!(caught_up(Some("t1")), [remote("t1", Outcome::Done)]);
}

/// Codex's compaction ends a turn no prompt began: the prompt's turn before
/// it, ended too, doesn't end again when the next one begins.
#[test]
fn a_turn_ends_once_whatever_ends_after_it() {
    let mut s = in_a_remote_turn();
    let outs = pass(&mut s, vec![], vec![ended("t1", 2_000)], 2);
    assert_eq!(completes(&outs), [remote("t1", Outcome::Done)]);
    let compaction = pass(&mut s, vec![], vec![ended("c1", 3_000)], 3);
    assert!(completes(&compaction).is_empty());
    assert_eq!(s.last_completed_turn(), Some("t1"));
    let outs = pass(&mut s, vec![], vec![entry("u2", "t2", "more", 4_000)], 4);
    assert!(completes(&outs).is_empty(), "{outs:?}");
}

/// `/clear` after such an Esc: no turn follows in that conversation.
#[test]
fn another_conversation_ends_a_turn_left_open() {
    let mut s = in_a_remote_turn();
    let clear = AgentEvent::SessionStarted {
        session_id: "s2".into(),
        log_path: PathBuf::from("/y"),
        source: "clear".into(),
        same_log: false,
    };
    let outs = pass(&mut s, vec![clear], vec![], 2);
    assert_eq!(completes(&outs), [remote("t1", Outcome::Interrupted)]);
    assert_eq!(s.status().state, State::Ready);
}

// ── What was typed at the terminal, while its turn runs ──

/// A prompt typed at the terminal and sent leaves nothing there from its hook
/// on, the one that began the turn and one sent during it: a mid-turn message goes.
/// Before, every one was refused until that turn's end. Text typed since
/// stays a draft, and a hook of the app's own prompt says nothing of it.
#[test]
fn a_prompt_sent_at_the_terminal_is_no_draft_during_its_turn() {
    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    // "go" and an Enter, two inputs.
    assert!(s.submit_message("f0", "g1", "x", 2, false).is_err());
    s.on_event(hook("go", None, 1_010), 2, 2);
    assert!(s.submit_message("f1", "g1", "and this", 2, false).is_ok());
    s.on_log(entry("u1", "t1", "go", 1_020), 3, 2);
    // Another one, sent while the agent works.
    assert!(s.has_unsent_input(4));
    s.on_event(hook("then that", None, 1_030), 4, 4);
    assert!(!s.has_unsent_input(4));
    // A letter more was typed before that hook was read.
    s.on_event(hook("and more", None, 1_040), 5, 6);
    assert!(s.has_unsent_input(7));
    assert!(s.submit_message("f2", "g1", "x", 7, false).is_err());

    let mut s = ChatSession::new("g1".into(), 0);
    s.on_event(started(), 1, 0);
    s.submit("r1", "g1", "go", 0, false).unwrap();
    s.mark_pasted("r1", std::time::Instant::now(), 1_000);
    s.on_event(hook("go", None, 1_010), 2, 1);
    assert!(s.has_unsent_input(1));
    message(&mut s, "f1", "and this", 1_020);
    s.on_event(hook("and this", None, 1_030), 3, 1);
    assert!(s.has_unsent_input(1));
}

/// An Esc before the answer's first word puts the prompt back into Claude's
/// input, with no record of it: a draft until it is sent again or cleared.
#[test]
fn a_prompt_an_esc_put_back_is_a_draft() {
    const ESC: &[u8] = b"\x1b";
    const CTRL_C: &[u8] = b"\x03";
    let in_a_turn = || {
        let mut s = ChatSession::new("g1".into(), 0);
        s.on_event(started(), 1, 0);
        // Between turns it puts nothing back.
        s.on_key(ESC);
        assert!(!s.has_unsent_input(0));
        s.on_event(hook("go", None, 1_010), 2, 2);
        s
    };
    // Its entry read or not yet.
    for read in [false, true] {
        let mut s = in_a_turn();
        if read {
            s.on_log(entry("u1", "t1", "go", 1_020), 3, 2);
        }
        assert!(!s.has_unsent_input(2));
        s.on_key(ESC);
        assert!(s.submit_message("f1", "g1", "x", 2, false).is_err());
        // Text typed after it and deleted again leaves the prompt there, and
        // Ctrl+U deletes one line of it.
        s.input_emptied(4);
        assert!(!s.on_key(b"\x15"));
        assert!(s.has_unsent_input(4));
        // Cleared: whatever is pressed then, the agent does nothing.
        assert!(s.on_key(CTRL_C));
        for key in [CTRL_C, ESC] {
            assert!(!s.has_unsent_input(4) && !s.on_key(key), "{key:?}");
        }
        s.on_event(hook("go on", None, 1_030), 4, 6);
        assert!(!s.has_unsent_input(6));
        s.on_key(CTRL_C);
        assert!(s.has_unsent_input(6));
        // Sent again, or its end recorded after all.
        s.on_event(hook("go on", None, 1_040), 5, 7);
        assert!(!s.has_unsent_input(7));
        s.on_key(ESC);
        s.on_log(entry("u2", "t2", "go on", 1_050), 6, 7);
        s.on_log(ended("t2", 1_060), 7, 7);
        assert!(!s.has_unsent_input(7));
    }

    // Cleared, and the next turn is the app's: an Esc may put that one back.
    let mut s = in_a_turn();
    s.on_key(ESC);
    s.on_key(CTRL_C);
    assert_eq!(
        s.submit_message("f1", "g1", "from the app", 2, false)
            .unwrap(),
        Submitted::Busy("from the app".into())
    );
    s.mark_delivered("f1", std::time::Instant::now(), 1_020);
    s.on_event(hook("from the app", None, 1_030), 3, 2);
    assert!(!s.has_unsent_input(2));
    s.on_key(ESC);
    assert!(s.has_unsent_input(2));

    // Stopped from the app: nothing pressed at the terminal then holds it up.
    let mut s = in_a_turn();
    s.on_interrupt();
    for key in [CTRL_C, ESC] {
        assert!(!s.on_key(key) && !s.has_unsent_input(2), "{key:?}");
    }

    let mut s = in_a_turn();
    s.on_log(entry("u1", "t1", "go", 1_020), 3, 2);
    let part = Part::Text {
        id: "p1".into(),
        markdown: "Sure".into(),
    };
    s.on_log(
        LogItem::AssistantPart {
            message_id: "a1".into(),
            part,
            turn_id: "t1".into(),
            created_at_ms: 1_030,
            error: false,
        },
        4,
        2,
    );
    s.on_key(ESC);
    assert!(!s.has_unsent_input(2));
}
