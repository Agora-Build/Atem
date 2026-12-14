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
