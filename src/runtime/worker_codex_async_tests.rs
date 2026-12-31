//! What the worker does with the questions that don't stop Codex.

use super::*;
use crate::runtime::worker_codex_asks::{Asks, SHOWN};
use serde_json::{Value, json};
use std::time::Duration;

const ASKED_MS: i64 = 1_800_000_000_000;

/// The questions of an item: a drink, a cup without choices, a size.
fn item(id: &str) -> Vec<AsyncQuestion> {
    let item: Value = json!({"id": id, "delivery": "async", "questions": [
        {"title": "Tea or coffee?", "options": ["Tea", "Coffee"]},
        {"title": "Whose cup?", "options": null},
        {"title": "How large?", "options": ["Small", "Large"]}]});
    AsyncQuestion::read(&item)
}

fn option(at: u32) -> QuestionAnswer {
    QuestionAnswer {
        options: vec![at],
        text: None,
    }
}

fn message(place: usize, answer: &QuestionAnswer) -> String {
    item("c1")[place].message(answer).unwrap()
}

/// The cards told, by request and approval id.
fn cards(events: &[Event]) -> Vec<(String, String)> {
    let card = |e: &Event| match e {
        Event::Request {
            request_id, info, ..
        } => Some((request_id.clone(), info.approval_id.clone().unwrap())),
        _ => None,
    };
    events.iter().filter_map(card).collect()
}

fn asked() -> (AsyncAsks, [String; 2]) {
    let mut asks = AsyncAsks::default();
    let events = asks.asked(item("c1"), ASKED_MS, ASKED_MS + 40);
    let ids: Vec<String> = cards(&events).into_iter().map(|(id, _)| id).collect();
    (asks, ids.try_into().unwrap())
}

fn answers(asks: &mut AsyncAsks, id: &str, at: u32, now: Instant) -> Vec<Event> {
    let answer = [option(at)];
    let decided = asks.decide(id, ApprovalDecision::Answer, None, Some(&answer), now);
    decided.unwrap()
}

fn applied(id: &str, outcome: ApplyOutcome) -> Event {
    Event::Applied {
        request_id: id.into(),
        outcome,
    }
}

fn closed(id: &str, reason: ApprovalCloseReason) -> Event {
    Event::Closed {
        request_id: id.into(),
        reason,
    }
}

#[test]
fn each_question_with_choices_gets_its_card() {
    let mut asks = AsyncAsks::default();
    let events = asks.asked(item("c1"), ASKED_MS, ASKED_MS + 40);
    let said: Vec<_> = (events.iter())
        .map(|e| match e {
            Event::Request {
                waited_ms, info, ..
            } => (*waited_ms, info.tool.as_str(), info.summary.as_str()),
            other => panic!("{other:?}"),
        })
        .collect();
    let tool = "request_user_input_async";
    assert_eq!(
        said,
        [(40, tool, "Tea or coffee?"), (40, tool, "How large?")]
    );
    // Read again, they are no new ones.
    assert_eq!(asks.asked(item("c1"), ASKED_MS, ASKED_MS), []);
    // A new broker gets the same cards.
    let again: Vec<Event> = asks.again(ASKED_MS + 90).collect();
    assert_eq!(cards(&again), cards(&events));
    // One session has eight at most.
    for n in 2..9 {
        asks.asked(item(&format!("c{n}")), 0, ASKED_MS);
    }
    assert_eq!(asks.again(ASKED_MS).count(), 8);
}

#[test]
fn an_answer_goes_in_as_a_message_once_the_box_is_free() {
    let (mut asks, [drink, _]) = asked();
    let now = Instant::now();
    assert_eq!(answers(&mut asks, &drink, 1, now), []);
    assert!(asks.typing());
    let soon = now + SHOWN - Duration::from_millis(1);
    assert_eq!(asks.step(false, soon, ASKED_MS), (None, vec![]));
    let (keys, events) = asks.step(true, soon, ASKED_MS + 7);
    let sent = message(0, &option(1));
    assert_eq!(keys, Some(paste_bytes(&sent)));
    let typed = Event::Typed {
        request_id: drink.clone(),
        text: "> Tea or coffee?\n\nCoffee".into(),
        at_ms: ASKED_MS + 7,
    };
    assert_eq!(events, [typed, applied(&drink, ApplyOutcome::Ok)]);
    // Codex's word of it finds no card, and the other question stays.
    assert_eq!(asks.prompted(&sent), []);
    assert!(!asks.typing());
    assert_eq!(asks.again(ASKED_MS).count(), 1);
}

#[test]
fn an_answer_that_finds_no_free_box_is_refused_and_asked_for_again() {
    let (mut asks, [drink, size]) = asked();
    let before: Vec<Event> = asks.again(ASKED_MS).collect();
    let now = Instant::now();
    answers(&mut asks, &drink, 1, now);
    let (keys, events) = asks.step(false, now + SHOWN, ASKED_MS);
    assert_eq!(keys, None);
    assert_eq!(
        events[0],
        applied(&drink, ApplyOutcome::Busy(InTheWay::Somebody))
    );
    let [(new, approval)] = &cards(&events)[..] else {
        panic!("{events:?}")
    };
    assert!(*new != drink && *approval != cards(&before)[0].1);
    // Nothing of it goes in later.
    assert_eq!(asks.step(true, now + SHOWN, ASKED_MS), (None, vec![]));
    // The old card takes no answer, the new one does.
    let old = asks.decide(&drink, ApprovalDecision::Deny, None, None, now);
    assert_eq!(old, None);
    assert_eq!(answers(&mut asks, new, 0, now), []);
    assert_eq!(answers(&mut asks, &size, 0, now), []);
    // Two answers go one after the other.
    let (first, _) = asks.step(true, now, ASKED_MS);
    let (second, _) = asks.step(true, now, ASKED_MS);
    assert_eq!(first, Some(paste_bytes(&message(0, &option(0)))));
    assert_eq!(second, Some(paste_bytes(&message(1, &option(0)))));
    assert_eq!(asks.step(true, now, ASKED_MS), (None, vec![]));
}

#[test]
fn a_no_types_nothing_and_words_are_an_answer() {
    let (mut asks, [drink, size]) = asked();
    let now = Instant::now();
    let no = asks.decide(&drink, ApprovalDecision::Deny, None, None, now);
    assert_eq!(no, Some(vec![applied(&drink, ApplyOutcome::Ok)]));
    assert_eq!(asks.step(true, now, ASKED_MS), (None, vec![]));
    let words = Some("As large as it gets");
    let no = asks.decide(&size, ApprovalDecision::Deny, words, None, now);
    assert_eq!(no, Some(vec![]));
    let own = QuestionAnswer {
        options: vec![],
        text: words.map(Into::into),
    };
    let (keys, _) = asks.step(true, now, ASKED_MS);
    assert_eq!(keys, Some(paste_bytes(&message(1, &own))));
}

#[test]
fn an_answer_at_the_terminal_closes_its_card_alone() {
    let (mut asks, [_, size]) = asked();
    assert_eq!(asks.prompted("Large"), []);
    let other = message(1, &option(1)).replace("c1", "c2");
    assert_eq!(asks.prompted(&other), []);
    let told = Event::Answers {
        request_id: size.clone(),
        answers: vec![option(1)],
    };
    let events = asks.prompted(&message(1, &option(1)));
    assert_eq!(
        events,
        [told, closed(&size, ApprovalCloseReason::AnsweredTerminal)]
    );
    assert_eq!(asks.again(ASKED_MS).count(), 1);
}

#[test]
fn a_card_ends_with_the_process_or_after_a_day() {
    const DAY: i64 = 86_400_000;
    let (mut asks, [drink, size]) = asked();
    let now = Instant::now();
    assert_eq!(asks.step(true, now, ASKED_MS + DAY - 1), (None, vec![]));
    let (_, events) = asks.step(true, now, ASKED_MS + DAY);
    let late = ApprovalCloseReason::TimedOut;
    assert_eq!(events, [closed(&drink, late), closed(&size, late)]);

    let (mut asks, [drink, size]) = asked();
    let released = asks.release(&drink);
    assert_eq!(
        released,
        Some(closed(&drink, ApprovalCloseReason::Released))
    );
    let ended = closed(&size, ApprovalCloseReason::ProcessEnded);
    assert_eq!(asks.ended(), [ended]);
    assert_eq!(asks.again(ASKED_MS).count(), 0);
}

/// Beside the questions that stop Codex.
#[test]
fn it_holds_nothing_and_waits_for_what_holds() {
    use crate::chat::codex::questions::Sign;
    let mut asks = Asks::default();
    let now = Instant::now();
    let sign = |asks: &mut Asks, sign| asks.sign(sign, now, ASKED_MS);
    let later = Sign::Later {
        questions: item("c1"),
        at_ms: ASKED_MS,
    };
    let ids = cards(&sign(&mut asks, later));
    assert!(!asks.holds(now) && !asks.holds_ready(now) && !asks.typing());
    // Its turn's end is none of its own, nor what the person says of the others.
    for interrupted in [false, true] {
        let over = Sign::TurnOver {
            turn: None,
            interrupted,
        };
        assert_eq!(sign(&mut asks, over), []);
    }
    assert_eq!(asks.answered_here(), []);
    assert_eq!(asks.again(ASKED_MS).len(), 2);

    // A question that stops Codex is about to come.
    let question = json!({"questions": [{"id": "q", "header": "", "question": "Which?",
        "options": [{"label": "A", "description": ""}]}]});
    let stops = Sign::Asked {
        call: "c2".into(),
        turn: None,
        input: question,
        at_ms: ASKED_MS,
    };
    sign(&mut asks, stops);
    let answer = [option(0)];
    let decide = |asks: &mut Asks, id: &str| {
        let decision = ApprovalDecision::Answer;
        let decided = asks.decide(id, decision, None, Some(&answer), false, now, ASKED_MS);
        assert_eq!(decided, Some(vec![]));
        assert!(asks.typing());
    };
    decide(&mut asks, &ids[0].0);
    assert_eq!(asks.step(true, now, ASKED_MS), (None, vec![]));
    let got = Sign::Got {
        call: "c2".into(),
        response: Value::Null,
    };
    sign(&mut asks, got);
    // The person's last key may open the question in the terminal.
    asks.person_types(now, ASKED_MS);
    assert_eq!(asks.step(true, now, ASKED_MS), (None, vec![]));
    let then = now + Duration::from_millis(500);
    let (keys, _) = asks.step(true, then, ASKED_MS);
    assert_eq!(keys, Some(paste_bytes(&message(0, &option(0)))));

    // Another conversation knows nothing of it.
    let events = sign(&mut asks, Sign::Another);
    assert_eq!(
        events,
        [closed(&ids[1].0, ApprovalCloseReason::ProcessEnded)]
    );
}
