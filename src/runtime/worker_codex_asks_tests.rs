//! The questions against a small Codex: its view drawn as `questions_tests.rs`
//! has it, taking the keys as Codex 0.180 does.

use super::*;
use serde_json::{Value, json};

const BOX: &str = "\n› Ask Codex to do anything\n\n  none default · ~/proj\n";

fn input() -> Value {
    let option = |label: &str| json!({"label": label, "description": ""});
    json!({"questions": [
        {"id": "drink", "header": "Drink", "question": "Tea or coffee?",
         "options": [option("Tea"), option("Coffee")]},
        {"id": "size", "header": "", "question": "How large?",
         "options": [option("Small"), option("Large")]}]})
}

/// Codex's view of `input()`.
#[derive(Default)]
struct Codex {
    at: usize,
    marked: usize,
    notes: Option<String>,
    /// What each question got.
    given: Vec<Vec<String>>,
    over: bool,
    escaped: bool,
    /// What the notes show other than was pasted.
    garbled: Option<&'static str>,
}

impl Codex {
    fn labels(&self) -> [&'static str; 3] {
        let own = "None of the above";
        [["Tea", "Coffee", own], ["Small", "Large", own]][self.at]
    }

    fn screen(&self) -> String {
        if self.over || self.escaped {
            return BOX.into();
        }
        let question = ["Tea or coffee?", "How large?"][self.at];
        let (n, open) = (self.at + 1, 2 - self.given.len());
        let mut text = format!("\n  Question {n}/2 ({open} unanswered)\n  {question}\n\n");
        for (i, label) in self.labels().iter().enumerate() {
            let mark = if i == self.marked { '›' } else { ' ' };
            text += &format!("  {mark} {}. {label}\n", i + 1);
        }
        let all = if n == 2 { "all" } else { "answer" };
        text + &match &self.notes {
            Some(notes) => {
                let rows: Vec<&str> = self.garbled.unwrap_or(notes).lines().collect();
                let shown = rows[rows.len().saturating_sub(6)..].join("\n    ");
                format!(
                    "\n  ──────\n  › {shown}\n  ──────\n\n  tab or esc to clear notes | enter to submit {all}\n"
                )
            }
            None => format!(
                "\n  tab to add notes | enter to submit {all} | ←/→ to navigate questions | esc to interrupt\n"
            ),
        }
    }

    fn gives(&mut self) {
        let mut given = vec![self.labels()[self.marked].to_string()];
        given.extend(
            self.notes
                .take()
                .map(|n| format!("user_note: {}", n.trim())),
        );
        self.given.push(given);
        (self.at, self.marked) = (self.at + 1, 0);
        self.over = self.at == 2;
        self.at = self.at.min(1);
    }

    fn press(&mut self, keys: &[u8]) {
        assert!(!self.over && !self.escaped, "{keys:?}");
        if let Some(paste) = keys.strip_prefix(b"\x1b[200~") {
            let text = paste.strip_suffix(b"\x1b[201~").unwrap();
            self.notes = Some(String::from_utf8(text.to_vec()).unwrap());
            return;
        }
        match keys {
            UP => self.marked = (self.marked + 2) % 3,
            b"\x1b[B" => self.marked = (self.marked + 1) % 3,
            b"\t" if self.notes.is_some() => self.notes = None,
            b"\x1b" => self.escaped = true,
            F12 => {}
            b"\r" => self.gives(),
            [digit @ b'1'..=b'3'] => {
                self.marked = usize::from(digit - b'1');
                self.gives();
            }
            other => panic!("{other:?}"),
        }
    }

    fn told(&self) -> Sign {
        let ids = ["drink", "size"].iter().zip(&self.given);
        let answers: serde_json::Map<String, Value> = ids
            .map(|(id, given)| (id.to_string(), json!({"answers": given})))
            .collect();
        got(json!({"answers": answers}))
    }
}

fn got(response: Value) -> Sign {
    Sign::Got {
        call: "call-1".into(),
        response: Value::String(response.to_string()),
    }
}

struct T {
    asks: Asks,
    codex: Codex,
    now: Instant,
    /// What the screen shows.
    screen: String,
    pressed: Vec<Vec<u8>>,
    events: Vec<Event>,
    /// The card that is open: the last one told.
    card: String,
}

const TICK: Duration = Duration::from_millis(20);

impl T {
    fn idle() -> T {
        T {
            asks: Asks::default(),
            codex: Codex::default(),
            now: Instant::now(),
            screen: String::new(),
            pressed: Vec::new(),
            events: Vec::new(),
            card: String::new(),
        }
    }

    /// The question is on the screen, its card out, and Codex waits.
    fn new() -> T {
        let mut t = T::idle();
        t.asked();
        assert!(t.events.is_empty() && t.asks.holds(t.now));
        t.draws();
        assert!(t.step());
        assert_eq!(t.pressed.pop().unwrap(), F12);
        t
    }

    fn asked(&mut self) {
        self.sign(Sign::Asked {
            call: "call-1".into(),
            turn: Some("turn-1".into()),
            input: input(),
            at_ms: 1_000,
        });
    }

    fn sign(&mut self, sign: Sign) {
        let events = self.asks.sign(sign, self.now, 0);
        self.events.extend(events);
    }

    fn shows(&mut self, screen: &str) {
        self.screen = screen.into();
        let events = self.asks.on_screen(screen, screen == BOX, self.now, 3_500);
        self.events.extend(events);
    }

    fn draws(&mut self) {
        let screen = self.codex.screen();
        self.shows(&screen);
    }

    fn step(&mut self) -> bool {
        self.now += TICK;
        let free = self.screen == BOX;
        let (keys, events) = self.asks.step(free, self.now, 4_000);
        self.events.extend(events);
        if let Some(keys) = &keys {
            self.pressed.push(keys.clone());
        }
        keys.is_some()
    }

    /// Codex takes every key at once, for `time`.
    fn runs(&mut self, time: Duration) {
        let until = self.now + time;
        while self.now < until {
            if self.step() {
                self.codex.press(self.pressed.last().unwrap());
                self.draws();
            }
        }
    }

    fn card(&mut self) -> String {
        for event in &self.events {
            if let Event::Request { request_id, .. } = event {
                self.card = request_id.clone();
            }
        }
        self.card.clone()
    }

    fn answers(&mut self, answers: &[QuestionAnswer]) {
        self.decides(ApprovalDecision::Answer, None, Some(answers));
    }

    fn decides(
        &mut self,
        decision: ApprovalDecision,
        message: Option<&str>,
        answers: Option<&[QuestionAnswer]>,
    ) {
        self.decides_beside(false, decision, message, answers);
    }

    /// `draft`: a text stands in the terminal's input box.
    fn decides_beside(
        &mut self,
        draft: bool,
        decision: ApprovalDecision,
        message: Option<&str>,
        answers: Option<&[QuestionAnswer]>,
    ) {
        let (card, now) = (self.card(), self.now);
        let events = (self.asks).decide(&card, decision, message, answers, draft, now, 4_000);
        self.events.extend(events.unwrap());
    }

    /// What came of the cards, in words.
    fn heard(&mut self) -> Vec<String> {
        self.card();
        let events = std::mem::take(&mut self.events).into_iter();
        let heard = events.map(|e| match e {
            Event::Request { waited_ms, .. } => format!("card {waited_ms}"),
            Event::Busy { busy, .. } => format!("busy {busy:?}"),
            Event::Closed { reason, .. } => format!("closed {reason:?}"),
            Event::Applied { outcome, .. } => format!("applied {outcome:?}"),
            Event::Answers { answers, .. } => format!("got {}", json!(answers)),
            Event::Typed { text, .. } => format!("typed {text}"),
            other => panic!("{other:?}"),
        });
        heard.collect()
    }
}

fn option(at: u32) -> QuestionAnswer {
    QuestionAnswer {
        options: vec![at],
        text: None,
    }
}

fn words(text: &str) -> QuestionAnswer {
    QuestionAnswer {
        options: Vec::new(),
        text: Some(text.into()),
    }
}

const SOON: Duration = Duration::from_millis(400);

#[test]
fn the_card_comes_with_the_question_on_the_screen() {
    let t = T::new();
    let [
        Event::Request {
            waited_ms, info, ..
        },
    ] = &t.events[..]
    else {
        panic!("{:?}", t.events)
    };
    assert_eq!(*waited_ms, 2_500);
    assert_eq!(
        (info.tool.as_str(), info.summary.as_str()),
        (TOOL, "Tea or coffee?")
    );
    let questions = info.questions.as_ref().unwrap();
    assert_eq!(questions[1].options[0].label, "Small");
    assert!(info.plan.is_none() && info.always_rules.is_empty());
}

#[test]
fn an_answer_is_typed_key_by_key() {
    let mut t = T::new();
    t.answers(&[option(1), words("A bucket,\nor two")]);
    assert!(t.asks.typing());
    t.runs(SOON);
    let paste = b"\x1b[200~A bucket,\nor two\x1b[201~";
    assert_eq!(t.pressed, [&b"2"[..], UP, paste, b"\r"]);
    t.sign(t.codex.told());
    assert_eq!(t.heard(), ["card 2500", "applied Ok"]);
    assert!(!t.asks.typing() && !t.asks.holds(t.now));
}

/// The next key waits until the screen shows what the last one did.
#[test]
fn no_key_goes_before_the_last_one_is_seen() {
    let mut t = T::new();
    t.answers(&[option(0), option(0)]);
    assert!(t.step());
    for _ in 0..50 {
        assert!(!t.step());
    }
    // Half of the next question.
    t.codex.press(b"1");
    let half = t.codex.screen().replace("How large?", "How");
    t.shows(&half);
    assert!(!t.step());
    t.draws();
    assert!(t.step());
    t.codex.press(b"1");
    t.draws();
    t.runs(SOON);
    assert_eq!(t.pressed.len(), 2);
}

/// Outside Plan mode Codex would go on without an answer: one key, once, whatever
/// the person did before.
#[test]
fn a_question_waits_until_it_is_answered() {
    for (plan_mode, marked, keys) in [
        (false, 0, vec![F12, b"2", b"1"]),
        (true, 0, vec![b"2", b"1"]),
        (false, 1, vec![F12]),
    ] {
        let mut t = T::idle();
        t.asked();
        t.sign(Sign::Turn { plan_mode });
        t.codex.marked = marked;
        t.asks.person_types(t.now, 4_000);
        t.draws();
        t.runs(PERSONS_KEY);
        // For another broker it is the same question.
        t.events = t.asks.again(4_000);
        t.draws();
        t.answers(&[option(1), option(0)]);
        t.runs(SOON);
        assert_eq!(t.pressed, keys, "{plan_mode} {marked}");
    }
}

/// Somebody types when the question comes, a long paste in several writes: that key
/// goes in behind it.
#[test]
fn the_key_that_waits_goes_behind_the_persons() {
    let mut t = T::idle();
    t.asked();
    t.draws();
    for _ in 0..3 {
        t.asks.person_types(t.now, 4_000);
        t.runs(PERSONS_KEY - TICK);
        assert!(t.pressed.is_empty());
    }
    t.runs(SOON);
    assert_eq!(t.pressed, [F12]);
}

/// It is not pressed again, and the question has a new card. Codex may take the
/// key yet: a runtime that comes back hears that the terminal has to finish it.
#[test]
fn a_key_that_does_nothing_ends_it() {
    let mut t = T::new();
    let first = t.card();
    t.answers(&[option(0), option(0)]);
    assert!(t.step());
    while t.asks.typing() {
        assert!(!t.step());
    }
    let refused = ["applied Busy(Stuck)", "card 3000", "busy Some(Stuck)"];
    assert_eq!(t.heard()[1..], refused);
    t.events = t.asks.again(4_000);
    assert_ne!(t.card(), first);
    assert_eq!(t.heard(), ["card 3000", "busy Some(Stuck)"]);
    // The person moves the mark and back: Codex takes keys, and no other is due.
    t.asks.person_types(t.now, 4_000);
    for key in [DOWN, UP] {
        t.codex.press(key);
        t.draws();
    }
    t.runs(SOON);
    assert_eq!(t.heard(), ["busy None"]);
    t.now += PERSONS_KEY;
    t.answers(&[option(0), option(0)]);
    assert!(t.step());
}

/// Codex took a key late: nothing is typed on top of it, and the question takes
/// no answer from here, also when its first one has got ours.
#[test]
fn no_answer_goes_behind_a_key_codex_hasnt_taken() {
    let mut t = T::new();
    t.answers(&[option(1), option(0)]);
    assert!(t.step());
    t.runs(SHOWN + SOON);
    let refused = ["applied Busy(Stuck)", "card 3000", "busy Some(Stuck)"];
    assert_eq!(t.heard()[1..], refused);
    // Drawn again as it was.
    t.shows("");
    t.draws();
    t.runs(SOON);
    t.answers(&[option(1), option(0)]);
    assert!(!t.step());
    assert_eq!(t.heard(), refused);
    t.codex.press(b"2");
    t.draws();
    t.runs(SOON);
    t.answers(&[option(1), option(0)]);
    assert!(!t.step());
    assert_eq!(t.heard(), refused);
    assert_eq!(t.pressed, [b"2"]);
    // The person goes on: it is theirs.
    t.now += PERSONS_KEY;
    let events = t.asks.person_types(t.now, 4_000);
    assert!(events.is_empty());
    t.codex.press(UP);
    t.draws();
    t.runs(SOON);
    assert_eq!(t.heard(), ["busy Some(Somebody)"]);
}

/// An answer is stuck, and nobody is at the terminal: Don't Answer ends the
/// question once Codex took every key.
#[test]
fn a_question_with_a_stuck_answer_can_be_left_unanswered() {
    let refused = ["applied Busy(Stuck)", "card 3000", "busy Some(Stuck)"];
    // Codex takes the first key late, and shows the second question.
    let mut late = T::new();
    late.answers(&[option(1), option(0)]);
    assert!(late.step());
    late.runs(SHOWN + SOON);
    late.heard();
    late.decides(ApprovalDecision::Deny, None, None);
    assert_eq!(late.heard(), refused);
    late.codex.press(b"2");
    late.draws();
    // The words for the second question don't read back.
    let mut words_left = T::new();
    words_left.codex.garbled = Some("Mi?e");
    words_left.answers(&[option(1), words("Mine")]);
    words_left.runs(SHOWN + Duration::from_millis(100));
    // They stand there still, where an Escape would only take them out.
    words_left.codex.notes = Some("Mine".into());
    words_left.draws();
    words_left.heard();
    words_left.decides(ApprovalDecision::Deny, None, None);
    assert_eq!(words_left.heard(), refused);
    words_left.codex.notes = None;
    words_left.draws();
    for mut t in [late, words_left] {
        t.runs(SOON);
        t.answers(&[option(1), option(0)]);
        assert_eq!(t.heard(), refused);
        t.decides(ApprovalDecision::Deny, Some("No"), None);
        assert_eq!(t.heard(), refused);
        t.decides(ApprovalDecision::Deny, None, None);
        t.runs(SOON);
        assert_eq!(t.pressed.last().unwrap(), ESCAPE);
        t.sign(over(true));
        assert_eq!(t.heard(), ["applied Ok"]);
    }
}

/// Words that don't stand in the notes as they were sent are taken out again, and
/// the question is as it was. Not after a key of the person's.
#[test]
fn words_that_dont_fit_are_taken_out_again() {
    let paste = b"\x1b[200~Mine\x1b[201~";
    let mut t = T::new();
    t.codex.garbled = Some("Mi?e");
    t.answers(&[words("Mine"), option(0)]);
    t.runs(SHOWN + SOON);
    assert_eq!(t.pressed, [UP, paste, b"\t", b"\x1b[B"]);
    t.runs(SOON);
    let refused = ["applied Busy(Stuck)", "card 3000", "busy Some(Stuck)"];
    assert_eq!(t.heard()[1..], [&refused[..], &["busy None"]].concat());
    t.answers(&[option(1), option(0)]);
    t.runs(SOON);
    assert_eq!(t.pressed[4..], [b"2", b"1"]);

    let mut t = T::new();
    t.codex.garbled = Some("Mi?e");
    t.answers(&[words("Mine"), option(0)]);
    t.runs(SOON);
    let events = t.asks.person_types(t.now, 4_000);
    t.events.extend(events);
    t.runs(SHOWN + SOON);
    assert_eq!(t.pressed, [UP, paste]);
    let theirs = ["applied Busy(Somebody)", "card 3000", "busy Some(Somebody)"];
    assert_eq!(t.heard()[1..], theirs);

    // Up came late, and nothing was pasted.
    let mut t = T::new();
    t.answers(&[words("Mine"), option(0)]);
    assert!(t.step());
    t.runs(SHOWN + SOON);
    t.codex.press(UP);
    t.draws();
    t.runs(SOON);
    assert_eq!(t.pressed, [UP, b"\x1b[B"]);
    assert_eq!(t.heard().last().unwrap(), "busy None");
}

/// Of many short lines the last six show.
#[test]
fn words_of_many_short_lines_go_in() {
    let mut t = T::new();
    t.answers(&[words("1\n2\n3\n4\n5\n6\n7\n8\n"), option(0)]);
    t.runs(SOON);
    t.sign(t.codex.told());
    assert_eq!(t.heard(), ["card 2500", "applied Ok"]);
}

/// Codex refuses a call and asks again, with a question that is the same or
/// begins like it: one card for what stands on the screen.
#[test]
fn a_question_asked_again_has_one_card() {
    let mut t = T::idle();
    for call in ["call-0", "call-1"] {
        t.sign(Sign::Asked {
            call: call.into(),
            turn: Some("turn-1".into()),
            input: input(),
            at_ms: 1_000,
        });
    }
    t.draws();
    assert_eq!(t.heard(), ["card 2500"]);
    t.answers(&[option(1), option(0)]);
    t.runs(SOON);
    t.sign(t.codex.told());
    assert_eq!(t.heard(), ["applied Ok"]);
    assert!(t.asks.again(4_000).is_empty());
}

#[test]
fn a_refusal_is_escape_and_words_with_it_are_the_answer() {
    let mut t = T::new();
    t.decides(ApprovalDecision::Deny, None, None);
    t.runs(SOON);
    assert_eq!(t.pressed, [ESCAPE]);
    t.sign(Sign::TurnOver {
        turn: Some("turn-1".into()),
        interrupted: true,
    });
    assert_eq!(t.heard(), ["card 2500", "applied Ok"]);

    // Blanks are no words.
    let mut t = T::new();
    t.decides(ApprovalDecision::Deny, Some(" \n\u{200b}"), None);
    t.runs(SOON);
    assert_eq!(t.pressed, [ESCAPE]);

    let mut t = T::new();
    t.decides(ApprovalDecision::Deny, Some("Water"), None);
    t.runs(SOON);
    t.sign(t.codex.told());
    assert_eq!(t.codex.given[0], ["None of the above", "user_note: Water"]);
    assert_eq!(t.codex.given[1], ["None of the above", "user_note: Water"]);
    assert_eq!(t.heard(), ["card 2500", "applied Ok"]);
}

/// Somebody at the terminal is at it: the apps hear so, and nothing is typed.
#[test]
fn somebody_answering_in_the_terminal_is_left_alone() {
    let mut t = T::new();
    t.codex.press(UP);
    t.draws();
    t.runs(SOON);
    assert_eq!(t.heard(), ["card 2500", "busy Some(Somebody)"]);
    assert_eq!(t.asks.again(4_000).len(), 2);
    // Another broker opens it, and an answer crosses.
    t.events = t.asks.again(4_000);
    t.answers(&[option(0), option(0)]);
    t.runs(SOON);
    assert_eq!(
        t.heard(),
        [
            "card 3000",
            "busy Some(Somebody)",
            "applied Busy(Somebody)",
            "card 3000",
            "busy Some(Somebody)"
        ]
    );
    assert!(t.pressed.is_empty());
    // The person goes back, and then answers with an option and a note.
    t.codex.marked = 0;
    t.draws();
    t.runs(SOON);
    assert_eq!(t.heard(), ["busy None"]);
    t.sign(got(
        json!({"answers": {"drink": {"answers": ["Tea", "user_note: hot"]},
        "size": {"answers": []}}}),
    ));
    let given = r#"got [{"options":[0],"text":"hot"},{"options":[]}]"#;
    assert_eq!(t.heard(), [given, "closed AnsweredTerminal"]);
}

#[test]
fn a_key_of_the_persons_ends_the_typing() {
    // Between two keys.
    let mut t = T::new();
    t.answers(&[option(1), option(1)]);
    assert!(t.step());
    let events = t.asks.person_types(t.now, 4_000);
    t.events.extend(events);
    t.codex.press(b"2");
    t.draws();
    t.runs(SOON);
    assert_eq!(t.pressed, [b"2"]);
    assert_eq!(
        t.heard(),
        [
            "card 2500",
            "applied Busy(Somebody)",
            "card 3000",
            "busy Some(Stuck)",
            "busy Some(Somebody)"
        ]
    );

    // Just before the answer: the screen doesn't show it yet.
    let mut t = T::new();
    t.asks.person_types(t.now, 4_000);
    t.now += TICK;
    t.answers(&[option(1), option(1)]);
    t.runs(SOON);
    assert!(t.pressed.is_empty());
    assert_eq!(
        t.heard(),
        ["card 2500", "applied Busy(Somebody)", "card 3000"]
    );
}

/// The terminal's answer won: the card says what Codex got.
#[test]
fn answers_that_cross_end_as_the_terminals() {
    let mut t = T::new();
    t.answers(&[option(1), option(1)]);
    t.sign(got(
        json!({"answers": {"drink": {"answers": ["Tea"]}, "size": {"answers": ["Large"]}}}),
    ));
    let given = r#"got [{"options":[0]},{"options":[1]}]"#;
    assert_eq!(t.heard(), ["card 2500", given, "closed AnsweredTerminal"]);
    assert!(!t.asks.typing() && !t.step());
}

#[test]
fn the_card_closes_with_its_question() {
    let over = |interrupted, turn: &str| Sign::TurnOver {
        turn: Some(turn.into()),
        interrupted,
    };
    for (sign, end) in [
        (got(json!({"answers": {}})), "closed TimedOut"),
        (got(json!("nothing of the kind")), "closed AnsweredTerminal"),
        (over(true, "turn-1"), "closed Interrupted"),
        (over(false, "turn-1"), "closed AnsweredTerminal"),
        (Sign::Another, "closed ProcessEnded"),
    ] {
        let mut t = T::new();
        t.sign(over(true, "turn-0"));
        t.sign(sign);
        assert_eq!(t.heard(), ["card 2500", end]);
        assert!(!t.asks.holds(t.now) && t.asks.again(4_000).is_empty());
    }

    // Codex's word is lost: the input box is back.
    let mut t = T::new();
    t.shows(BOX);
    t.runs(BOX_BACK - RESTS);
    assert_eq!(t.heard(), ["card 2500", "busy Some(Somebody)"]);
    t.runs(RESTS * 2);
    assert_eq!(t.heard(), ["closed AnsweredTerminal"]);

    // The person says so: not while the question is on the screen.
    let mut t = T::new();
    assert!(t.asks.answered_here().is_empty());
    t.shows("");
    assert_eq!(t.asks.answered_here().len(), 1);
}

/// The last key is out, and nobody says what Codex got.
#[test]
fn an_answer_codex_says_nothing_of_is_unknown() {
    let mut t = T::new();
    t.answers(&[option(0), option(0)]);
    t.runs(TOLD + SOON);
    assert_eq!(t.heard(), ["card 2500", "applied Unknown"]);
    t.sign(t.codex.told());
    assert!(t.heard().is_empty());
}

/// A call Codex refuses is never on the screen: no card, and messages go in
/// again.
#[test]
fn a_question_that_never_comes_has_no_card() {
    let mut t = T::new();
    t.sign(got(json!({"answers": {}})));
    t.events.clear();
    t.sign(Sign::Asked {
        call: "call-2".into(),
        turn: None,
        input: input(),
        at_ms: 0,
    });
    t.shows(BOX);
    assert!(t.asks.holds(t.now));
    t.runs(COMES);
    assert!(!t.asks.holds(t.now));
    t.sign(Sign::TurnOver {
        turn: None,
        interrupted: false,
    });
    assert!(t.heard().is_empty());
}

/// The host refused the card: the terminal asks alone, and takes no message.
#[test]
fn a_released_card_leaves_the_question() {
    let mut t = T::new();
    let card = t.card();
    assert!(t.asks.release("another").is_empty());
    let events = t.asks.release(&card);
    t.events.extend(events);
    assert_eq!(t.heard(), ["card 2500", "closed Released"]);
    assert!(t.asks.holds(t.now) && t.asks.again(4_000).is_empty());
    let late = (t.asks).decide(
        &card,
        ApprovalDecision::Deny,
        None,
        None,
        false,
        t.now,
        4_000,
    );
    assert_eq!(late.unwrap().len(), 1);
    assert!(!t.asks.typing());
}

// ── The plan ──

const MENU: &str = "\n  Implement this plan?\n\n\n› 1. Yes, implement this plan\n  \
                    2. Yes, clear context and implement\n  3. No, stay in Plan mode\n\n  \
                    enter select · esc back\n";

fn plan() -> Sign {
    Sign::Plan {
        id: "plan-1".into(),
        turn: "turn-1".into(),
        text: "# Write it\n\n1. Now.\n".into(),
        at_ms: 1_000,
    }
}

fn over(interrupted: bool) -> Sign {
    Sign::TurnOver {
        turn: Some("turn-1".into()),
        interrupted,
    }
}

fn prompt(text: &str) -> Sign {
    Sign::Prompt { text: text.into() }
}

/// The turn is over, the menu on the screen and the card out.
fn planned() -> T {
    let mut t = T::idle();
    t.sign(plan());
    t.sign(over(false));
    assert!(t.events.is_empty() && t.asks.holds_ready(t.now));
    t.shows(MENU);
    assert!(!t.step() && t.events.is_empty());
    t.runs(RESTS);
    let Event::Request { info, .. } = &t.events[0] else {
        panic!("{:?}", t.events)
    };
    assert_eq!(
        (info.tool.as_str(), info.summary.as_str()),
        ("plan", "# Write it")
    );
    assert_eq!(info.plan.as_deref(), Some("# Write it\n\n1. Now."));
    assert!(info.questions.is_none() && !t.asks.holds_ready(t.now));
    t
}

#[test]
fn a_yes_to_the_plan_is_its_first_entry() {
    let mut t = planned();
    t.decides(ApprovalDecision::AllowOnce, None, None);
    assert!(t.step());
    t.shows(BOX);
    // Longer than a no would take: only the prompt says yes.
    t.runs(BOX_BACK + SOON);
    assert_eq!(t.pressed, [b"1"]);
    assert_eq!(t.heard(), ["card 3000"]);
    t.sign(prompt(plan::YES));
    assert_eq!(t.heard(), ["applied Ok"]);
    assert!(!t.asks.typing() && t.asks.again(4_000).is_empty());
}

#[test]
fn a_no_to_the_plan_is_escape() {
    let mut t = planned();
    t.decides(ApprovalDecision::Deny, None, None);
    assert!(t.step() && !t.step());
    assert_eq!(t.heard(), ["card 3000"]);
    t.shows(BOX);
    t.runs(TICK);
    assert_eq!(t.pressed, [ESCAPE]);
    assert_eq!(t.heard(), ["applied Ok"]);
}

/// The person's words go in as the next message, once the input box is back.
#[test]
fn a_no_with_words_sends_them() {
    let mut t = planned();
    t.decides(
        ApprovalDecision::Deny,
        Some("Name it\nwater.txt\x1b[201~"),
        None,
    );
    assert!(t.step() && !t.step());
    t.shows("");
    assert!(!t.step());
    t.shows(BOX);
    assert!(t.step() && !t.step());
    let paste = b"\x1b[200~Name it\nwater.txt[201~\x1b[201~\r";
    assert_eq!(t.pressed, [ESCAPE, paste]);
    let typed = "typed Name it\nwater.txt[201~";
    assert_eq!(t.heard(), ["card 3000", typed]);
    t.sign(prompt("Name it\nwater.txt[201~"));
    assert_eq!(t.heard(), ["applied Ok"]);
}

/// A text of the person's in the input box: nothing goes in beside it.
#[test]
fn a_no_with_words_waits_for_no_draft() {
    let mut t = planned();
    let deny = ApprovalDecision::Deny;
    t.decides_beside(true, deny, Some("Name it water.txt"), None);
    t.runs(SOON);
    assert!(t.pressed.is_empty());
    assert_eq!(
        t.heard(),
        ["card 3000", "applied Busy(Somebody)", "card 3000"]
    );
    // One that Atem didn't know of: the plan is refused, the words don't go.
    t.decides(deny, Some("Name it water.txt"), None);
    assert!(t.step());
    t.shows("› A text of theirs");
    t.runs(SHOWN + SOON);
    assert_eq!(t.pressed, [ESCAPE]);
    assert_eq!(t.heard(), ["applied NotDelivered"]);
    assert!(t.asks.again(4_000).is_empty());
}

#[test]
fn an_answer_to_the_plan_in_the_terminal_closes_its_card() {
    let mut t = planned();
    t.shows(&MENU.replace("› 1.", "  1.").replace("  2.", "› 2."));
    t.runs(SOON);
    assert_eq!(t.heard(), ["card 3000", "busy Some(Somebody)"]);
    t.decides(ApprovalDecision::AllowOnce, None, None);
    t.runs(SOON);
    assert!(t.pressed.is_empty());
    assert_eq!(
        t.heard(),
        ["applied Busy(Somebody)", "card 3000", "busy Some(Somebody)"]
    );

    // A yes, and one with a new conversation.
    for sign in [prompt(plan::YES), Sign::Another] {
        let mut t = planned();
        t.shows(BOX);
        t.runs(SOON);
        t.sign(sign);
        t.events
            .retain(|e| !matches!(e, Event::Busy { .. } | Event::Request { .. }));
        assert_eq!(t.heard(), ["closed AnsweredTerminal"]);
    }
    // A no: nothing tells of it but the box.
    let mut t = planned();
    t.shows(BOX);
    t.runs(BOX_BACK + SOON);
    assert_eq!(
        t.heard(),
        ["card 3000", "busy Some(Somebody)", "closed Interrupted"]
    );
}

/// Codex asks about the last plan of a turn only: one menu, one card.
#[test]
fn a_new_plan_takes_the_place_of_the_one_before() {
    let mut t = T::idle();
    t.sign(plan());
    t.sign(Sign::Plan {
        id: "plan-2".into(),
        turn: "turn-1".into(),
        text: "# Write another\n".into(),
        at_ms: 1_000,
    });
    t.sign(over(false));
    t.shows(MENU);
    t.runs(RESTS);
    let [Event::Request { info, .. }] = &t.events[..] else {
        panic!("{:?}", t.events)
    };
    assert_eq!(info.summary, "# Write another");
    // One whose card is out is over too.
    t.sign(plan());
    assert_eq!(t.heard(), ["card 3000", "closed AnsweredTerminal"]);
}

/// Codex shows no menu when a message waits for the turn's end, nor after a turn
/// that was stopped.
#[test]
fn a_plan_without_its_menu_has_no_card() {
    let mut t = T::idle();
    t.sign(plan());
    t.sign(over(false));
    t.sign(prompt("Go on"));
    t.shows(BOX);
    assert!(!t.asks.holds(t.now));
    t.sign(plan());
    t.sign(over(true));
    assert!(!t.asks.holds(t.now));
    // Its turn went on for long.
    t.sign(plan());
    t.runs(COMES);
    assert!(!t.asks.holds(t.now));
    t.sign(over(false));
    assert!(t.asks.holds_ready(t.now));
    assert!(t.heard().is_empty());
}
