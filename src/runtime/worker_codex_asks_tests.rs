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
            Some(notes) => format!(
                "\n  ──────\n  › {}\n  ──────\n\n  tab or esc to clear notes | enter to submit {all}\n",
                notes.replace('\n', "\n    ")
            ),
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
            b"\x1b" => self.escaped = true,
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
    pressed: Vec<Vec<u8>>,
    events: Vec<Event>,
}

const TICK: Duration = Duration::from_millis(20);

impl T {
    /// The question is on the screen, its card out.
    fn new() -> T {
        let mut t = T {
            asks: Asks::default(),
            codex: Codex::default(),
            now: Instant::now(),
            pressed: Vec::new(),
            events: Vec::new(),
        };
        t.sign(Sign::Asked {
            call: "call-1".into(),
            turn: Some("turn-1".into()),
            input: input(),
            at_ms: 1_000,
        });
        assert!(t.events.is_empty() && t.asks.holds(t.now));
        t.draws();
        t
    }

    fn sign(&mut self, sign: Sign) {
        let events = self.asks.sign(sign, self.now);
        self.events.extend(events);
    }

    fn shows(&mut self, screen: &str) {
        let events = self.asks.on_screen(screen, screen == BOX, self.now, 3_500);
        self.events.extend(events);
    }

    fn draws(&mut self) {
        let screen = self.codex.screen();
        self.shows(&screen);
    }

    fn step(&mut self) -> bool {
        self.now += TICK;
        let (keys, events) = self.asks.step(self.now, 4_000);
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

    /// The card that is open: the last one told.
    fn card(&self) -> String {
        let ids = self.events.iter().rev();
        let mut ids = ids.filter_map(|e| match e {
            Event::Request { request_id, .. } => Some(request_id.clone()),
            _ => None,
        });
        ids.next().unwrap()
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
        let card = self.card();
        let events = self
            .asks
            .decide(&card, decision, message, answers, self.now, 4_000);
        self.events.extend(events.unwrap());
    }

    /// What came of the cards, in words.
    fn heard(&mut self) -> Vec<String> {
        let events = std::mem::take(&mut self.events).into_iter();
        let heard = events.map(|e| match e {
            Event::Request { waited_ms, .. } => format!("card {waited_ms}"),
            Event::Busy { busy, .. } => format!("busy {busy}"),
            Event::Closed { reason, .. } => format!("closed {reason:?}"),
            Event::Applied { outcome, .. } => format!("applied {outcome:?}"),
            Event::Answers { answers, .. } => format!("got {}", json!(answers)),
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

/// It never came: not typed again, and the question has a new card.
#[test]
fn a_key_that_does_nothing_ends_it() {
    let mut t = T::new();
    let first = t.card();
    t.answers(&[option(0), option(0)]);
    assert!(t.step());
    while t.asks.typing() {
        assert!(!t.step());
    }
    assert_eq!(t.heard(), ["card 2500", "applied Busy", "card 3000"]);
    // The question on the screen is as it was: it can be answered.
    let again = t.asks.again(4_000);
    let [
        Event::Request {
            request_id, info, ..
        },
    ] = &again[..]
    else {
        panic!("{again:?}")
    };
    assert_ne!(*request_id, first);
    assert!(info.approval_id.is_some());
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
    assert_eq!(t.heard(), ["card 2500", "busy true"]);
    assert_eq!(t.asks.again(4_000).len(), 2);
    // Another broker opens it, and an answer crosses.
    t.events = t.asks.again(4_000);
    t.answers(&[option(0), option(0)]);
    t.runs(SOON);
    assert_eq!(
        t.heard(),
        [
            "card 3000",
            "busy true",
            "applied Busy",
            "card 3000",
            "busy true"
        ]
    );
    assert!(t.pressed.is_empty());
    // The person goes back, and then answers with an option and a note.
    t.codex.marked = 0;
    t.draws();
    t.runs(SOON);
    assert_eq!(t.heard(), ["busy false"]);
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
        ["card 2500", "applied Busy", "card 3000", "busy true"]
    );

    // Just before the answer: the screen doesn't show it yet.
    let mut t = T::new();
    t.asks.person_types(t.now, 4_000);
    t.now += TICK;
    t.answers(&[option(1), option(1)]);
    t.runs(SOON);
    assert!(t.pressed.is_empty());
    assert_eq!(t.heard(), ["card 2500", "applied Busy", "card 3000"]);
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
    assert_eq!(t.heard(), ["card 2500", "busy true"]);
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
    let late = t
        .asks
        .decide(&card, ApprovalDecision::Deny, None, None, t.now, 4_000);
    assert_eq!(late.unwrap().len(), 1);
    assert!(!t.asks.typing());
}
