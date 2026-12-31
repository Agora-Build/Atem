//! Codex's questions that stop it, on the cards of the apps (session-v1 §6a
//! "Questions and plans").
//!
//! No hook of Codex's answers its question. So the worker types the answer into
//! Codex's own view, and looks at the screen before each key
//! (`chat::codex::questions`): the question that is to be answered must stand
//! there as the key before left it. If it doesn't within `SHOWN`, or somebody
//! types at the terminal, nothing more is typed: the answer is refused (`Busy`)
//! and the question gets a new card.
//!
//! Which call a question belongs to is known from Codex's hook before it is on
//! the screen; what Codex was told, from the hook after it. The card goes by
//! those, and closes with what Codex got, whoever answered.
//!
//! A card is out from when its question is on the screen. The worker keeps it
//! while the runtime restarts (`again`).
//!
//! No clock and no PTY here: the worker gives the time and presses the keys.

use std::time::{Duration, Instant};

use super::worker_approvals::{BOX_BACK, Event};
use super::worker_protocol::ApplyOutcome;
use crate::chat::approvals::{ASK, shown_answers, summary};
use crate::chat::codex::questions::{Ask, Got, Sign, TOOL, View, look, same};
use crate::session_protocol::host::ApprovalInfo;
use crate::session_protocol::wire::{ApprovalCloseReason, ApprovalDecision};
use atem_client::session::questions::QuestionAnswer;

/// How long the screen may take to show what a key did. No key is sent twice.
const SHOWN: Duration = Duration::from_secs(2);
/// How long Codex may take to say what it got, after the last key.
const TOLD: Duration = Duration::from_secs(10);
/// Keys of the person's this recent may not be on the screen yet.
const PERSONS_KEY: Duration = Duration::from_millis(500);
/// Whether somebody is answering changes for the apps once it has been so for
/// this long: a drawing isn't always whole.
const RESTS: Duration = Duration::from_millis(200);
/// From the hook to the question on the screen no message goes in. Codex shows
/// it at once, or a second after the last key. A call it refuses never comes.
const COMES: Duration = Duration::from_secs(5);

const UP: &[u8] = b"\x1b[A";
const ESCAPE: &[u8] = b"\x1b";

#[derive(Debug, Clone, Copy, PartialEq)]
enum State {
    /// Not on the screen yet.
    Coming,
    /// Its card is out.
    Open,
    /// An answer is being typed.
    Answered,
    /// Without a card: the terminal asks alone.
    Alone,
}

struct Question {
    request_id: String,
    call: String,
    turn: Option<String>,
    ask: Ask,
    info: ApprovalInfo,
    at_ms: i64,
    came: Instant,
    state: State,
    /// How it stands on the screen.
    view: Option<View>,
    /// Somebody is answering, as the apps know it; and since when it is
    /// otherwise.
    busy: bool,
    otherwise: Option<Instant>,
    /// Since when the input box stands in its place.
    box_since: Option<Instant>,
}

/// What the person answered.
enum Wanted {
    Answers(Vec<QuestionAnswer>),
    Escape,
}

/// What the screen must show next.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Next {
    /// The question `at`, untouched.
    Question,
    /// The option for own words, marked.
    Marked,
    /// The words in the notes.
    Words,
    /// Nothing: Codex says what it got.
    Told,
}

struct Typing {
    call: String,
    wanted: Wanted,
    at: usize,
    next: Next,
    /// When the last key was pressed, or the answer came.
    since: Instant,
    /// A key was pressed.
    begun: bool,
}

#[derive(Default)]
pub struct Asks {
    questions: Vec<Question>,
    typing: Option<Typing>,
    /// When a key of the person's went to the terminal.
    persons_key: Option<Instant>,
}

fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl Question {
    fn closed(&self, reason: ApprovalCloseReason) -> Event {
        Event::Closed {
            request_id: self.request_id.clone(),
            reason,
        }
    }

    fn applied(&self, outcome: ApplyOutcome) -> Event {
        Event::Applied {
            request_id: self.request_id.clone(),
            outcome,
        }
    }

    /// Its card, and whether somebody is answering.
    fn told(&self, now_ms: i64) -> Vec<Event> {
        let mut events = vec![Event::Request {
            request_id: self.request_id.clone(),
            waited_ms: (now_ms - self.at_ms).max(0) as u64,
            info: self.info.clone(),
        }];
        events.extend(self.busy.then(|| self.told_busy()));
        events
    }

    fn told_busy(&self) -> Event {
        Event::Busy {
            request_id: self.request_id.clone(),
            busy: self.busy,
        }
    }

    fn untouched(&self) -> bool {
        let view = self.view.as_ref();
        view.is_some_and(|v| v.untouched(0, self.ask.count()))
    }

    /// Ended without the card's answer being the one.
    fn ends(&self, reason: ApprovalCloseReason) -> Option<Event> {
        let known = matches!(self.state, State::Open | State::Answered);
        known.then(|| self.closed(reason))
    }
}

impl Asks {
    pub fn sign(&mut self, sign: Sign, now: Instant) -> Vec<Event> {
        match sign {
            Sign::Asked {
                call,
                turn,
                input,
                at_ms,
            } => {
                let known = self.questions.iter().any(|q| q.call == call);
                if let Some(ask) = Ask::read(&input).filter(|_| !known) {
                    let info = ApprovalInfo {
                        approval_id: Some(new_id()),
                        tool: TOOL.into(),
                        summary: summary(ASK, &input),
                        always_rules: Vec::new(),
                        questions: Some(ask.card.clone()),
                        plan: None,
                    };
                    self.questions.push(Question {
                        request_id: new_id(),
                        call,
                        turn,
                        ask,
                        info,
                        at_ms,
                        came: now,
                        state: State::Coming,
                        view: None,
                        busy: false,
                        otherwise: None,
                        box_since: None,
                    });
                }
                Vec::new()
            }
            Sign::Got { call, response } => self.got(&call, &response),
            Sign::TurnOver { turn, interrupted } => self.over(
                |q| q.turn.is_none() || turn.is_none() || q.turn == turn,
                if interrupted {
                    ApprovalCloseReason::Interrupted
                } else {
                    ApprovalCloseReason::AnsweredTerminal
                },
            ),
            Sign::Another => self.ended(),
        }
    }

    /// The agent ended, or its conversation.
    pub fn ended(&mut self) -> Vec<Event> {
        self.over(|_| true, ApprovalCloseReason::ProcessEnded)
    }

    /// The person at the terminal says it was answered there. A question that
    /// is on the screen wasn't.
    pub fn answered_here(&mut self) -> Vec<Event> {
        self.over(|q| q.view.is_none(), ApprovalCloseReason::AnsweredTerminal)
    }

    /// These questions are over, and nobody says what Codex got.
    fn over(
        &mut self,
        which: impl Fn(&Question) -> bool,
        reason: ApprovalCloseReason,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        let interrupted = reason == ApprovalCloseReason::Interrupted;
        self.questions.retain(|q| {
            if !which(q) {
                return true;
            }
            let typed = self.typing.take_if(|t| t.call == q.call);
            let escaped = typed.is_some_and(|t| matches!(t.wanted, Wanted::Escape) && t.begun);
            events.extend(if escaped && interrupted {
                Some(q.applied(ApplyOutcome::Ok))
            } else {
                q.ends(reason)
            });
            false
        });
        events
    }

    /// Codex says what it was told.
    fn got(&mut self, call: &str, response: &serde_json::Value) -> Vec<Event> {
        let Some(at) = self.questions.iter().position(|q| q.call == call) else {
            return Vec::new();
        };
        let q = self.questions.remove(at);
        let typed = self.typing.take_if(|t| t.call == call);
        let got = q.ask.got(response);
        if let (Some(Got::Answers(got)), Some(typed)) = (&got, &typed)
            && let Wanted::Answers(wanted) = &typed.wanted
            && got
                .iter()
                .zip(wanted)
                .all(|(got, wanted)| same(got, wanted))
        {
            return vec![q.applied(ApplyOutcome::Ok)];
        }
        let answers = match got {
            Some(Got::Nobody) => {
                return q.ends(ApprovalCloseReason::TimedOut).into_iter().collect();
            }
            Some(Got::Answers(answers)) => Some(answers),
            None => None,
        };
        let Some(closed) = q.ends(ApprovalCloseReason::AnsweredTerminal) else {
            return Vec::new();
        };
        let answers = answers.map(|answers| Event::Answers {
            request_id: q.request_id.clone(),
            answers: shown_answers(&answers),
        });
        answers.into_iter().chain([closed]).collect()
    }

    /// The terminal's screen changed. A question that comes on it gets its card.
    pub fn on_screen(
        &mut self,
        screen: &str,
        input_box: bool,
        now: Instant,
        now_ms: i64,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        for q in &mut self.questions {
            q.view = look(screen, &q.ask);
            if input_box && q.view.is_none() {
                q.box_since.get_or_insert(now);
            } else {
                q.box_since = None;
            }
            if q.state == State::Coming && q.view.is_some() {
                q.state = State::Open;
                events.extend(q.told(now_ms));
            }
        }
        events
    }

    /// A key of the person's goes to the terminal. While an answer is typed, the
    /// person goes on instead.
    pub fn person_types(&mut self, now: Instant, now_ms: i64) -> Vec<Event> {
        self.persons_key = Some(now);
        match &self.typing {
            Some(typing) if typing.next != Next::Told => {
                let call = typing.call.clone();
                self.refuse(&call, now_ms)
            }
            _ => Vec::new(),
        }
    }

    /// The app's answer to the card `request_id`. `None`: no question of Codex's.
    pub fn decide(
        &mut self,
        request_id: &str,
        decision: ApprovalDecision,
        message: Option<&str>,
        answers: Option<&[QuestionAnswer]>,
        now: Instant,
        now_ms: i64,
    ) -> Option<Vec<Event>> {
        let q = (self.questions.iter_mut()).find(|q| q.request_id == request_id)?;
        if q.state != State::Open {
            return Some(vec![q.applied(ApplyOutcome::NotDelivered)]);
        }
        let own = |text: &str| QuestionAnswer {
            options: Vec::new(),
            text: Some(text.to_string()),
        };
        let wanted = match (decision, message, answers) {
            (ApprovalDecision::Answer, _, Some(answers)) if answers.len() == q.ask.count() => {
                Wanted::Answers(answers.to_vec())
            }
            // The words answer every question: Codex takes no answer without one.
            (ApprovalDecision::Deny, Some(words), _) => {
                Wanted::Answers(vec![own(words); q.ask.count()])
            }
            (ApprovalDecision::Deny, None, _) => Wanted::Escape,
            _ => return Some(vec![q.applied(ApplyOutcome::NotDelivered)]),
        };
        let call = q.call.clone();
        let types = |at: Instant| now.duration_since(at) < PERSONS_KEY;
        // Only the question on the screen is answered, one at a time.
        if self.typing.is_some() || self.persons_key.is_some_and(types) {
            return Some(self.refuse(&call, now_ms));
        }
        q.state = State::Answered;
        self.typing = Some(Typing {
            call,
            wanted,
            at: 0,
            next: Next::Question,
            since: now,
            begun: false,
        });
        Some(Vec::new())
    }

    /// Somebody at the terminal is answering, or the screen isn't what it should
    /// be: the app's answer is refused, and the question gets a new card.
    fn refuse(&mut self, call: &str, now_ms: i64) -> Vec<Event> {
        self.typing.take_if(|t| t.call == call);
        let Some(q) = self.questions.iter_mut().find(|q| q.call == call) else {
            return Vec::new();
        };
        let mut events = vec![q.applied(ApplyOutcome::Busy)];
        q.request_id = new_id();
        q.info.approval_id = Some(new_id());
        q.state = State::Open;
        q.busy = !q.untouched();
        q.otherwise = None;
        events.extend(q.told(now_ms));
        events
    }

    /// The host has no card for it (any more).
    pub fn release(&mut self, request_id: &str) -> Vec<Event> {
        let q = self.questions.iter_mut();
        let q = q.filter(|q| q.state == State::Open && q.request_id == request_id);
        q.map(|q| {
            q.state = State::Alone;
            q.closed(ApprovalCloseReason::Released)
        })
        .collect()
    }

    /// The cards a new broker opens again.
    pub fn again(&self, now_ms: i64) -> Vec<Event> {
        let open = self.questions.iter().filter(|q| q.state == State::Open);
        open.flat_map(|q| q.told(now_ms)).collect()
    }

    /// An answer is being typed: the worker looks more often.
    pub fn typing(&self) -> bool {
        self.typing.is_some()
    }

    /// No message may go in: a question stands on the screen, or comes.
    pub fn holds(&self, now: Instant) -> bool {
        self.questions.iter().any(|q| {
            q.view.is_some() || q.state == State::Coming && now.duration_since(q.came) < COMES
        })
    }

    /// Some time went by: the next key, and what to tell.
    pub fn step(&mut self, now: Instant, now_ms: i64) -> (Option<Vec<u8>>, Vec<Event>) {
        let mut events = Vec::new();
        let mut gone = None;
        for q in self.questions.iter_mut().filter(|q| q.state == State::Open) {
            let busy = !q.untouched();
            if busy == q.busy {
                q.otherwise = None;
            } else if now.duration_since(*q.otherwise.get_or_insert(now)) >= RESTS {
                (q.busy, q.otherwise) = (busy, None);
                events.push(q.told_busy());
            }
            // Answered in the terminal, and Codex's word of it was lost.
            if q.box_since
                .is_some_and(|at| now.duration_since(at) >= BOX_BACK)
            {
                gone = Some(q.call.clone());
            }
        }
        if let Some(call) = gone {
            events.extend(self.over(|q| q.call == call, ApprovalCloseReason::AnsweredTerminal));
        }
        let (keys, more) = self.next_key(now, now_ms);
        events.extend(more);
        (keys, events)
    }

    fn next_key(&mut self, now: Instant, now_ms: i64) -> (Option<Vec<u8>>, Vec<Event>) {
        let Some(typing) = &mut self.typing else {
            return (None, Vec::new());
        };
        let Some(q) = self.questions.iter_mut().find(|q| q.call == typing.call) else {
            self.typing = None;
            return (None, Vec::new());
        };
        let waited = now.duration_since(typing.since);
        let (at, of) = (typing.at, q.ask.count());
        let words = match &typing.wanted {
            Wanted::Answers(answers) => answers.get(at).and_then(|a| a.text.as_deref()),
            Wanted::Escape => None,
        };
        let view = q.view.as_ref();
        let ready = view.is_some_and(|view| match typing.next {
            Next::Question => view.untouched(at, of),
            Next::Marked => view.takes_words(at),
            Next::Words => view.holds(at, words.unwrap_or_default()),
            Next::Told => false,
        });
        let call = q.call.clone();
        if !ready {
            // The last key took the question from the screen.
            let taken = typing.next == Next::Told && view.is_none();
            let touched = !typing.begun && view.is_some();
            if taken && waited >= TOLD {
                let unknown = q.applied(ApplyOutcome::Unknown);
                q.state = State::Alone;
                self.typing = None;
                return (None, vec![unknown]);
            }
            let refused = !taken && (touched || waited >= SHOWN);
            let events = refused.then(|| self.refuse(&call, now_ms));
            return (None, events.unwrap_or_default());
        }
        let after = |at: usize| {
            if at + 1 == of {
                Next::Told
            } else {
                Next::Question
            }
        };
        let (keys, next) = match (&typing.wanted, typing.next) {
            (Wanted::Escape, _) if view.is_some_and(View::stops) => (ESCAPE.to_vec(), Next::Told),
            (Wanted::Escape, _) => return (None, self.refuse(&call, now_ms)),
            (Wanted::Answers(_), Next::Marked) => {
                // Nothing in them ends the paste.
                let typed = |c: &char| !c.is_control() || matches!(c, '\n' | '\t');
                let words: String = words.unwrap_or_default().chars().filter(typed).collect();
                (
                    format!("\x1b[200~{words}\x1b[201~").into_bytes(),
                    Next::Words,
                )
            }
            (Wanted::Answers(_), Next::Words) => (b"\r".to_vec(), after(at)),
            (Wanted::Answers(_), _) if words.is_some() => (UP.to_vec(), Next::Marked),
            (Wanted::Answers(answers), _) => {
                let option = answers[at].options.first().copied().unwrap_or_default();
                (vec![b'1' + option as u8], after(at))
            }
        };
        if next == Next::Question {
            typing.at += 1;
        }
        typing.next = next;
        typing.since = now;
        typing.begun = true;
        (Some(keys), Vec::new())
    }
}

#[cfg(test)]
#[path = "worker_codex_asks_tests.rs"]
mod tests;
