//! Codex's questions that stop it, and its "Implement this plan?", on the cards
//! of the apps (session-v1 §6a "Questions and plans").
//!
//! No hook of Codex's answers them. So the worker types the answer into Codex's
//! own view, and looks at the screen before each key
//! (`chat::codex::{questions,plan}`): what is to be answered must stand there as
//! the key before left it. If it doesn't within `SHOWN`, or somebody types at the
//! terminal, nothing more is typed: the answer is refused (`Busy`) and the
//! question gets a new card. What was typed of it is still there, or Codex may
//! take it yet: no other answer goes in until that is settled ([`Left`]).
//!
//! Which call a question belongs to is known from Codex's hook before it is on
//! the screen; what Codex was told, from the hook after it. The card goes by
//! those, and closes with what Codex got, whoever answered. A plan is known from
//! Codex's record, and what became of it from the next prompt.
//!
//! A card is out from when its question is on the screen, and one key then keeps
//! Codex waiting for the answer ([`F12`]). The worker keeps the card while the
//! runtime restarts (`again`).
//!
//! No clock and no PTY here: the worker gives the time and presses the keys.

use std::time::{Duration, Instant};

use super::worker_approvals::{BOX_BACK, Event};
use super::worker_codex_async::AsyncAsks;
use super::worker_protocol::{ApplyOutcome, InTheWay};
use crate::chat::approvals::{ASK, PLAN, asked, shown_answers, summary};
use crate::chat::codex::plan::{self, Menu, menu};
use crate::chat::codex::questions::{
    Ask, Got, Place, Sign, TOOL, View, is_blank, look, plain, same,
};
use crate::pty_session::paste_bytes;
use crate::session_protocol::host::ApprovalInfo;
use crate::session_protocol::wire::{ApprovalCloseReason, ApprovalDecision};
use atem_client::session::questions::QuestionAnswer;

/// How long the screen may take to show what a key did. No key is sent twice.
pub(super) const SHOWN: Duration = Duration::from_secs(2);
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
const DOWN: &[u8] = b"\x1b[B";
const TAB: &[u8] = b"\t";
/// Does nothing in Codex's view of a question, whatever the person did there, but
/// ends its countdown as any key does.
const F12: &[u8] = b"\x1b[24~";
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

/// What Codex asks.
enum What {
    /// `request_user_input`.
    Question(Ask),
    /// "Implement this plan?"
    Plan,
}

/// How it stands on the screen.
enum Shown {
    Question(View),
    Plan(Menu),
}

struct Question {
    request_id: String,
    /// The call's id, or the plan's.
    call: String,
    turn: Option<String>,
    what: What,
    info: ApprovalInfo,
    at_ms: i64,
    came: Instant,
    state: State,
    view: Option<Shown>,
    /// What is in the way of an answer, as the apps know it; and since when it is
    /// otherwise.
    busy: Option<InTheWay>,
    otherwise: Option<Instant>,
    left: Option<Left>,
    /// Codex may go on without an answer: Atem pressed no key yet to keep it.
    counts_down: bool,
    /// Since when the input box stands in its place.
    box_since: Option<Instant>,
}

/// What a refused answer left on the screen. Gone when the question is as Codex
/// first shows it, or something changed there and a person goes on.
struct Left {
    /// What stood there at its last key, until something else does: Codex may
    /// take that key yet.
    before: Option<Place>,
    /// The next key that takes it out again.
    undo: Option<Undo>,
    /// A person pressed a key since: the rest is theirs.
    person: bool,
}

enum Undo {
    /// The words in the notes.
    Words,
    /// The option for own words, marked.
    Mark,
}

/// What the person answered.
enum Wanted {
    Answers(Vec<QuestionAnswer>),
    /// The plan is to be implemented.
    Yes,
    Escape,
    /// No to the plan, and this message goes in next.
    Message(String),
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
    /// The input box, empty.
    Box,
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
    /// What stood there at the last key. `None`: no key was pressed, or it was no
    /// question's.
    before: Option<Place>,
}

#[derive(Default)]
pub struct Asks {
    questions: Vec<Question>,
    typing: Option<Typing>,
    /// When a key of the person's went to the terminal.
    persons_key: Option<Instant>,
    /// The turn is one of Plan mode: Codex waits by itself.
    plan_mode: bool,
    /// Those Codex doesn't wait for.
    later: AsyncAsks,
}

pub(super) fn new_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

impl What {
    fn look(&self, screen: &str) -> Option<Shown> {
        match self {
            What::Question(ask) => look(screen, ask).map(Shown::Question),
            What::Plan => menu(screen).map(Shown::Plan),
        }
    }

    /// How many answers it takes.
    fn count(&self) -> usize {
        match self {
            What::Question(ask) => ask.count(),
            What::Plan => 1,
        }
    }
}

impl Shown {
    /// The question `at` of `of`, as Codex first shows it.
    fn untouched(&self, at: usize, of: usize) -> bool {
        match self {
            Shown::Question(view) => view.untouched(at, of),
            Shown::Plan(menu) => menu.untouched(),
        }
    }

    /// Escape is a no.
    fn stops(&self) -> bool {
        match self {
            Shown::Question(view) => view.stops(),
            Shown::Plan(menu) => menu.stops(),
        }
    }

    fn place(&self) -> Place {
        match self {
            Shown::Question(view) => view.place(),
            Shown::Plan(menu) => menu.place(),
        }
    }

    fn view(&self) -> Option<&View> {
        match self {
            Shown::Question(view) => Some(view),
            Shown::Plan(_) => None,
        }
    }
}

impl Question {
    /// `None`: a card can't show it.
    fn new(sign: Sign, now: Instant) -> Option<Question> {
        let (call, turn, at_ms, what, tool, summary, questions, plan) = match sign {
            Sign::Asked {
                call,
                turn,
                input,
                at_ms,
            } => {
                let ask = Ask::read(&input)?;
                let (summary, card) = (summary(ASK, &input), ask.card.clone());
                let what = What::Question(ask);
                (call, turn, at_ms, what, TOOL, summary, Some(card), None)
            }
            Sign::Plan {
                id,
                turn,
                text,
                at_ms,
            } => {
                let input = serde_json::json!({ "plan": text });
                let (_, plan) = asked(PLAN, &input)?;
                let summary = summary(PLAN, &input);
                let turn = Some(turn);
                (id, turn, at_ms, What::Plan, plan::TOOL, summary, None, plan)
            }
            _ => return None,
        };
        Some(Question {
            counts_down: matches!(what, What::Question(_)),
            request_id: new_id(),
            call,
            turn,
            what,
            info: ApprovalInfo {
                approval_id: Some(new_id()),
                tool: tool.into(),
                summary,
                always_rules: Vec::new(),
                questions,
                plan,
            },
            at_ms,
            came: now,
            state: State::Coming,
            view: None,
            busy: None,
            otherwise: None,
            left: None,
            box_since: None,
        })
    }

    fn is_plan(&self) -> bool {
        matches!(self.what, What::Plan)
    }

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

    /// Its card, and what is in the way of an answer.
    fn told(&self, now_ms: i64) -> Vec<Event> {
        let mut events = vec![Event::Request {
            request_id: self.request_id.clone(),
            waited_ms: (now_ms - self.at_ms).max(0) as u64,
            info: self.info.clone(),
        }];
        events.extend(self.busy.map(|_| self.told_busy()));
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
        view.is_some_and(|v| v.untouched(0, self.what.count()))
    }

    fn in_the_way(&self) -> Option<InTheWay> {
        match self.left {
            Some(_) => Some(InTheWay::Stuck),
            None => (!self.untouched()).then_some(InTheWay::Somebody),
        }
    }

    /// Whether what a refused answer left is still there.
    fn settle(&mut self) {
        let untouched = self.untouched();
        let place = self.view.as_ref().map(Shown::place);
        self.left.take_if(|left| {
            // Half a drawing says nothing.
            left.before
                .take_if(|before| place.is_some_and(|p| p != *before));
            left.before.is_none() && (left.person || untouched)
        });
    }

    /// The key that takes the next part of it out, once that part stands there.
    fn undo(&mut self) -> Option<&'static [u8]> {
        let view = self.view.as_ref().and_then(Shown::view)?;
        let left = self.left.as_mut().filter(|left| !left.person)?;
        match left.undo.as_ref()? {
            Undo::Words if view.clears() => {
                left.undo = Some(Undo::Mark);
                Some(TAB)
            }
            // From the last option on to the first.
            Undo::Mark if view.takes_words(view.question) => {
                left.undo = None;
                Some(DOWN)
            }
            _ => None,
        }
    }

    /// The key that lets the question wait for its answer, once, when the card
    /// opens. `rests`: nobody types, so it doesn't go into the middle of a paste.
    fn stays(&mut self, rests: bool) -> Option<&'static [u8]> {
        let shown = self.state == State::Open && self.view.is_some();
        (shown && rests && std::mem::take(&mut self.counts_down)).then_some(F12)
    }

    /// Ended without the card's answer being the one.
    fn ends(&self, reason: ApprovalCloseReason) -> Option<Event> {
        let known = matches!(self.state, State::Open | State::Answered);
        known.then(|| self.closed(reason))
    }
}

impl Asks {
    pub fn sign(&mut self, sign: Sign, now: Instant, now_ms: i64) -> Vec<Event> {
        match sign {
            Sign::Asked { .. } | Sign::Plan { .. } => {
                let known = |new: &Question| self.questions.iter().any(|q| q.call == new.call);
                let Some(new) = Question::new(sign, now).filter(|new| !known(new)) else {
                    return Vec::new();
                };
                // Codex asks one at a time, and only about the turn's last plan: it
                // refused the call that isn't on the screen yet.
                let events = if new.is_plan() {
                    self.over(Question::is_plan, ApprovalCloseReason::AnsweredTerminal)
                } else {
                    let stays = |q: &Question| q.is_plan() || q.state != State::Coming;
                    self.questions.retain(stays);
                    Vec::new()
                };
                self.questions.push(new);
                events
            }
            Sign::Turn { plan_mode } => {
                self.plan_mode = plan_mode;
                Vec::new()
            }
            Sign::Got { call, response } => self.got(&call, &response),
            Sign::Prompt { text } => {
                let mut events = self.prompted(&text);
                events.extend(self.later.prompted(&text));
                events
            }
            Sign::Later { questions, at_ms } => self.later.asked(questions, at_ms, now_ms),
            Sign::TurnOver { turn, interrupted } => {
                // A plan's menu comes only now.
                for q in self.questions.iter_mut().filter(|q| q.is_plan()) {
                    q.came = now;
                }
                self.over(
                    |q| {
                        (interrupted || !q.is_plan())
                            && (q.turn.is_none() || turn.is_none() || q.turn == turn)
                    },
                    if interrupted {
                        ApprovalCloseReason::Interrupted
                    } else {
                        ApprovalCloseReason::AnsweredTerminal
                    },
                )
            }
            Sign::Another => {
                // "Yes, clear context and implement".
                let mut events =
                    self.over(Question::is_plan, ApprovalCloseReason::AnsweredTerminal);
                events.extend(self.ended());
                events
            }
        }
    }

    /// A prompt went in: Codex doesn't ask about its plan any more.
    fn prompted(&mut self, text: &str) -> Vec<Event> {
        let given = self.typing.as_ref().is_some_and(|t| match &t.wanted {
            Wanted::Yes => text == plan::YES,
            Wanted::Message(message) => plain(message) == plain(text),
            _ => false,
        });
        let mut events = Vec::new();
        self.questions.retain(|q| {
            if !q.is_plan() {
                return true;
            }
            let typed = self.typing.take_if(|t| t.call == q.call);
            events.extend(if given && typed.is_some_and(|t| t.next == Next::Told) {
                Some(q.applied(ApplyOutcome::Ok))
            } else {
                q.ends(ApprovalCloseReason::AnsweredTerminal)
            });
            false
        });
        events
    }

    /// The agent ended, or its conversation.
    pub fn ended(&mut self) -> Vec<Event> {
        let mut events = self.over(|_| true, ApprovalCloseReason::ProcessEnded);
        events.extend(self.later.ended());
        events
    }

    /// The person at the terminal says it was answered there. A question that
    /// is on the screen wasn't, and one Codex doesn't wait for isn't meant.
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
            let escaped =
                typed.is_some_and(|t| matches!(t.wanted, Wanted::Escape) && t.before.is_some());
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
        let got = match &q.what {
            What::Question(ask) => ask.got(response),
            What::Plan => None,
        };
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

    /// A question comes on this screen: read the hooks before `on_screen`. It may be
    /// a call they tell of and nobody read yet, that looks like one Codex refused.
    pub fn comes(&self, screen: &str) -> bool {
        let mut coming = self.questions.iter().filter(|q| q.state == State::Coming);
        coming.any(|q| !q.is_plan() && q.what.look(screen).is_some())
    }

    /// The terminal's screen changed. A question that comes on it gets its card, a
    /// plan with the next `step`s.
    pub fn on_screen(
        &mut self,
        screen: &str,
        input_box: bool,
        now: Instant,
        now_ms: i64,
    ) -> Vec<Event> {
        let mut events = Vec::new();
        for q in &mut self.questions {
            q.view = q.what.look(screen);
            q.settle();
            if input_box && q.view.is_none() {
                q.box_since.get_or_insert(now);
            } else {
                q.box_since = None;
            }
            if q.state == State::Coming && q.view.is_some() && !q.is_plan() {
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
        for q in &mut self.questions {
            if let Some(left) = &mut q.left {
                left.person = true;
            }
            q.settle();
        }
        match &self.typing {
            Some(typing) if typing.next != Next::Told => {
                let call = typing.call.clone();
                self.refuse(&call, InTheWay::Somebody, now_ms)
            }
            _ => Vec::new(),
        }
    }

    /// The app's answer to the card `request_id`. `None`: no question of Codex's.
    /// `draft`: somebody typed a text in the terminal and didn't send it.
    #[allow(clippy::too_many_arguments)]
    pub fn decide(
        &mut self,
        request_id: &str,
        decision: ApprovalDecision,
        message: Option<&str>,
        answers: Option<&[QuestionAnswer]>,
        draft: bool,
        now: Instant,
        now_ms: i64,
    ) -> Option<Vec<Event>> {
        let message = message.filter(|words| !is_blank(words));
        let later = self
            .later
            .decide(request_id, decision, message, answers, now);
        if later.is_some() {
            return later;
        }
        let q = (self.questions.iter_mut()).find(|q| q.request_id == request_id)?;
        if q.state != State::Open {
            return Some(vec![q.applied(ApplyOutcome::NotDelivered)]);
        }
        // Codex trims them too, and shows only the last lines.
        let typed = |text: &str| typeable(text).trim().to_string();
        let own = |text: &str| QuestionAnswer {
            options: Vec::new(),
            text: Some(typed(text)),
        };
        let given = |answer: &QuestionAnswer| QuestionAnswer {
            options: answer.options.clone(),
            text: answer.text.as_deref().map(typed),
        };
        let wanted = match (decision, message, answers) {
            (ApprovalDecision::AllowOnce, ..) if q.is_plan() => Wanted::Yes,
            (ApprovalDecision::Deny, Some(words), _) if q.is_plan() => {
                Wanted::Message(words.to_string())
            }
            (ApprovalDecision::Answer, _, Some(answers))
                if !q.is_plan() && answers.len() == q.what.count() =>
            {
                Wanted::Answers(answers.iter().map(given).collect())
            }
            // The words answer every question: Codex takes no answer without one.
            (ApprovalDecision::Deny, Some(words), _) => {
                Wanted::Answers(vec![own(words); q.what.count()])
            }
            (ApprovalDecision::Deny, None, _) => Wanted::Escape,
            _ => return Some(vec![q.applied(ApplyOutcome::NotDelivered)]),
        };
        let call = q.call.clone();
        let types = |at: Instant| now.duration_since(at) < PERSONS_KEY;
        let types =
            draft && matches!(wanted, Wanted::Message(_)) || self.persons_key.is_some_and(types);
        // Only the question on the screen is answered, one at a time.
        if self.typing.is_some() || types {
            return Some(self.refuse(&call, InTheWay::Somebody, now_ms));
        }
        // An Escape ends the question whatever is left of an answer, once Codex took
        // every key.
        let stops = q.view.as_ref().is_some_and(Shown::stops);
        let ends = matches!(wanted, Wanted::Escape) && stops;
        if (q.left.as_ref()).is_some_and(|left| left.before.is_some() || !ends) {
            return Some(self.refuse(&call, InTheWay::Stuck, now_ms));
        }
        q.state = State::Answered;
        self.typing = Some(Typing {
            call,
            wanted,
            at: 0,
            next: Next::Question,
            since: now,
            before: None,
        });
        Some(Vec::new())
    }

    /// The app's answer is refused, and the question gets a new card.
    fn refuse(&mut self, call: &str, why: InTheWay, now_ms: i64) -> Vec<Event> {
        let typed = self.typing.take_if(|t| t.call == call);
        let Some(at) = self.questions.iter().position(|q| q.call == call) else {
            return Vec::new();
        };
        let q = &mut self.questions[at];
        // The plan was refused, and its message can't go in.
        if q.view.is_none() && typed.as_ref().is_some_and(|t| t.next == Next::Box) {
            let outcome = q.applied(ApplyOutcome::NotDelivered);
            self.questions.remove(at);
            return vec![outcome];
        }
        if let Some(typed) = typed.filter(|t| t.before.is_some()) {
            let since = |at: Instant| at >= typed.since;
            q.left = Some(Left {
                before: typed.before,
                undo: match typed.next {
                    Next::Words => Some(Undo::Words),
                    Next::Marked => Some(Undo::Mark),
                    _ => None,
                },
                person: self.persons_key.is_some_and(since),
            });
            q.settle();
        }
        let mut events = vec![q.applied(ApplyOutcome::Busy(why))];
        q.request_id = new_id();
        q.info.approval_id = Some(new_id());
        q.state = State::Open;
        q.busy = q.in_the_way();
        q.otherwise = None;
        events.extend(q.told(now_ms));
        events
    }

    /// The host has no card for it (any more).
    pub fn release(&mut self, request_id: &str) -> Vec<Event> {
        if let Some(released) = self.later.release(request_id) {
            return vec![released];
        }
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
        let stop = open.flat_map(|q| q.told(now_ms));
        stop.chain(self.later.again(now_ms)).collect()
    }

    /// An answer is being typed: the worker looks more often.
    pub fn typing(&self) -> bool {
        self.typing.is_some() || self.later.typing()
    }

    /// No message may go in: a question stands on the screen, or comes.
    pub fn holds(&self, now: Instant) -> bool {
        self.questions.iter().any(|q| {
            q.view.is_some() || q.state == State::Coming && now.duration_since(q.came) < COMES
        })
    }

    /// The same, also while Codex reads ready: its plan's menu comes.
    pub fn holds_ready(&self, now: Instant) -> bool {
        let mut plans = self.questions.iter().filter(|q| q.is_plan());
        plans.any(|q| q.state == State::Coming && now.duration_since(q.came) < COMES)
    }

    /// Some time went by: the next key, and what to tell. `free`: a message can go
    /// in, the input box stands there empty.
    pub fn step(&mut self, free: bool, now: Instant, now_ms: i64) -> (Option<Vec<u8>>, Vec<Event>) {
        let mut events = Vec::new();
        // The apps hear of the turn's end before they get its plan's card.
        for q in self.questions.iter_mut().filter(|q| q.is_plan()) {
            let rests = now.duration_since(q.came) >= RESTS;
            if q.state == State::Coming && q.view.is_some() && rests {
                q.state = State::Open;
                events.extend(q.told(now_ms));
            }
        }
        let mut gone = None;
        for q in self.questions.iter_mut().filter(|q| q.state == State::Open) {
            let busy = q.in_the_way();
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
                gone = Some((q.call.clone(), q.is_plan()));
            }
        }
        if let Some((call, plan)) = gone {
            let reason = match plan {
                // A no: a yes would have been a prompt.
                true => ApprovalCloseReason::Interrupted,
                false => ApprovalCloseReason::AnsweredTerminal,
            };
            events.extend(self.over(|q| q.call == call, reason));
        }
        let (mut keys, more) = self.next_key(free, now, now_ms);
        events.extend(more);
        let rests = |at: Instant| now.duration_since(at) >= PERSONS_KEY;
        let rests = self.persons_key.is_none_or(rests);
        if keys.is_none() && self.typing.is_none() {
            let plan_mode = self.plan_mode;
            let mut questions = self.questions.iter_mut();
            let stays = |q: &mut Question| q.stays(rests).filter(|_| !plan_mode);
            let own = questions.find_map(|q| q.undo().or_else(|| stays(q)));
            keys = own.map(<[u8]>::to_vec);
        }
        // The person's last key may have opened a question in the terminal.
        let free = free && keys.is_none() && self.typing.is_none() && !self.holds(now) && rests;
        let (message, more) = self.later.step(free, now, now_ms);
        events.extend(more);
        (keys.or(message), events)
    }

    fn next_key(&mut self, free: bool, now: Instant, now_ms: i64) -> (Option<Vec<u8>>, Vec<Event>) {
        let Some(typing) = &mut self.typing else {
            return (None, Vec::new());
        };
        let Some(q) = self.questions.iter_mut().find(|q| q.call == typing.call) else {
            self.typing = None;
            return (None, Vec::new());
        };
        let waited = now.duration_since(typing.since);
        let (at, of) = (typing.at, q.what.count());
        let words = match &typing.wanted {
            Wanted::Answers(answers) => answers.get(at).and_then(|a| a.text.as_deref()),
            _ => None,
        };
        let shown = q.view.as_ref();
        let view = shown.and_then(Shown::view);
        let ready = match typing.next {
            // Only an Escape goes in then (`decide`).
            Next::Question if q.left.is_some() => shown.is_some_and(Shown::stops),
            Next::Question => shown.is_some_and(|shown| shown.untouched(at, of)),
            Next::Marked => view.is_some_and(|view| view.takes_words(at)),
            Next::Words => view.is_some_and(|view| view.holds(at, words.unwrap_or_default())),
            Next::Box => free && shown.is_none(),
            Next::Told => false,
        };
        let call = q.call.clone();
        if !ready {
            // The last key took the question from the screen.
            let taken = typing.next == Next::Told && shown.is_none();
            let touched = typing.before.is_none() && shown.is_some();
            // Nothing says a plan's no but the box in the menu's place.
            if taken && matches!(typing.wanted, Wanted::Escape) && q.is_plan() {
                if q.box_since.is_none() && waited < TOLD {
                    return (None, Vec::new());
                }
                let done = q.applied(ApplyOutcome::Ok);
                self.typing = None;
                self.questions.retain(|q| q.call != call);
                return (None, vec![done]);
            }
            if taken && waited >= TOLD {
                let unknown = q.applied(ApplyOutcome::Unknown);
                q.state = State::Alone;
                self.typing = None;
                return (None, vec![unknown]);
            }
            let refused = !taken && (touched || waited >= SHOWN);
            let why = match typing.before {
                Some(_) => InTheWay::Stuck,
                None => InTheWay::Somebody,
            };
            let events = refused.then(|| self.refuse(&call, why, now_ms));
            return (None, events.unwrap_or_default());
        }
        let after = |at: usize| {
            if at + 1 == of {
                Next::Told
            } else {
                Next::Question
            }
        };
        let mut events = Vec::new();
        let (keys, next) = match (&typing.wanted, typing.next) {
            (Wanted::Yes, _) => (b"1".to_vec(), Next::Told),
            (Wanted::Message(text), Next::Box) => {
                let text = typeable(text);
                events.push(Event::Typed {
                    request_id: q.request_id.clone(),
                    text: text.clone(),
                    at_ms: now_ms,
                });
                (paste_bytes(&text), Next::Told)
            }
            (Wanted::Escape | Wanted::Message(_), _) if !shown.is_some_and(Shown::stops) => {
                return (None, self.refuse(&call, InTheWay::Somebody, now_ms));
            }
            (Wanted::Escape, _) => (ESCAPE.to_vec(), Next::Told),
            (Wanted::Message(_), _) => (ESCAPE.to_vec(), Next::Box),
            (Wanted::Answers(_), Next::Marked) => {
                let words = words.unwrap_or_default();
                let paste = format!("\x1b[200~{words}\x1b[201~");
                (paste.into_bytes(), Next::Words)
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
        typing.before = shown.map(Shown::place).or(typing.before);
        (Some(keys), events)
    }
}

/// `text` for a paste: nothing in it ends that.
pub(super) fn typeable(text: &str) -> String {
    let typed = |c: &char| !c.is_control() || matches!(c, '\n' | '\t');
    text.chars().filter(typed).collect()
}

#[cfg(test)]
#[path = "worker_codex_asks_tests.rs"]
mod tests;
