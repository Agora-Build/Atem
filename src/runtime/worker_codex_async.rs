//! The questions that don't stop Codex (`request_user_input_async`) on the cards
//! of the apps (session-v1 §6a "Questions and plans"): one card each.
//!
//! Codex works on, or is ready, while they are open, so they hold no message and
//! don't end with a turn, nor when the terminal shows them no more. The answer is
//! a message in Codex's own form (`chat::codex::async_questions`); it goes in like
//! one, when the input box stands there empty. If it doesn't within `SHOWN`, the
//! answer is refused (`Busy`) and the question gets a new card.
//!
//! The same message says that somebody answered at the terminal.

use std::time::Instant;

use super::worker_approvals::Event;
use super::worker_codex_asks::{SHOWN, new_id, typeable};
use super::worker_protocol::{ApplyOutcome, InTheWay};
use crate::chat::approvals::shown_answers;
use crate::chat::codex::async_questions::{AsyncQuestion, TOOL, replies, shown};
use crate::pty_session::paste_bytes;
use crate::session_protocol::host::ApprovalInfo;
use crate::session_protocol::wire::{ApprovalCloseReason, ApprovalDecision};
use atem_client::session::questions::QuestionAnswer;

/// How long a card stays open.
const OPEN_MS: i64 = 24 * 60 * 60 * 1000;
/// A session's cards of this kind at once. The host has room for 16 of any kind,
/// and Codex's permission requests need some.
const MOST: usize = 8;

struct Open {
    request_id: String,
    question: AsyncQuestion,
    info: ApprovalInfo,
    at_ms: i64,
    /// The message that goes in as soon as it can, and since when it waits.
    message: Option<(String, Instant)>,
}

#[derive(Default)]
pub struct AsyncAsks {
    questions: Vec<Open>,
}

impl Open {
    fn told(&self, now_ms: i64) -> Event {
        Event::Request {
            request_id: self.request_id.clone(),
            waited_ms: (now_ms - self.at_ms).max(0) as u64,
            info: self.info.clone(),
        }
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
}

impl AsyncAsks {
    /// Codex asked, at `at_ms` (0: its record doesn't say).
    pub fn asked(&mut self, asked: Vec<AsyncQuestion>, at_ms: i64, now_ms: i64) -> Vec<Event> {
        let mut events = Vec::new();
        for question in asked {
            let known = self.questions.iter().any(|q| q.question.id == question.id);
            if known || self.questions.len() >= MOST {
                continue;
            }
            let open = Open {
                request_id: new_id(),
                info: ApprovalInfo {
                    approval_id: Some(new_id()),
                    tool: TOOL.into(),
                    summary: question.summary.clone(),
                    always_rules: Vec::new(),
                    questions: Some(question.card.clone()),
                    plan: None,
                },
                question,
                at_ms: if at_ms > 0 { at_ms } else { now_ms },
                message: None,
            };
            events.push(open.told(now_ms));
            self.questions.push(open);
        }
        events
    }

    /// A message went in: what it answers is answered.
    pub fn prompted(&mut self, text: &str) -> Vec<Event> {
        let mut events = Vec::new();
        for reply in replies(text).into_iter().flatten() {
            let of = |q: &Open| q.question.id == reply.question_item_id;
            let Some(at) = self.questions.iter().position(of) else {
                continue;
            };
            let q = self.questions.remove(at);
            events.push(Event::Answers {
                request_id: q.request_id.clone(),
                answers: shown_answers(&[q.question.answer(&reply.answer)]),
            });
            events.push(q.closed(ApprovalCloseReason::AnsweredTerminal));
        }
        events
    }

    /// The agent ended, or its conversation.
    pub fn ended(&mut self) -> Vec<Event> {
        let questions = self.questions.drain(..);
        questions
            .map(|q| q.closed(ApprovalCloseReason::ProcessEnded))
            .collect()
    }

    /// The host has no card for it (any more).
    pub fn release(&mut self, request_id: &str) -> Option<Event> {
        let at = self.at(request_id)?;
        let q = self.questions.remove(at);
        Some(q.closed(ApprovalCloseReason::Released))
    }

    /// The cards a new broker opens again.
    pub fn again(&self, now_ms: i64) -> impl Iterator<Item = Event> {
        let open = self.questions.iter().filter(|q| q.message.is_none());
        open.map(move |q| q.told(now_ms))
    }

    fn at(&self, request_id: &str) -> Option<usize> {
        self.questions
            .iter()
            .position(|q| q.request_id == request_id)
    }

    /// The app's answer to the card `request_id`. `None`: no question of these.
    pub fn decide(
        &mut self,
        request_id: &str,
        decision: ApprovalDecision,
        message: Option<&str>,
        answers: Option<&[QuestionAnswer]>,
        now: Instant,
    ) -> Option<Vec<Event>> {
        let at = self.at(request_id)?;
        let q = &mut self.questions[at];
        let answer = match (decision, message, answers) {
            (ApprovalDecision::Answer, _, Some([answer])) => Some(answer.clone()),
            (ApprovalDecision::Deny, Some(words), _) => Some(QuestionAnswer {
                options: Vec::new(),
                text: Some(words.to_string()),
            }),
            _ => None,
        };
        let message = answer.and_then(|answer| q.question.message(&answer));
        if let Some(message) = message.filter(|_| q.message.is_none()) {
            q.message = Some((typeable(&message), now));
            return Some(Vec::new());
        }
        // Codex doesn't wait, so nobody tells it that there is no answer.
        let outcome = match (decision, &q.message) {
            (ApprovalDecision::Deny, None) => ApplyOutcome::Ok,
            _ => ApplyOutcome::NotDelivered,
        };
        let q = self.questions.remove(at);
        Some(vec![q.applied(outcome)])
    }

    /// An answer is to go in.
    pub fn typing(&self) -> bool {
        self.questions.iter().any(|q| q.message.is_some())
    }

    /// Some time went by: the next answer, and what to tell. `free`: a message can
    /// go in.
    pub fn step(&mut self, free: bool, now: Instant, now_ms: i64) -> (Option<Vec<u8>>, Vec<Event>) {
        let mut events = Vec::new();
        self.questions.retain(|q| {
            let over = q.message.is_none() && now_ms - q.at_ms >= OPEN_MS;
            events.extend(over.then(|| q.closed(ApprovalCloseReason::TimedOut)));
            !over
        });
        let next = self.questions.iter_mut().find(|q| q.message.is_some());
        if let Some(q) = next.filter(|_| free)
            && let Some((message, _)) = q.message.take()
        {
            events.push(Event::Typed {
                request_id: q.request_id.clone(),
                text: shown(message.clone()),
                at_ms: now_ms,
            });
            events.push(q.applied(ApplyOutcome::Ok));
            let answered = q.question.id.clone();
            self.questions.retain(|q| q.question.id != answered);
            return (Some(paste_bytes(&message)), events);
        }
        for q in &mut self.questions {
            let waited = |(_, since): &mut (String, Instant)| now.duration_since(*since) >= SHOWN;
            if q.message.take_if(waited).is_some() {
                events.push(q.applied(ApplyOutcome::Busy(InTheWay::Somebody)));
                q.request_id = new_id();
                q.info.approval_id = Some(new_id());
                events.push(q.told(now_ms));
            }
        }
        (None, events)
    }
}

#[cfg(test)]
#[path = "worker_codex_async_tests.rs"]
mod tests;
