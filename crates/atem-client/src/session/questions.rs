//! Claude Code's questions and plans on an approval's card, and the answer to
//! questions (session-v1 §6a "Questions and plans"): the types, their bounds,
//! and the one check of an answer against its card, which the app's send call
//! and the host both use ([`ApprovalRequest::check`]).
//!
//! Vectors: `designs/protocol/fixtures/session/approvals-v1.json`.
use serde::{Deserialize, Serialize};

use super::wire::{ApprovalAnswer, ApprovalDecision, ApprovalRequest, check, present, text};

/// Questions of one card, and options of one question.
pub const MAX_QUESTIONS: usize = 4;
pub const MAX_OPTIONS: usize = 8;
pub const MAX_HEADER_BYTES: usize = 64;
pub const MAX_QUESTION_BYTES: usize = 2048;
pub const MAX_LABEL_BYTES: usize = 256;
pub const MAX_DESCRIPTION_BYTES: usize = 1024;
pub const MAX_PLAN_BYTES: usize = 32 * 1024;
/// The person's own words in an answer, for one question.
pub const MAX_ANSWER_TEXT_BYTES: usize = 2048;

/// A question of Claude's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Question {
    /// Its topic in a word or two, one line. May be empty.
    pub header: String,
    pub question: String,
    /// Any number of options may be chosen.
    pub multi_select: bool,
    pub options: Vec<QuestionOption>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuestionOption {
    pub label: String,
    /// May be empty.
    pub description: String,
}

/// The answer to one question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuestionAnswer {
    /// The numbers of the chosen options, from 0, rising.
    pub options: Vec<u32>,
    /// The person's own words.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub text: Option<String>,
}

/// Why an answer doesn't fit its question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AnswerProblem {
    /// An option's number that isn't there, or numbers that don't rise.
    UnknownOption,
    /// Neither an option nor a text.
    Nothing,
    TextEmpty,
    TextTooLong,
    /// A control character other than line feed and tab.
    TextCharacter,
    /// Without `multi_select` more than one option, or an option and a text.
    TooMany,
}

impl AnswerProblem {
    /// The reason a refusal gives.
    pub fn detail(self) -> &'static str {
        match self {
            AnswerProblem::UnknownOption => "no such option",
            AnswerProblem::Nothing => "a question has no answer",
            AnswerProblem::TextEmpty => "the text is empty",
            AnswerProblem::TextTooLong => "the text is over 2048 bytes",
            AnswerProblem::TextCharacter => "the text has a control character",
            AnswerProblem::TooMany => "one option or a text, not more",
        }
    }
}

impl QuestionAnswer {
    /// Why it can't be the answer to `question`, the first that applies in
    /// the order of [`AnswerProblem`]; none: it can.
    pub fn problem(&self, question: &Question) -> Option<AnswerProblem> {
        self.problem_among(question.options.len(), question.multi_select)
    }

    /// Why it can't be the answer to any question.
    pub fn problem_anywhere(&self) -> Option<AnswerProblem> {
        self.problem_among(MAX_OPTIONS, true)
    }

    fn problem_among(&self, options: usize, multi_select: bool) -> Option<AnswerProblem> {
        let rising = self.options.windows(2).all(|pair| pair[0] < pair[1]);
        let there = |last: &u32| usize::try_from(*last).is_ok_and(|last| last < options);
        if !rising || !self.options.last().is_none_or(there) {
            return Some(AnswerProblem::UnknownOption);
        }
        match &self.text {
            None if self.options.is_empty() => return Some(AnswerProblem::Nothing),
            Some(t) if t.is_empty() => return Some(AnswerProblem::TextEmpty),
            Some(t) if t.len() > MAX_ANSWER_TEXT_BYTES => return Some(AnswerProblem::TextTooLong),
            Some(t) if text(t, 1, MAX_ANSWER_TEXT_BYTES, &['\n', '\t'], "text").is_err() => {
                return Some(AnswerProblem::TextCharacter);
            }
            _ => {}
        }
        let parts = self.options.len() + usize::from(self.text.is_some());
        (!multi_select && parts > 1).then_some(AnswerProblem::TooMany)
    }
}

/// The bounds of a card's questions and plan, of which it has one at most.
pub fn validate(questions: Option<&[Question]>, plan: Option<&str>) -> Result<(), String> {
    check(questions.is_none() || plan.is_none(), "questions and plan")?;
    if let Some(plan) = plan {
        text(plan, 1, MAX_PLAN_BYTES, &['\n', '\t'], "plan")?;
    }
    let questions = match questions {
        None => return Ok(()),
        Some(questions) => questions,
    };
    check(
        (1..=MAX_QUESTIONS).contains(&questions.len()),
        "questions count",
    )?;
    questions.iter().try_for_each(|q| {
        text(&q.header, 0, MAX_HEADER_BYTES, &[], "header")?;
        text(&q.question, 1, MAX_QUESTION_BYTES, &['\n'], "question")?;
        check(
            (1..=MAX_OPTIONS).contains(&q.options.len()),
            "options count",
        )?;
        q.options.iter().try_for_each(|o| {
            text(&o.label, 1, MAX_LABEL_BYTES, &[], "label")?;
            text(
                &o.description,
                0,
                MAX_DESCRIPTION_BYTES,
                &['\n'],
                "description",
            )
        })
    })
}

impl ApprovalRequest {
    /// Whether `answer` fits what this card asks, else the refusal's reason:
    /// questions are answered (`answer`) or refused (`deny`), and nothing else
    /// takes answers. That a rule was offered isn't checked here.
    pub fn check(&self, answer: &ApprovalAnswer) -> Result<(), &'static str> {
        match (answer.decision, &self.questions) {
            (ApprovalDecision::AllowOnce, Some(_)) => Err("a question needs an answer"),
            (ApprovalDecision::Answer, None) => Err("this approval asks no question"),
            (ApprovalDecision::Answer, Some(questions)) => {
                let answers = answer.answers.as_deref().unwrap_or_default();
                if answers.len() != questions.len() {
                    return Err("one answer for each question");
                }
                let mut problems = answers.iter().zip(questions);
                match problems.find_map(|(answer, question)| answer.problem(question)) {
                    Some(problem) => Err(problem.detail()),
                    None => Ok(()),
                }
            }
            _ => Ok(()),
        }
    }
}
