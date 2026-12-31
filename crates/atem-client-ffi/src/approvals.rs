//! An approval's card as an app reads it, with Claude Code's questions or its
//! plan (session-v1 §6a), over `atem_client::session::questions` and `wire`.
//!
//! - `approval_request` arrives as a `ClientEvent::Session`; its `json` is
//!   read by [`approval_request_read`]. A card that breaks a rule never gets
//!   there: it fails `on_frame` `malformed` and closes the channel.
//! - Questions are answered with `ClientConnection::submit_approval`, the
//!   decision `Answer` and one [`QuestionAnswer`] for each, a plan with
//!   `AllowOnce`; `Deny` refuses either. [`question_answer_problem`] tells
//!   whether one answer can be sent, and `submit_approval` checks all of it.
//!
//! Vectors: `designs/protocol/fixtures/session/approvals-v1.json`.
use atem_client::session::questions as core;
use atem_client::session::wire::{self, Envelope, Op};
use serde_json::{Value, json};

use crate::error::{AtemError, Result};
use crate::items::session_data;

record! {
    /// A permission prompt of an agent's that waits for an answer.
    pub struct ApprovalRequest {
        pub approval_id: String,
        pub session_id: String,
        pub process_gen: String,
        pub tool: String,
        /// The command's first line, the file, the first question, or the
        /// plan's first line: one line.
        pub summary: String,
        /// The host's clock, in ms.
        pub created_at: u64,
        /// What `AllowAlways` offers; empty with questions and with a plan.
        pub always_rules: Vec<ApprovalRule>,
        /// 1 to 4. There are questions, a plan, or neither.
        pub questions: Option<Vec<ApprovalQuestion>>,
        /// Markdown.
        pub plan: Option<String>,
    }
}

record! {
    /// A rule that `AllowAlways` keeps, by its `rule_id`.
    pub struct ApprovalRule {
        pub rule_id: String,
        /// What it allows.
        pub label: String,
        /// Where it holds.
        pub scope: String,
    }
}

io_record! {
    /// A question of Claude's.
    pub struct ApprovalQuestion {
        /// Its topic in a word or two. May be empty.
        pub header: String,
        pub question: String,
        /// Any number of options may be chosen.
        pub multi_select: bool,
        /// 1 to 8.
        pub options: Vec<ApprovalOption>,
    }
}

io_record! {
    pub struct ApprovalOption {
        pub label: String,
        /// May be empty.
        pub description: String,
    }
}

io_record! {
    /// The answer to one question.
    pub struct QuestionAnswer {
        /// The numbers of the chosen options, from 0, rising.
        pub options: Vec<u32>,
        /// The person's own words, at most 2048 bytes of UTF-8; none when
        /// there are none.
        pub text: Option<String>,
    }
}

unit_enum! {
    /// What keeps an answer from being sent.
    pub enum QuestionAnswerProblem {
        /// An option's number that isn't there, or numbers that don't rise.
        UnknownOption,
        /// Neither an option nor a text.
        Nothing,
        TextEmpty,
        /// Over 2048 bytes of UTF-8.
        TextTooLong,
        /// A control character other than line feed and tab.
        TextCharacter,
        /// Without `multi_select` more than one option, or an option and a
        /// text.
        TooMany,
    }
}

impl From<core::Question> for ApprovalQuestion {
    fn from(q: core::Question) -> Self {
        let option = |o: core::QuestionOption| ApprovalOption {
            label: o.label,
            description: o.description,
        };
        ApprovalQuestion {
            header: q.header,
            question: q.question,
            multi_select: q.multi_select,
            options: q.options.into_iter().map(option).collect(),
        }
    }
}

impl From<ApprovalQuestion> for core::Question {
    fn from(q: ApprovalQuestion) -> Self {
        let option = |o: ApprovalOption| core::QuestionOption {
            label: o.label,
            description: o.description,
        };
        core::Question {
            header: q.header,
            question: q.question,
            multi_select: q.multi_select,
            options: q.options.into_iter().map(option).collect(),
        }
    }
}

fn answer_of(answer: QuestionAnswer) -> core::QuestionAnswer {
    core::QuestionAnswer {
        options: answer.options,
        text: answer.text,
    }
}

/// The `answers` of an approval's payload. One that no question could take is
/// refused as one that doesn't fit its card is.
pub(crate) fn answers_json(answers: Vec<QuestionAnswer>) -> Result<Value> {
    let answers: Vec<_> = answers.into_iter().map(answer_of).collect();
    let problem = (answers.iter()).find_map(core::QuestionAnswer::problem_anywhere);
    match problem {
        Some(problem) => Err(AtemError::request(problem.detail())),
        None => Ok(json!(answers)),
    }
}

/// Reads an `approval_request` from the `json` of a `ClientEvent::Session`.
///
/// A malformed one is `Invalid{malformed}`, its `detail` the reason; JSON that
/// isn't strict is `Invalid{not_strict_json}`.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn approval_request_read(message_json: String) -> Result<ApprovalRequest> {
    session_data(&message_json)?;
    let read =
        wire::decode(message_json.as_bytes()).map_err(|e| AtemError::malformed(&e.reason))?;
    let Envelope::Session(message) = read else {
        return Err(AtemError::malformed("not a session message"));
    };
    let Op::ApprovalRequest(card) = message.op else {
        return Err(AtemError::malformed("not an approval_request"));
    };
    let rule = |r: wire::AlwaysRule| ApprovalRule {
        rule_id: r.rule_id,
        label: r.label,
        scope: r.scope,
    };
    Ok(ApprovalRequest {
        approval_id: card.approval_id,
        session_id: card.session_id,
        process_gen: card.process_gen,
        tool: card.tool,
        summary: card.summary,
        created_at: card.created_at,
        always_rules: card.always_rules.into_iter().map(rule).collect(),
        questions: (card.questions).map(|qs| qs.into_iter().map(Into::into).collect()),
        plan: card.plan,
    })
}

/// Why `answer` can't be sent for `question`, the first that applies in the
/// order of [`QuestionAnswerProblem`]; none: it can.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn question_answer_problem(
    question: ApprovalQuestion,
    answer: QuestionAnswer,
) -> Option<QuestionAnswerProblem> {
    let problem = answer_of(answer).problem(&question.into())?;
    Some(match problem {
        core::AnswerProblem::UnknownOption => QuestionAnswerProblem::UnknownOption,
        core::AnswerProblem::Nothing => QuestionAnswerProblem::Nothing,
        core::AnswerProblem::TextEmpty => QuestionAnswerProblem::TextEmpty,
        core::AnswerProblem::TextTooLong => QuestionAnswerProblem::TextTooLong,
        core::AnswerProblem::TextCharacter => QuestionAnswerProblem::TextCharacter,
        core::AnswerProblem::TooMany => QuestionAnswerProblem::TooMany,
    })
}
