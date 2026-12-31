//! The question that doesn't stop Codex (`request_user_input_async`): its item in
//! the record, the message that answers it, and its look while somebody answers
//! it in the terminal. codex-cli 0.180.0: item and message captured, the look
//! from its source.

use atem_client::session::questions::{Question, QuestionAnswer};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::chat::approvals::{ASK, asked, summary};

/// The tool's name, and on the card.
pub const TOOL: &str = "request_user_input_async";
/// What the message with an answer begins and ends with.
const TAG: (&str, &str) = (
    "<send_user_message_question_reply>",
    "</send_user_message_question_reply>",
);
/// How much of the question that message repeats, in bytes.
const REPEATED: usize = 512;

/// One question of an item, with its choices.
#[derive(Debug, Clone, PartialEq)]
pub struct AsyncQuestion {
    /// What an answer names: `["request_user_input_async","<item>",<place>]`.
    pub id: String,
    question: String,
    labels: Vec<String>,
    /// As the card shows it.
    pub card: Vec<Question>,
    pub summary: String,
}

impl AsyncQuestion {
    /// The questions of an `AgentMessage` item a card can show: one without
    /// choices is a message like any other.
    pub fn read(item: &Value) -> Vec<AsyncQuestion> {
        if item.get("delivery").and_then(Value::as_str) != Some("async") {
            return Vec::new();
        }
        let questions = item.get("questions").and_then(Value::as_array);
        let one = |(at, q): (usize, &Value)| {
            let question = q.get("title")?.as_str()?;
            let labels: Vec<String> = (q.get("options")?.as_array()?.iter())
                .map(|label| Some(label.as_str()?.to_string()))
                .collect::<Option<_>>()?;
            let options: Vec<Value> = labels.iter().map(|l| json!({ "label": l })).collect();
            let input = json!({ "questions": [{ "question": question, "options": options }] });
            Some(AsyncQuestion {
                id: json!([TOOL, item.get("id")?.as_str()?, at]).to_string(),
                question: question.to_string(),
                labels,
                card: asked(ASK, &input)?.0?,
                summary: summary(ASK, &input),
            })
        };
        let questions = questions.into_iter().flatten().enumerate();
        questions.filter_map(one).collect()
    }

    /// The message that gives Codex this answer, in the form Codex writes it.
    /// Nothing in it can end the tag, and only the answer may name a tool (`$`)
    /// or a file (`@`), as in any message.
    pub fn message(&self, answer: &QuestionAnswer) -> Option<String> {
        let chosen = answer.options.first();
        let words = match (&answer.text, chosen) {
            (Some(words), _) => words,
            (None, Some(at)) => self.labels.get(*at as usize)?,
            (None, None) => return None,
        };
        let json = |text: &str| json!(text).to_string().replace('<', "\\u003c");
        let named = |text: &str| json(text).replace('$', "\\u0024").replace('@', "\\u0040");
        let question = &self.question[..self.question.floor_char_boundary(REPEATED)];
        let question = named(&question.replace(['\n', '\r'], " "));
        let (answer, id) = (json(words.trim()), named(&self.id));
        let (open, close) = TAG;
        Some(format!(
            "{open}\n[{{\"answer\": {answer}, \"question\": {question}, \"questionItemId\": {id}}}]\n{close}"
        ))
    }

    /// `words` as the card's answer.
    pub fn answer(&self, words: &str) -> QuestionAnswer {
        let chosen = self.labels.iter().position(|l| l.trim() == words.trim());
        QuestionAnswer {
            options: chosen.iter().map(|at| *at as u32).collect(),
            text: chosen.is_none().then(|| words.to_string()),
        }
    }
}

/// An answer in a message.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Reply {
    pub question_item_id: String,
    question: String,
    pub answer: String,
}

/// The answers a message holds, whoever wrote it. `None`: it is another message.
pub fn replies(text: &str) -> Option<Vec<Reply>> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Replies {
        Many(Vec<Reply>),
        One(Reply),
    }
    let text = text.trim();
    // What an editor beside Codex puts before a message.
    let text = match text.starts_with("# Context from my IDE setup:\n") {
        true => text.rsplit_once("\n## My request for Codex:\n")?.1.trim(),
        false => text,
    };
    let json = text.strip_prefix(TAG.0)?.strip_suffix(TAG.1)?;
    match serde_json::from_str(json).ok()? {
        Replies::Many(replies) => Some(replies).filter(|r| !r.is_empty()),
        Replies::One(reply) => Some(vec![reply]),
    }
}

/// A message as the chat shows it: an answer under its question, as Codex does.
pub fn shown(text: String) -> String {
    let Some(replies) = replies(&text) else {
        return text;
    };
    let shown = |r: &Reply| format!("> {}\n\n{}", r.question, r.answer);
    replies.iter().map(shown).collect::<Vec<_>>().join("\n\n")
}

/// Somebody has such a question open in the terminal: it stands in the place of
/// the input box and takes a message as its answer. Known by the line that names
/// its keys, or, where that has no room, by its heading with no box below.
pub fn open_on_screen(text: &str) -> bool {
    const HEADING: &str = "• Queued follow-up inputs";
    let lines: Vec<&str> = text.trim_end().lines().collect();
    let heading = lines.iter().rposition(|l| l.trim_end() == HEADING);
    let boxed = |l: &&str| l.starts_with(['›', '!']);
    names_its_keys(&lines) || heading.is_some_and(|at| !lines[at..].iter().any(boxed))
}

/// `enter submit   ⌃] skip   option 1/3   ⇧→ main prompt`, on one line or more.
fn names_its_keys(lines: &[&str]) -> bool {
    // Only its own; the others may stand elsewhere too.
    const OWN: [&str; 3] = [" skip", " main prompt", " prev question"];
    const OTHERS: [&str; 3] = [" submit", " next question", " queued messages"];
    let tip = |part: &str| {
        let ends = |tips: [&str; 3]| tips.iter().any(|tip| part.ends_with(tip));
        let own = ends(OWN);
        (own || ends(OTHERS) || part.starts_with("option ")).then_some(own)
    };
    let tips = |line: &&str| {
        let parts = line.trim().split("   ").map(tip);
        parts.collect::<Option<Vec<bool>>>()
    };
    let named = lines.iter().rev().map_while(tips);
    named.flatten().any(|own| own)
}

#[cfg(test)]
#[path = "async_questions_tests.rs"]
mod tests;
