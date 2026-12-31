//! The question that stops Codex (`request_user_input`): what its hooks say of
//! it, and what of it stands on the screen (codex-cli 0.180.0, captured; the
//! pages of a long question from its source).
//!
//! No hook answers it, so the worker types the answer
//! (`runtime::worker_codex_asks`). [`look`] is what it types by: it says nothing
//! of a screen that isn't clearly this question.

use atem_client::session::questions::{Question, QuestionAnswer};
use serde_json::Value;

use super::async_questions::AsyncQuestion;
use crate::chat::approvals::{ASK, asked};

/// Codex's arguments that let it ask outside Plan mode too (0.180). It counts
/// the switch among the features that aren't finished, and would say so at every
/// start: the second one turns that line off.
pub const MAY_ASK: [&str; 4] = [
    "-c",
    "features.default_mode_request_user_input=true",
    "-c",
    "suppress_unstable_features_warning=true",
];

/// The tool's name in Codex's hooks, and on the card.
pub const TOOL: &str = "request_user_input";
/// The option Codex adds to every question's own.
const OTHER: &str = "None of the above";
/// What stands before the person's own words in an answer.
const NOTE: &str = "user_note: ";
/// A paste of more characters stands in the notes as a placeholder.
const LONG_PASTE: usize = 1000;

/// What the adapter read of Codex's questions, its plans and what answers them.
#[derive(Debug, Clone, PartialEq)]
pub enum Sign {
    /// Codex calls the tool. It isn't on the screen yet.
    Asked {
        call: String,
        turn: Option<String>,
        input: Value,
        at_ms: i64,
    },
    /// The call ended with this answer.
    Got { call: String, response: Value },
    /// A turn began.
    Turn { plan_mode: bool },
    /// The turn ended (`None`: whichever ran).
    TurnOver {
        turn: Option<String>,
        interrupted: bool,
    },
    /// The plan of a turn that is about to end; its menu comes after the turn
    /// (`super::plan`).
    Plan {
        id: String,
        turn: String,
        text: String,
        at_ms: i64,
    },
    /// A prompt or a message went in, as Codex got it.
    Prompt { text: String },
    /// Codex asks and works on (`super::async_questions`).
    Later {
        questions: Vec<AsyncQuestion>,
        at_ms: i64,
    },
    /// Codex is in another conversation.
    Another,
}

/// A call of the tool.
#[derive(Debug, Clone, PartialEq)]
pub struct Ask {
    /// As the card shows them.
    pub card: Vec<Question>,
    asked: Vec<Asked>,
}

/// A question in Codex's own words.
#[derive(Debug, Clone, PartialEq)]
struct Asked {
    id: String,
    question: String,
    labels: Vec<String>,
}

/// What Codex was told when the question ended.
#[derive(Debug, Clone, PartialEq)]
pub enum Got {
    /// An answer for each question, maybe an empty one.
    Answers(Vec<QuestionAnswer>),
    /// Nothing at all: Codex went on by itself, as it does outside Plan mode.
    Nobody,
}

impl Ask {
    /// The call with this `tool_input`. `None`: no card can show it.
    pub fn read(input: &Value) -> Option<Ask> {
        let (card, _) = asked(ASK, input)?;
        let text = |v: &Value, field: &str| Some(v.get(field)?.as_str()?.to_string());
        let questions = input.get("questions")?.as_array()?;
        let asked: Vec<Asked> = questions
            .iter()
            .map(|q| {
                let options = q.get("options")?.as_array()?;
                Some(Asked {
                    id: text(q, "id")?,
                    question: text(q, "question")?,
                    labels: options
                        .iter()
                        .map(|o| text(o, "label"))
                        .collect::<Option<_>>()?,
                })
            })
            .collect::<Option<_>>()?;
        // An answer comes back under its question's id.
        let twice = (1..asked.len()).any(|n| asked[..n].iter().any(|a| a.id == asked[n].id));
        (!twice).then_some(Ask { card: card?, asked })
    }

    /// The answer to the call, from its `tool_response`: `{answers: {<id>:
    /// {answers: [<label>, "user_note: <own words>"]}}}`, as JSON text.
    pub fn got(&self, response: &Value) -> Option<Got> {
        let read: Value = match response {
            Value::String(text) => serde_json::from_str(text).ok()?,
            other => other.clone(),
        };
        let answers = read.get("answers")?.as_object()?;
        if answers.is_empty() {
            return Some(Got::Nobody);
        }
        let answer = |asked: &Asked| {
            let given = answers.get(&asked.id).and_then(|a| a.get("answers"));
            let given = given.and_then(Value::as_array).into_iter().flatten();
            let mut answer = QuestionAnswer {
                options: Vec::new(),
                text: None,
            };
            let mut other = false;
            for given in given.filter_map(Value::as_str) {
                if let Some(at) = asked.labels.iter().position(|l| l == given) {
                    answer.options.push(at as u32);
                    other = given == OTHER;
                } else if let Some(words) = given.strip_prefix(NOTE) {
                    answer.text = Some(words.to_string());
                }
            }
            // An option called like Codex's own: words come with that one.
            if other && answer.text.is_some() {
                answer.options.clear();
            }
            answer
        };
        Some(Got::Answers(self.asked.iter().map(answer).collect()))
    }

    pub fn count(&self) -> usize {
        self.asked.len()
    }
}

/// Whether two answers to a question say the same. Codex trims the words.
pub fn same(a: &QuestionAnswer, b: &QuestionAnswer) -> bool {
    let words = |a: &QuestionAnswer| a.text.as_deref().map(plain).unwrap_or_default();
    a.options == b.options && words(a) == words(b)
}

/// Codex's question on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct View {
    /// Which one of the call's, from 0.
    pub question: usize,
    /// How many of them have no answer. `None`: it doesn't say.
    unanswered: Option<usize>,
    /// The marked option, from 0, and whether it is the one Codex added.
    marked: Option<(usize, bool)>,
    /// What stands in the notes field, without its blanks.
    notes: Option<String>,
    /// Enter gives the answer, Escape stops the turn: the person's own keys may
    /// be others.
    enter: bool,
    escape: bool,
    /// Tab empties the notes and leaves them.
    clears: bool,
}

/// What a key changes in a view: the question, the marked option, and whether the
/// notes are there.
pub type Place = (usize, Option<usize>, bool);

impl View {
    pub fn place(&self) -> Place {
        let marked = self.marked.map(|(at, _)| at);
        (self.question, marked, self.notes.is_some())
    }

    /// The notes stand there, and Tab takes them away.
    pub fn clears(&self) -> bool {
        self.clears && self.notes.is_some()
    }

    /// The question `at` of `of` as Codex first shows it, those before it
    /// answered. Else somebody at the terminal was there.
    pub fn untouched(&self, at: usize, of: usize) -> bool {
        self.question == at
            && self.unanswered.is_none_or(|n| n == of - at)
            && self.marked == Some((0, false))
            && self.notes.is_none()
    }

    /// The option for own words is marked, nothing written yet.
    pub fn takes_words(&self, at: usize) -> bool {
        self.question == at && self.marked.is_some_and(|(_, own)| own) && self.notes.is_none()
    }

    /// `words` stand in the notes, and an Enter gives them as the answer. Of
    /// more lines than fit the last ones show, of a long paste its placeholder.
    pub fn holds(&self, at: usize, words: &str) -> bool {
        const PART: usize = 20;
        let Some(shown) = self.notes.as_deref().filter(|_| self.enter) else {
            return false;
        };
        let count = words.chars().count();
        let from_a_line = || {
            let mut lines = words.match_indices('\n');
            lines.any(|(at, _)| drawn(&words[at + 1..]) == shown)
        };
        let part = || shown.chars().count() >= PART && drawn(words).ends_with(shown);
        self.question == at
            && self.marked.is_some_and(|(_, own)| own)
            && if count > LONG_PASTE {
                shown == format!("[PastedContent{count}chars]")
            } else {
                shown == drawn(words) || !shown.is_empty() && (part() || from_a_line())
            }
    }

    /// Escape stops the turn.
    pub fn stops(&self) -> bool {
        self.escape && self.notes.is_none()
    }
}

/// `text` without blanks and what no screen shows: lines break anywhere.
pub fn plain(text: &str) -> String {
    let unseen = |c: char| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2060}' | '\u{feff}' | '\u{fe00}'..='\u{fe0f}')
    };
    text.chars().filter(|c| !unseen(*c)).collect()
}

/// No screen shows anything of `text`.
pub fn is_blank(text: &str) -> bool {
    plain(text).is_empty()
}

/// `text` as far as the screen can be trusted with it: of emoji beside each other
/// the first one. Codex draws a joined emoji (a skin tone, a profession) as one
/// character two columns wide; the terminal's model has its parts side by side,
/// and what Codex draws next covers all but the first.
fn drawn(text: &str) -> String {
    let is_emoji = |c| matches!(c, '\u{2190}'..='\u{2bff}' | '\u{1f000}'..='\u{1faff}');
    let is_tag = |c| matches!(c, '\u{e0000}'..='\u{e007f}');
    let mut behind_one = false;
    let mut shown = plain(text);
    shown.retain(|c| {
        let covered = is_tag(c) || behind_one && is_emoji(c);
        behind_one = covered || is_emoji(c);
        !covered
    });
    shown
}

/// The question's first line: `Question 1/2 (2 unanswered)`.
struct Header {
    question: usize,
    of: usize,
    unanswered: Option<usize>,
    /// It is longer than its place: one page of it shows.
    paged: bool,
}

fn header(line: &str) -> Option<Header> {
    let line = line.strip_prefix("  ")?.trim_end();
    let parts: Vec<&str> = line.split(" · ").collect();
    let paged = parts.iter().any(|p| p.starts_with("page "));
    // On a narrow screen the pages come first: `page 1/3 · Q1/2`.
    let short = parts.get(1).and_then(|p| p.strip_prefix('Q'));
    let (number, unanswered) = match (parts[0].strip_prefix("Question "), short) {
        (Some(rest), _) => match rest.split_once(" (") {
            Some((number, open)) => {
                let open = open.strip_suffix(" unanswered)")?;
                (number, Some(open.parse().ok()?))
            }
            None => (rest, Some(0)),
        },
        (None, Some(number)) if paged => (number, None),
        _ => return None,
    };
    let (question, of) = number.split_once('/')?;
    let (question, of): (usize, usize) = (question.parse().ok()?, of.parse().ok()?);
    (1..=of).contains(&question).then_some(Header {
        question: question - 1,
        of,
        unanswered,
        paged,
    })
}

/// A part of the last lines, which name the keys.
fn is_tip(part: &str) -> bool {
    const TIPS: [&str; 8] = [
        " to add notes",
        " to clear notes",
        " to submit answer",
        " to submit all",
        " to navigate questions",
        " change question",
        " to interrupt",
        " to page",
    ];
    TIPS.iter().any(|tip| part.ends_with(tip)) || hidden_of(part).is_some()
}

/// `option 4/5`: some options don't fit on the screen; of how many.
fn hidden_of(part: &str) -> Option<usize> {
    let (_, of) = part.strip_prefix("option ")?.split_once('/')?;
    of.parse().ok()
}

/// The lines under the question that name the keys: the last ones of the screen.
fn tips(lines: &[&str]) -> usize {
    let is_tips = |l: &&str| l.split(" | ").all(|part| is_tip(part.trim()));
    lines.len() - lines.iter().rev().take_while(|l| is_tips(l)).count()
}

/// An option's row, `  › 2. Coffee`: marked, its number, what follows.
fn row(line: &str) -> Option<(bool, usize, &str)> {
    let line = line.strip_prefix("  ")?;
    let (marked, line) = match line.strip_prefix('›') {
        Some(line) => (true, line),
        None => (false, line.strip_prefix(' ')?),
    };
    let (number, rest) = line.strip_prefix(' ')?.split_once(". ")?;
    let digits = !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit());
    Some((marked, number.parse().ok().filter(|_| digits)?, rest))
}

/// Codex's question view stands on `screen`, whichever question it is.
pub fn on_screen(screen: &str) -> bool {
    let lines: Vec<&str> = screen.trim_end().lines().collect();
    tips(&lines) < lines.len() && lines.iter().any(|l| header(l).is_some())
}

/// The question of `ask` on `screen`. `None`: none of its is there, or
/// something this doesn't know.
pub fn look(screen: &str, ask: &Ask) -> Option<View> {
    let lines: Vec<&str> = screen.trim_end().lines().collect();
    let end = tips(&lines);
    let keys: Vec<&str> = lines[end..].iter().flat_map(|l| l.split(" | ")).collect();
    if keys.is_empty() {
        return None;
    }
    // The conversation above and the question itself may hold such a line.
    let headers = (0..end).rev().filter_map(|n| Some((n, header(lines[n])?)));
    let mut views = headers
        .filter(|(_, header)| header.of == ask.count())
        .filter_map(|(n, header)| view(&lines[n + 1..end], &keys, header, ask));
    let mut view = views.next()?;
    if views.any(|other| other.question != view.question) {
        // It may be either: no key goes in.
        view.marked = None;
    }
    Some(view)
}

fn view(lines: &[&str], keys: &[&str], header: Header, ask: &Ask) -> Option<View> {
    let asked = &ask.asked[header.question];
    let expected = drawn(&asked.question);
    let mut rest = lines.iter().peekable();
    let mut text = String::new();
    while header.paged || drawn(&text) != expected {
        if header.paged && rest.peek().is_none_or(|l| row(l).is_some()) {
            break;
        }
        text.push_str(rest.next()?);
        if !header.paged && !expected.starts_with(&drawn(&text)) {
            return None;
        }
    }
    let shown = drawn(&text);
    if shown.is_empty() || !expected.contains(&shown) {
        return None;
    }

    let mut rest = rest.skip_while(|l| l.trim().is_empty()).peekable();
    let of = asked.labels.len() + 1;
    let mut numbers: Vec<usize> = Vec::new();
    let mut marked = None;
    while let Some(line) = rest.peek() {
        if let Some((mark, number, text)) = row(line) {
            let label = match number.checked_sub(1)? {
                n if n + 1 == of => OTHER,
                n => asked.labels.get(n)?,
            };
            // The words of a row may break after the first one.
            let head: String = label.split_whitespace().next()?.chars().take(8).collect();
            let follows = numbers.last().is_none_or(|last| last + 1 == number);
            if !follows || !drawn(text).starts_with(&drawn(&head)) {
                return None;
            }
            numbers.push(number);
            if mark {
                marked = Some((number - 1, number == of));
            }
        } else if numbers.is_empty() || !line.starts_with("       ") {
            break;
        }
        rest.next();
    }
    let key = |tip: &str| keys.iter().any(|k| k.trim() == tip);
    let hidden = keys.iter().find_map(|k| hidden_of(k.trim()));
    let whole = numbers.first() == Some(&1) && numbers.last() == Some(&of);
    if numbers.is_empty() || !hidden.map_or(whole, |n| n == of) {
        return None;
    }

    let below: Vec<&str> = rest
        .map(|l| l.trim())
        .filter(|l| !l.trim_matches('─').is_empty())
        .collect();
    let notes = if keys.iter().any(|k| k.trim().ends_with(" to clear notes")) {
        let (first, more) = below.split_first()?;
        let words = first.strip_prefix('›')?;
        Some(drawn(&[&[words], more].concat().concat()))
    } else if below.is_empty() {
        None
    } else {
        return None;
    };
    Some(View {
        question: header.question,
        unanswered: header.unanswered,
        marked,
        notes,
        enter: key("enter to submit answer") || key("enter to submit all"),
        escape: key("esc to interrupt"),
        clears: key("tab or esc to clear notes"),
    })
}

#[cfg(test)]
#[path = "questions_tests.rs"]
mod tests;
