//! Session v1 feature `session.model` and the signed-out session
//! (designs/agent-auth.md §4, §5): which models a session offers, when a
//! `model` submission is refused, the keys a switch types, and the exact
//! line by which Claude Code says it is signed out.

use crate::chat::adapter::{LogItem, Part};
use crate::session::Provider;
use std::time::Duration;

/// A `model` submission's detail for a name the session doesn't offer.
pub const NOT_OFFERED: &str = "model is not offered by this session";
/// A `model` submission's detail while a turn runs or an approval is open.
pub const BUSY: &str = "the agent is busy";
/// Claude Code's answer to a prompt while it is signed out (2.1.x, the
/// version the fake CLI pins).
pub const SIGNED_OUT_LINE: &str = "Not logged in · Please run /login";
/// How long after `/model <name>` its Enter follows, so the agent reads it
/// as a key of its own rather than part of the typed text.
pub const ENTER_AFTER: Duration = Duration::from_millis(200);

/// The models a session's controller may switch to: a `claude` session's
/// offered models when there are two or more. Codex offers none until its
/// `/model` takes a name.
pub fn switchable(provider: &str, offered: &[String]) -> Vec<String> {
    if provider == Provider::Claude.as_str() && offered.len() >= 2 {
        offered.to_vec()
    } else {
        Vec::new()
    }
}

/// What a switch to `model` types before its Enter.
pub fn keys(model: &str) -> String {
    format!("/model {model}")
}

/// Why a switch to `model` is refused before anything is typed, if it is:
/// a name `switchable` doesn't hold, or a `busy` agent.
pub fn refusal(switchable: &[String], model: &str, busy: bool) -> Option<&'static str> {
    if !switchable.iter().any(|m| m == model) {
        Some(NOT_OFFERED)
    } else if busy {
        Some(BUSY)
    } else {
        None
    }
}

/// Watches a `claude` session's output for [`SIGNED_OUT_LINE`]. The screen
/// counts only while armed by input, so a redraw of an old answer (a
/// resize) never flags the session again.
#[derive(Debug, Default)]
pub struct SignInWatch {
    on_screen: usize,
    armed: bool,
}

impl SignInWatch {
    /// Input reached the agent: what it prints next may be its answer.
    pub fn input(&mut self) {
        self.armed = true;
    }

    /// The screen's text after output: true when the line appeared anew
    /// since the last input.
    pub fn screen(&mut self, contents: &str) -> bool {
        let n = contents.matches(SIGNED_OUT_LINE).count();
        let seen = self.armed && n > self.on_screen;
        if seen {
            self.armed = false;
        }
        self.on_screen = n;
        seen
    }

    /// What a chat item of the agent's says: `Some(true)` for the line as
    /// its whole message, `Some(false)` for any other answer (text or a
    /// tool call), `None` for anything else.
    pub fn chat(item: &LogItem) -> Option<bool> {
        match item {
            LogItem::AssistantPart {
                part: Part::Text { markdown, .. },
                ..
            } => Some(markdown.trim() == SIGNED_OUT_LINE),
            LogItem::AssistantPart {
                part: Part::Tool { .. },
                ..
            } => Some(false),
            _ => None,
        }
    }
}

#[cfg(test)]
#[path = "session_model_tests.rs"]
mod tests;
