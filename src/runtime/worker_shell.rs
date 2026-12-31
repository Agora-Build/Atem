//! A `!` command of the chat (session-v1 R9.19) as the worker follows it on the
//! screen (designs/agent-chat-host.md "A `!` command from the chat").
//!
//! - **Codex** records a command's begin and its end, also when it was stopped.
//! - **Claude Code** (2.1.358, captured) records one only once it is over, and
//!   one that an Escape ended not at all: its text is back in the input box then,
//!   in shell mode, where the next message would join it and run. While it runs
//!   the line under the box says `esc to interrupt`, and how long it has run is
//!   drawn again every second.
//!
//! So [`Run`] tells the end that no record tells, and takes the text out of the
//! box: after the app's Stop, and only while the box holds just that text and
//! nobody typed since. [`Clear`] does that a key at a time, each for what the box
//! shows; it is used too for a command that the agent didn't take.
//!
//! The text never leaves this module: not to the broker, not to a log. No clock
//! and no PTY here, as in `worker_command`.

use super::worker_aside::{self, Input};
use crate::session::Provider;
use std::time::{Duration, Instant};

/// What an Escape did to a command stands on the screen after this long; without
/// the text in the box after `GONE`.
const STOPPED: Duration = Duration::from_millis(300);
const GONE: Duration = Duration::from_secs(1);
/// An Escape after which the agent still works, this long later, ended nothing.
const FORGOTTEN: Duration = Duration::from_secs(2);
/// Nothing is said to run, and nothing was drawn for this long: it is over. Once
/// the agent recorded it, sooner: it doesn't answer then
/// (`respondToBashCommands`).
const STILL: Duration = Duration::from_secs(5);
const RECORDED: Duration = Duration::from_secs(2);
/// Clearing the box: how long a key may take to change it, and the whole of it.
const KEY: Duration = Duration::from_secs(1);
const CLEARING: Duration = Duration::from_secs(2);

const BACKSPACE: &[u8] = b"\x7f";

/// What the input box holds, for a `!` command.
#[derive(Clone, PartialEq, Eq)]
pub enum InBox {
    Empty,
    /// Shell mode, with this text, its blanks left out: only the `!` stands there
    /// when it is empty.
    Shell(String),
    Other,
}

/// What `program`'s input box holds, if it is on the screen.
pub fn in_box(screen: &vt100::Screen, program: Provider) -> Option<InBox> {
    let (_, cols) = screen.size();
    let rows: Vec<String> = screen.rows(0, cols).collect();
    let text = rows.join("\n");
    let lines = match program {
        Provider::Claude => crate::chat::claude::box_lines(&text),
        Provider::Codex => crate::chat::codex::box_lines(&text),
    }?;
    let shown: String = rows[lines].concat().split_whitespace().collect();
    Some(match shown.strip_prefix('!') {
        Some(text) => InBox::Shell(text.to_string()),
        None => match worker_aside::look(screen, program).input {
            Input::Text(_) => InBox::Other,
            Input::Empty | Input::Unclear => InBox::Empty,
        },
    })
}

/// The command without its `!` and its blanks, as the box is read.
pub fn bare(command: &str) -> String {
    let text = command.trim_start().strip_prefix('!').unwrap_or(command);
    text.split_whitespace().collect()
}

/// Takes a command's text out of the input box.
pub struct Clear {
    text: String,
    program: Provider,
    began: Instant,
    /// The last key, and what the box held then.
    pressed: Option<(Instant, InBox)>,
    /// Somebody typed at the terminal: the box is theirs.
    typed: bool,
}

/// What clearing the box needs now.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Press(&'static [u8]),
    /// It is over, and whether the box still holds a text.
    Over {
        left: bool,
    },
}

impl Clear {
    pub fn new(command: &str, program: Provider, now: Instant) -> Self {
        Self {
            text: bare(command),
            program,
            began: now,
            pressed: None,
            typed: false,
        }
    }

    pub fn typed(&mut self) {
        self.typed = true;
    }

    /// The next key, for what the box holds now.
    pub fn step(&mut self, seen: Option<&InBox>, now: Instant) -> Option<Step> {
        let since = |at: Instant| now.saturating_duration_since(at);
        let key = match seen {
            Some(InBox::Empty) => return Some(Step::Over { left: false }),
            Some(InBox::Shell(text)) if text.is_empty() => Some(BACKSPACE),
            Some(InBox::Shell(text)) if *text == self.text => Some(match self.program {
                // The cursor is after the text.
                Provider::Claude => &b"\x15"[..],
                Provider::Codex => super::worker_command::CLEAR_KEYS,
            }),
            // Another text, or half a frame.
            _ => None,
        };
        let (at, before) = match &self.pressed {
            Some((at, before)) => (*at, Some(before)),
            None => (self.began, None),
        };
        let late = self.typed || since(self.began) >= CLEARING;
        if let (Some(key), Some(seen), false) = (key, seen, late)
            && before != Some(seen)
        {
            self.pressed = Some((now, seen.clone()));
            return Some(Step::Press(key));
        }
        // What the last key did isn't drawn yet, or it does nothing.
        (late || since(at) >= KEY).then_some(Step::Over { left: true })
    }
}

/// What following a command that runs needs now.
#[derive(Debug, PartialEq, Eq)]
pub enum Do {
    Press(&'static [u8]),
    /// It is over, and nothing told so: whether it was stopped, and whether a text
    /// stands in the input box.
    Over {
        stopped: bool,
        left: bool,
    },
}

/// A `!` command from the chat that Claude Code runs.
pub struct Run {
    command: String,
    text: String,
    /// The agent says that it works, and it did since the command was typed.
    works: bool,
    worked: bool,
    drawn: Instant,
    escape: Option<Instant>,
    /// That was the app's Stop, and nobody typed since.
    app: bool,
    clear: Option<Clear>,
}

impl Run {
    pub fn new(command: &str, now: Instant) -> Self {
        Self {
            command: command.to_string(),
            text: bare(command),
            works: false,
            worked: false,
            drawn: now,
            escape: None,
            app: false,
            clear: None,
        }
    }

    /// The agent drew, and says that it works or not.
    pub fn on_screen(&mut self, works: bool, now: Instant) {
        self.works = works;
        self.worked |= works;
        self.drawn = now;
    }

    /// An Escape went to the agent; `app`: the app's Stop.
    pub fn escape(&mut self, app: bool, now: Instant) {
        self.escape = Some(now);
        self.app = app;
    }

    /// Somebody typed at the terminal: the box is theirs.
    pub fn typed(&mut self) {
        self.app = false;
        if let Some(clear) = &mut self.clear {
            clear.typed();
        }
    }

    /// Whether a message for the agent waits: the command's text may come back into
    /// the box, or is being taken out.
    pub fn holds_messages(&self) -> bool {
        self.escape.is_some() || self.clear.is_some()
    }

    /// The next step. `seen`: what the box holds; `recorded`: the agent wrote the
    /// command down, and answers.
    pub fn step(&mut self, seen: Option<InBox>, recorded: bool, now: Instant) -> Option<Do> {
        let since = |at: Instant| now.saturating_duration_since(at);
        if let Some(clear) = &mut self.clear {
            return clear.step(seen.as_ref(), now).map(|step| match step {
                Step::Press(key) => Do::Press(key),
                Step::Over { left } => Do::Over {
                    stopped: true,
                    left,
                },
            });
        }
        if self.works {
            self.escape.take_if(|at| since(*at) >= FORGOTTEN);
            return None;
        }
        // Else a dialog or a menu took its place, or a view of the conversation.
        let held = seen.as_ref()?;
        let back = matches!(held, InBox::Shell(text) if *text == self.text);
        let left = *held != InBox::Empty;
        if let Some(at) = self.escape
            && (self.worked || back)
        {
            if since(at) < if back { STOPPED } else { GONE } {
                return None;
            }
            if back && self.app {
                self.clear = Some(Clear::new(&self.command, Provider::Claude, now));
                return self.step(seen, recorded, now);
            }
            return Some(Do::Over {
                stopped: true,
                left,
            });
        }
        (since(self.drawn) >= if recorded { RECORDED } else { STILL }).then_some(Do::Over {
            stopped: !recorded,
            left,
        })
    }
}

#[cfg(test)]
#[path = "worker_shell_tests.rs"]
mod tests;
