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
//! The rule: a command never reaches the agent as a message, nor a message as a
//! command. So [`Typing`] sends the `!` alone, and the rest only once the box shows
//! shell mode: a long paste is folded, and a `!` in it turns nothing on. [`Run`]
//! tells the end that no record tells, and takes the text out of the box after the
//! app's Stop. [`Clear`] does that a key at a time, each for what the box shows,
//! and only while that is the command's; also for one that the agent didn't take.
//!
//! The text never leaves this module: not to the broker, not to a log. No clock
//! and no PTY here, as in `worker_command`.

use super::worker_aside::{self, Input};
use crate::session::Provider;
use std::time::{Duration, Instant};

/// What an Escape did to a command stands on the screen after this long; without
/// the text in the box after `GONE`.
const STOPPED: Duration = Duration::from_millis(300);
pub const GONE: Duration = Duration::from_secs(1);
/// An Escape after which the agent still works, this long later, ended nothing.
const FORGOTTEN: Duration = Duration::from_secs(2);
/// Nothing is said to run, and nothing was drawn for this long: it is over. Once
/// the agent recorded it, sooner: it doesn't answer then
/// (`respondToBashCommands`).
const STILL: Duration = Duration::from_secs(5);
const RECORDED: Duration = Duration::from_secs(2);
/// The `!` turns shell mode on within this long. An agent that draws nothing at
/// all hangs, and may still take what was typed for so long.
const SIGN: Duration = Duration::from_secs(3);
pub const HANGS: Duration = Duration::from_secs(10);
/// Clearing the box: how long a key may take to change it, and the whole of it.
/// Where nothing is but the command's, another key is tried sooner.
const KEY: Duration = Duration::from_secs(1);
const AGAIN: Duration = Duration::from_millis(150);
const CLEARING: Duration = Duration::from_secs(3);

const BACKSPACE: &[u8] = b"\x7f";

/// What the input box holds, for a `!` command.
#[derive(Clone, PartialEq, Eq)]
pub enum InBox {
    Empty,
    /// Shell mode, with this text, its blanks left out: only the `!` stands there
    /// when it is empty.
    Shell(String),
    /// A `!` that turned no shell mode on.
    Sign,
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
            Input::Text(text) if text == "!" => InBox::Sign,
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

/// Types a command: its `!`, and the rest with the Enter once the box shows shell
/// mode with nothing in it.
pub struct Typing {
    began: Instant,
    /// The box was empty: what stands there in shell mode is the command's.
    empty: bool,
    ended: bool,
    /// A key was pressed at the terminal since: the box is theirs.
    touched: bool,
}

impl Typing {
    pub fn new(empty: bool, now: Instant) -> Self {
        Self {
            began: now,
            empty,
            ended: false,
            touched: false,
        }
    }

    /// The rest doesn't go any more. `touched`: a key at the terminal is why.
    pub fn end(&mut self, touched: bool) {
        self.ended = true;
        self.touched |= touched;
    }

    /// Whether nothing is in the box but the command.
    pub fn is_ours(&self) -> bool {
        self.empty && !self.touched
    }

    /// Whether the rest goes now, or never does. `seen`: what the box holds;
    /// `free`: nothing else takes the keys; `drawn`: when the agent drew last.
    pub fn step(
        &mut self,
        seen: Option<&InBox>,
        free: bool,
        drawn: Option<Instant>,
        now: Instant,
    ) -> Option<bool> {
        let goes = free && !self.ended;
        // The `!` stands there alone, as a sign or not.
        let sign = matches!(seen, Some(InBox::Shell(text)) if text.is_empty());
        self.empty |= sign || seen == Some(&InBox::Sign);
        if sign {
            return Some(goes);
        }
        // Until it drew, the box may still show what was there before the `!`.
        let limit = match drawn.is_some_and(|at| at > self.began) {
            true if goes => SIGN,
            true => Duration::ZERO,
            false => HANGS,
        };
        (now.saturating_duration_since(self.began) >= limit).then_some(false)
    }
}

/// Takes a command's text out of the input box.
pub struct Clear {
    /// Only this text; `None`: nothing but the command's is there, whatever the
    /// agent made of it (folded, broken, with one more line).
    only: Option<String>,
    program: Provider,
    began: Instant,
    /// The last key, and what the box held then.
    pressed: Option<(Instant, &'static [u8], InBox)>,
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
    pub fn new(only: Option<String>, program: Provider, now: Instant) -> Self {
        Self {
            only,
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
        let over = |left| Some(Step::Over { left });
        let row = match self.program {
            // The cursor is after the text.
            Provider::Claude => &b"\x15"[..],
            Provider::Codex => super::worker_command::CLEAR_KEYS,
        };
        let all = self.only.is_none();
        if seen.is_none() {
            // A dialog over the box, say: that takes its time.
            self.began = now;
        }
        let key = match seen {
            // The agent may not have read the `!` yet: a Backspace comes after it,
            // and does nothing in an empty box.
            Some(InBox::Empty) if all && self.pressed.is_none() && !self.typed => Some(BACKSPACE),
            Some(InBox::Empty) => return over(self.typed),
            Some(InBox::Other) if all => return over(true),
            Some(InBox::Sign) if all => Some(BACKSPACE),
            Some(InBox::Shell(text)) if text.is_empty() => Some(BACKSPACE),
            Some(InBox::Shell(text)) if all || self.only.as_ref() == Some(text) => Some(row),
            // Another text, or half a frame.
            _ => None,
        };
        if self.typed || since(self.began) >= CLEARING {
            return over(true);
        }
        let (at, last, before) = match &self.pressed {
            Some((at, last, before)) => (*at, *last, Some(before)),
            None => (self.began, BACKSPACE, None),
        };
        let key = match key {
            Some(_) if before != seen => key,
            // What the last key did isn't drawn yet, or isn't seen: on an empty row
            // only a Backspace does anything, and then the row above can go.
            Some(key) if all && since(at) >= AGAIN => {
                Some(if last == row { BACKSPACE } else { key })
            }
            _ => None,
        };
        if let (Some(key), Some(seen)) = (key, seen) {
            self.pressed = Some((now, key, seen.clone()));
            return Some(Step::Press(key));
        }
        if !all && since(at) >= KEY {
            return over(true);
        }
        None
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

/// A `!` command from the chat that the agent runs, as far as its records don't tell
/// its end: Claude Code's until it is over, Codex's until it began.
pub struct Run {
    text: String,
    program: Provider,
    /// The agent says that it works, and it did since the command was typed.
    works: bool,
    worked: bool,
    drawn: Instant,
    escape: Option<Instant>,
    /// That was the app's Stop, and nobody typed since.
    app: bool,
    /// Something else went to the agent since the command: Claude Code puts what
    /// waits in its queue back into the box, too.
    others: bool,
    clear: Option<Clear>,
}

impl Run {
    /// `ours`: nothing else went to the agent since the command was typed.
    pub fn new(command: &str, program: Provider, ours: bool, now: Instant) -> Self {
        Self {
            text: bare(command),
            program,
            works: false,
            worked: false,
            drawn: now,
            escape: None,
            app: false,
            others: !ours,
            clear: None,
        }
    }

    /// The agent drew, and says that it works or not.
    pub fn on_screen(&mut self, works: bool, now: Instant) {
        self.works = works;
        self.worked |= works;
        self.drawn = now;
    }

    /// An Escape went to the agent; `app`: the app's Stop. Codex records what it
    /// did, and puts nothing back.
    pub fn escape(&mut self, app: bool, now: Instant) {
        if self.program == Provider::Claude {
            self.escape = Some(now);
            self.app = app;
        }
        if let Some(clear) = self.clear.as_mut().filter(|_| !app) {
            clear.typed();
        }
    }

    /// Somebody typed at the terminal: the box is theirs.
    pub fn typed(&mut self) {
        self.app = false;
        self.others = true;
        if let Some(clear) = &mut self.clear {
            clear.typed();
        }
    }

    /// A message went to the agent.
    pub fn message(&mut self) {
        self.others = true;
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
        let back = matches!(held, InBox::Shell(text) if !self.others || *text == self.text);
        let left = *held != InBox::Empty;
        if let Some(at) = self.escape
            && (self.worked || back)
        {
            if since(at) < if back { STOPPED } else { GONE } {
                return None;
            }
            if back && self.app {
                let only = self.others.then(|| self.text.clone());
                self.clear = Some(Clear::new(only, self.program, now));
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
