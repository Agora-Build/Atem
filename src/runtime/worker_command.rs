//! Commands of the agent's own (`/`) typed from the chat, as the worker
//! follows them (designs/agent-chat-api.md §3.7): what became of one just
//! typed, the menu one may open, and closing that menu. A `!` command opens
//! none; whether the agent took it is told here too, the rest by
//! `worker_shell`.
//!
//! **A menu** is open while the agent's input box (`input_box` of
//! `chat::claude` and `chat::codex`) isn't on the screen after a command was
//! typed from the chat, and no approval or question took its place. It isn't
//! told by its words, and it never holds messages for good:
//!
//! - an agent whose box was never seen (a version that draws it another way)
//!   has no menu;
//! - only a command from the chat starts the watch for one, and the watch
//!   ends once that command started a turn, or the box stood for 2 s with
//!   nothing in Claude's queue;
//! - the box on the screen again ends the menu, whoever closed it;
//! - a close that fails forgets the box and the watch.
//!
//! No clock and no PTY here: the worker says what it sees and does what
//! comes back.

use super::worker_protocol::BrokerMsg;
use super::worker_shell::{HANGS, InBox, bare};
use crate::chat::adapter::{AgentEvent, LogItem};
use atem_client::commands::is_chat_command;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// How long a typed command may take to show what became of it.
const LOOK: Duration = Duration::from_secs(2);
/// A box gone for less may be half a frame.
const DRAWN: Duration = Duration::from_millis(150);
/// The box stood for this long and nothing is queued: a command typed before
/// opens no menu any more.
const RESTED: Duration = Duration::from_secs(2);
/// Closing: from one Escape to the next, how long the agent may draw nothing
/// after one, and the whole of it (below the host's 10 s for an interrupt).
const ESCAPE: Duration = Duration::from_secs(1);
const NOTHING_DRAWN: Duration = Duration::from_secs(3);
const CLOSING: Duration = Duration::from_secs(9);
const MAX_ESCAPES: u8 = 8;

/// A command typed, until it is known what became of it.
#[derive(Debug)]
pub struct Look {
    /// The broker's paste.
    seq: u64,
    /// That broker is gone: nobody waits for the answer.
    orphan: bool,
    pub request_id: String,
    pub text: String,
    /// When it was typed (unix ms).
    pub at_ms: i64,
    /// A command before it may still open a menu.
    watched: bool,
    /// When its Enter was written.
    written: Option<Instant>,
    /// It ran (or the agent queued it), or the agent doesn't know it.
    ran: Option<bool>,
    /// A `!` command.
    shell: bool,
}

impl Look {
    /// The paste to answer, unless its broker is gone.
    pub fn answers(&self) -> Option<u64> {
        (!self.orphan).then_some(self.seq)
    }

    /// The input box still holds it, as far as the box shows it on one line.
    fn left_in(&self, input: Option<&str>) -> bool {
        input.is_some_and(|i| !i.is_empty() && self.text.starts_with(i))
    }

    fn is(&self, text: &str) -> bool {
        match self.shell {
            true => bare(&self.text) == bare(text),
            false => self.text.split_whitespace().eq(text.split_whitespace()),
        }
    }
}

#[derive(Debug)]
struct Closing {
    /// The broker's requests it answers.
    seqs: Vec<u64>,
    since: Instant,
    pressed_at: Option<Instant>,
    pressed: u8,
    /// The agent drew something since the last Escape.
    drawn: bool,
}

/// What closing a menu needs now.
#[derive(Debug, PartialEq, Eq)]
pub enum Close {
    Escape,
    /// It is over: the requests it answers, and whether the menu is closed.
    Over(Vec<u64>, bool),
}

#[derive(Debug, Default)]
pub struct Commands {
    /// What the input box holds; none while it isn't on the screen.
    input: Option<String>,
    /// The box was on the screen once.
    known: bool,
    gone_since: Option<Instant>,
    /// A command typed from the chat may (still) open a menu.
    watching: bool,
    /// What waits in Claude's queue for its turn's end: a command among it
    /// opens its menu only then.
    queued: usize,
    rested_since: Option<Instant>,
    look: Option<Look>,
    /// When the agent last said that it works, and when it drew last.
    works: Option<Instant>,
    drawn: Option<Instant>,
    closing: Option<Closing>,
    /// Messages that came while it wasn't known what a command does, each with
    /// the terminal inputs counted until then.
    waiting: VecDeque<(BrokerMsg, u64)>,
}

impl Commands {
    /// The screen changed: what the input box holds, if it is there.
    pub fn on_screen(&mut self, input: Option<&str>, now: Instant) {
        self.input = input.map(str::to_string);
        self.drawn = Some(now);
        if input.is_some() {
            self.known = true;
            self.gone_since = None;
        } else {
            self.gone_since.get_or_insert(now);
        }
        if let Some(closing) = &mut self.closing {
            closing.drawn = true;
        }
    }

    /// The screen just drawn says that the agent works.
    pub fn works(&mut self, now: Instant) {
        self.works = Some(now);
    }

    pub fn box_is_there(&self) -> bool {
        self.input.is_some()
    }

    /// An approval or a question holds prompts: the box is gone for it, and
    /// takes a moment to come back after it.
    pub fn held(&mut self, now: Instant) {
        if let Some(since) = &mut self.gone_since {
            *since = now;
        }
    }

    /// The box is gone and a command may have done it.
    fn gone(&self, held: bool) -> Option<Instant> {
        self.gone_since
            .filter(|_| self.watching && self.known && !held)
    }

    /// A menu is open. `held`: an approval or a question holds prompts.
    pub fn menu(&self, now: Instant, held: bool) -> bool {
        self.gone(held)
            .is_some_and(|since| now.saturating_duration_since(since) >= DRAWN)
    }

    /// Whether a message for the agent waits: until it is known what a
    /// command just typed does, and behind those that wait.
    pub fn waits(&self, now: Instant, held: bool) -> bool {
        self.undecided(now, held) || !self.waiting.is_empty()
    }

    fn undecided(&self, now: Instant, held: bool) -> bool {
        self.look.is_some() || (self.gone(held).is_some() && !self.menu(now, held))
    }

    pub fn wait(&mut self, message: BrokerMsg, input_count: u64) {
        self.waiting.push_back((message, input_count));
    }

    /// The next message whose wait is over, and the terminal inputs there were
    /// when it came.
    pub fn next_waiting(&mut self, now: Instant, held: bool) -> Option<(BrokerMsg, u64)> {
        if self.undecided(now, held) {
            return None;
        }
        self.waiting.pop_front()
    }

    /// The command `text` goes to the agent.
    pub fn typed(&mut self, seq: u64, request_id: String, text: String, at_ms: i64) {
        let shell = is_chat_command(&text);
        let watched = self.watching;
        self.watching |= !shell;
        self.rested_since = None;
        self.look = Some(Look {
            seq,
            orphan: false,
            request_id,
            text,
            at_ms,
            watched,
            written: None,
            ran: None,
            shell,
        });
    }

    /// The write `seq` is done. True when it was the command's: its answer
    /// waits for the look.
    pub fn written(&mut self, seq: u64, now: Instant) -> bool {
        // Once: the next broker counts its writes from the start again.
        let look = self.look.as_mut();
        let Some(look) = look.filter(|l| l.seq == seq && l.written.is_none()) else {
            return false;
        };
        look.written = Some(now);
        true
    }

    /// The write `seq` didn't reach the agent: the command it was.
    pub fn not_written(&mut self, seq: u64) -> Option<Look> {
        let not_written = |look: &mut Look| look.seq == seq && look.written.is_none();
        let look = self.look.take_if(not_written)?;
        self.watching = look.watched;
        Some(look)
    }

    /// What the agent reported: what waits in its queue, and whether it tells
    /// what the command does.
    pub fn read(&mut self, events: &[AgentEvent], log: &[LogItem]) {
        let another = (events.iter()).any(|e| matches!(e, AgentEvent::SessionStarted { .. }));
        if another {
            self.queued = 0;
        }
        for item in log {
            match item {
                LogItem::Queued { waits: true } => self.queued += 1,
                LogItem::Queued { waits: false } => self.queued = self.queued.saturating_sub(1),
                _ => {}
            }
        }
        let Some(look) = &mut self.look else { return };
        if look.shell {
            // Codex tells its begin, Claude Code its end. A message with its text is
            // the agent's word that it took it for one.
            let tells = |item: &LogItem| match item {
                LogItem::TurnStarted { by_user, .. } => (!by_user).then_some(true),
                LogItem::Shell { text, .. } => look.is(text).then_some(true),
                LogItem::UserMessage {
                    text,
                    created_at_ms,
                    ..
                } => (look.is(text) && *created_at_ms >= look.at_ms).then_some(false),
                _ => None,
            };
            let told = log.iter().find_map(tells);
            look.ran = look.ran.or(told);
            return;
        }
        let turn = events.iter().any(
            |event| matches!(event, AgentEvent::PromptSubmitted { text, .. } if look.is(text)),
        ) || log
            .iter()
            .any(|item| matches!(item, LogItem::UserMessage { text, .. } if look.is(text)));
        // Another conversation, or it printed.
        let ran = turn || another || log.iter().any(|item| matches!(item, LogItem::CommandEnded));
        let name = look.text.split_whitespace().next().unwrap_or_default();
        let name = name.strip_prefix('/').unwrap_or(name).trim_end_matches('.');
        let unknown = log
            .iter()
            .any(|item| matches!(item, LogItem::UnknownCommand { name: n } if n == name));
        if ran || unknown {
            look.ran.get_or_insert(ran);
        }
        if turn {
            // No menu, then: what hides the box in this turn isn't one.
            self.watching = look.watched;
        }
    }

    /// The agent exited: a command typed is why. Of a `!` command only a record
    /// tells.
    pub fn exited(&mut self) {
        if let Some(look) = self.look.as_mut().filter(|look| !look.shell) {
            look.ran.get_or_insert(true);
        }
        self.input = None;
        self.waiting.clear();
        self.closing = None;
    }

    /// The broker is gone, and with it what it sent and asked.
    pub fn broker_gone(&mut self) {
        self.waiting.clear();
        self.closing = None;
        if let Some(look) = &mut self.look {
            look.orphan = true;
        }
    }

    /// The command whose look is over, and whether the agent took it. One it
    /// didn't take is still in its input box when `left` says so; while it is
    /// there, nothing is decided before the time is over. `in_box`: what the box
    /// holds, for a `!` command.
    pub fn looked(&mut self, now: Instant, held: bool, in_box: Option<&InBox>) -> Option<Looked> {
        let look = self.look.as_ref()?;
        let written = look.written?;
        let left = look.left_in(self.input.as_deref());
        let since = now.saturating_duration_since(written);
        let over = since >= LOOK;
        let ran = match look.ran {
            Some(ran) if look.shell => ran,
            None if look.shell => {
                let after = |at: Option<Instant>| at.is_some_and(|at| at > written);
                match in_box? {
                    // Another text was typed behind the command.
                    InBox::Empty | InBox::Other if after(self.works) => true,
                    InBox::Empty if over => true,
                    // What stands there never ran, once the agent drew it.
                    InBox::Empty => return None,
                    _ if over && (after(self.drawn) || since >= HANGS) => false,
                    _ => return None,
                }
            }
            _ if left && !over => return None,
            Some(ran) => ran,
            None if over => !left,
            None if self.menu(now, held) => true,
            None => return None,
        };
        let look = self.look.take().expect("there");
        Some(Looked { look, ran, left })
    }

    /// Ends the watch once the box stood long enough with nothing queued.
    pub fn rest(&mut self, now: Instant) {
        if self.look.is_some() || self.input.is_none() || self.queued > 0 {
            self.rested_since = None;
        } else if now.saturating_duration_since(*self.rested_since.get_or_insert(now)) >= RESTED {
            self.watching = false;
        }
    }

    /// The request `seq` closes the open menu (with one that closes it now).
    pub fn close(&mut self, seq: u64, now: Instant) {
        let closing = self.closing.get_or_insert(Closing {
            seqs: Vec::new(),
            since: now,
            pressed_at: None,
            pressed: 0,
            drawn: false,
        });
        closing.seqs.push(seq);
    }

    /// The next step of closing a menu: one Escape, and another only while
    /// the box isn't back after the agent drew what that one did. (Two on an
    /// empty box open Claude's rewind menu, and one there stops its turn.)
    pub fn close_step(&mut self, now: Instant, held: bool) -> Option<Close> {
        let (open, menu) = (self.gone(held).is_some(), self.menu(now, held));
        let closing = self.closing.as_mut()?;
        let since = |at: Instant| now.saturating_duration_since(at);
        let closed = if self.gone_since.is_none() {
            true
        } else if !open {
            // An approval or a question came over it.
            false
        } else if !menu {
            return None;
        } else {
            let waited = closing.pressed_at.map(since);
            let last = closing.pressed >= MAX_ESCAPES;
            let done = since(closing.since) >= CLOSING
                || waited.is_some_and(|w| w >= NOTHING_DRAWN || (last && w >= ESCAPE));
            if !done {
                if waited.is_some_and(|w| w < ESCAPE || !closing.drawn) {
                    return None;
                }
                closing.pressed += 1;
                closing.pressed_at = Some(now);
                closing.drawn = false;
                return Some(Close::Escape);
            }
            // Perhaps there is no menu, and the box is drawn another way now.
            self.known = false;
            self.watching = false;
            false
        };
        let closing = self.closing.take().expect("there");
        Some(Close::Over(closing.seqs, closed))
    }
}

/// `Commands::looked`'s answer.
#[derive(Debug)]
pub struct Looked {
    pub look: Look,
    pub ran: bool,
    /// The input box holds its text.
    pub left: bool,
}

/// The keys that empty the agent's input of a command: the cursor may be at
/// its start (Codex puts it there), so to the end of the line first.
pub const CLEAR_KEYS: &[u8] = b"\x05\x15";

#[cfg(test)]
#[path = "worker_command_tests.rs"]
mod tests;
