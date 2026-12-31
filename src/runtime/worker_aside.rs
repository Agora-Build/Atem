//! Send Anyway in the worker (session-v1 §J): the text somebody typed into the
//! agent's input box is set aside, the messages that wait go, and it is put
//! back. The keys typed at the terminal meanwhile wait until it is over.
//!
//! What the programs do (measured with Claude Code 2.1.358 and Codex 0.180.0):
//!
//! - **Claude Code**: Ctrl+S empties the box and says `draft stashed` above it.
//!   After the next message the draft is back by itself, but for one that
//!   starts with `!` or `/`: one Ctrl+S on the empty box brings that back. A
//!   second draft set aside replaces the first, which is lost.
//! - **Codex**: Ctrl+C empties a box with text and stops nothing; on an empty
//!   box it stops the turn, or quits. The draft is in its history: Up once for
//!   each message sent since, and once more.
//!
//! So a key is pressed only for what the box shows in the same step. The draft
//! never leaves this module: not to the broker, not to a log.
//!
//! No clock and no PTY here, as in `worker_command`.

use super::worker_protocol::{BrokerMsg, Draft};
use crate::session::Provider;
use std::ops::Range;
use std::time::{Duration, Instant};

/// The keys typed last are on the screen after this long.
const TYPED: Duration = Duration::from_millis(300);
/// How long the box may take to be seen empty, and Claude Code to bring the
/// draft back between two messages.
const EMPTIED: Duration = Duration::from_secs(2);
/// How long an empty box waits for the broker's answer to a `next`.
const ANSWER: Duration = Duration::from_secs(5);
/// How long the write of a message may take.
const WRITE: Duration = Duration::from_secs(1);
/// No other message is asked for after this long.
const GIVING: Duration = Duration::from_secs(4);
/// Claude Code's box is still empty this long after a message: its draft
/// doesn't come back by itself.
const STAYS: Duration = Duration::from_millis(500);
/// A box that shows the same for this long isn't half a frame.
const DRAWN: Duration = Duration::from_millis(100);
/// How long a key may take to change the box.
const KEY: Duration = Duration::from_secs(1);
/// An agent that drew nothing for this long after a key, such as a Backspace in
/// an empty box, has nothing to draw. One that hangs draws nothing either: after
/// text the worker waits until it draws.
const SILENT: Duration = Duration::from_secs(5);
/// Claude Code brings a draft back by itself within this long after an Enter:
/// about 2 s, measured, and a second more.
const RETURNS: Duration = Duration::from_secs(3);
/// How long bringing the draft back may take.
const BACK: Duration = Duration::from_secs(4);

const CTRL_S: &[u8] = b"\x13";
const CTRL_C: &[u8] = b"\x03";
const UP: &[u8] = b"\x1b[A";

/// Claude Code's lists start left of this column, its notices right of it.
const NOTICE: usize = 8;
/// Its longest notice has room in a terminal this wide: `◐ medium · /effort ·
/// draft restored · draft stashed`.
const NOTICES_FIT: u16 = 52;

/// What the programs write into an empty box themselves.
const HINTS: [&str; 2] = [
    "Ask Codex to do anything",
    "Press up to edit queued messages",
];

/// What the agent's input box shows.
#[derive(Clone, PartialEq, Eq)]
pub enum Input {
    Empty,
    /// Text, its blanks left out.
    Text(String),
    /// No box, or text that may be the program's own hint: the cursor stands
    /// before it.
    Unclear,
}

/// Without the text: it is what somebody typed.
impl std::fmt::Debug for Input {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Input::Empty => "Empty",
            Input::Text(_) => "Text(..)",
            Input::Unclear => "Unclear",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub input: Input,
    /// Claude Code holds a draft that was set aside. `None`: the row that says
    /// so is covered, or too narrow for it.
    pub stashed: Option<bool>,
}

impl Seen {
    /// There is text that can be set aside without losing anything.
    pub fn can_be_set_aside(&self) -> bool {
        matches!(self.input, Input::Text(_)) && self.stashed == Some(false)
    }
}

/// What `program`'s input box shows on `screen`.
pub fn look(screen: &vt100::Screen, program: Provider) -> Seen {
    let (_, cols) = screen.size();
    let rows: Vec<String> = screen.rows(0, cols).collect();
    let text = rows.join("\n");
    let (lines, stashed) = match program {
        Provider::Claude => {
            let lines = crate::chat::claude::box_lines(&text);
            let stashed = (lines.as_ref()).and_then(|lines| says_stashed(&rows, lines, cols));
            (lines, stashed)
        }
        Provider::Codex => (crate::chat::codex::box_lines(&text), Some(false)),
    };
    let input = lines
        .and_then(|lines| box_input(screen, program, &rows, lines, stashed == Some(true)))
        .unwrap_or(Input::Unclear);
    Seen { input, stashed }
}

/// What the row above Claude Code's box, over its rule, says of a draft set
/// aside. Its notices stand at the right; a list (of commands, of files) stands
/// on the box and covers that row.
fn says_stashed(rows: &[String], lines: &Range<usize>, cols: u16) -> Option<bool> {
    let row = rows[lines.start.checked_sub(2)?].trim_end();
    if row.contains("draft stashed") {
        return Some(true);
    }
    let said = row.trim_start();
    let indent = row.len() - said.len();
    let cut = cols < NOTICES_FIT || row.ends_with('…');
    let visible = said.is_empty()
        || (!has_a_list(&rows[lines.clone()])
            && (!(1..NOTICE).contains(&indent) || said.starts_with('⎿')));
    (visible && !cut).then_some(false)
}

/// Whether Claude Code may show a list for the text in its `rows`: a command, or
/// a file named with `@`. The second row of an entry stands as far to the right
/// as a notice.
fn has_a_list(rows: &[String]) -> bool {
    let text = rows.join(" ");
    let mut words = text.trim_start().trim_start_matches('❯').split_whitespace();
    let command = words.clone().next().is_some_and(|w| w.starts_with('/'));
    command || words.any(|w| w.starts_with('@'))
}

/// The box shows the same since `since`, the last key went at `typed`, and the
/// agent drew last at `drawn`: what the box shows is what that key did, not half
/// a frame, nor the box before it. A key that changes nothing draws nothing.
pub fn rests(since: Instant, typed: Option<Instant>, drawn: Option<Instant>, now: Instant) -> bool {
    let done = |at: Instant| {
        let waited = now.saturating_duration_since(at);
        waited >= KEY && (drawn.is_some_and(|drawn| drawn > at) || waited >= SILENT)
    };
    now.saturating_duration_since(since) >= DRAWN && typed.is_none_or(done)
}

/// An Enter went in at `entered` while a draft was set aside, and the box shows
/// `seen` since `since`: whether that is all that comes of it. The draft is back,
/// or doesn't come any more.
pub fn is_known(seen: &Seen, since: Instant, entered: Instant, now: Instant) -> bool {
    let back = matches!(seen.input, Input::Text(_)) && seen.stashed == Some(false);
    back || now.saturating_duration_since(since.max(entered)) >= RETURNS
}

fn box_input(
    screen: &vt100::Screen,
    program: Provider,
    rows: &[String],
    lines: Range<usize>,
    stashed: bool,
) -> Option<Input> {
    let (_, cols) = screen.size();
    // The cells with text, the box's sign first.
    let mut cells = lines.clone().flat_map(|row| {
        (0..cols).filter_map(move |col| {
            let cell = screen.cell(row as u16, col)?;
            (!cell.contents().trim().is_empty()).then_some((row as u16, col, cell.inverse()))
        })
    });
    let (row, col, _) = cells.next()?;
    let shell = screen.cell(row, col)?.contents() == "!";
    let Some((row, col, inverse)) = cells.next() else {
        // In shell mode a message would run as a command.
        return (!shell).then_some(Input::Empty);
    };
    let shown: String = rows[lines.clone()].concat();
    let shown: String = shown.split_whitespace().collect();
    let sign = if shell {
        0
    } else {
        shown.chars().next()?.len_utf8()
    };
    let shown = shown[sign..].to_string();
    let hint = |h: &str| h.split_whitespace().collect::<String>() == shown;
    if HINTS.iter().any(|h| hint(h)) {
        return Some(Input::Empty);
    }
    // Claude Code draws a cursor of its own; Codex's is the terminal's.
    let cursor = screen.cursor_position();
    let in_box = lines.contains(&(cursor.0 as usize));
    let before = match program {
        Provider::Claude => inverse || (in_box && cursor <= (row, col)),
        Provider::Codex => !in_box || cursor <= (row, col),
    };
    Some(match before {
        false => Input::Text(shown),
        true if stashed => Input::Empty,
        true => Input::Unclear,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    /// The keys typed last may not be on the screen yet.
    Typed,
    /// The key that sets the draft aside was pressed.
    Emptying,
    /// The box is empty and the next message was asked for: it may come, or the
    /// word that none does.
    Empty,
    /// A message goes, the broker's write.
    Writing(u64),
    /// It is written, and another is to come.
    Written,
    /// The draft is brought back.
    Back,
}

/// What is to be done now.
#[derive(Debug, PartialEq, Eq)]
pub enum Do {
    Press(&'static [u8]),
    /// The broker is to give the next message, or to say that none goes.
    Next,
    /// It is over: where the draft is, unless it was never touched.
    Over(Option<Draft>),
}

/// One Send Anyway.
pub struct Aside {
    /// The broker's request.
    pub seq: u64,
    program: Provider,
    /// How many messages are still to come, and how many went.
    messages: usize,
    sent: usize,
    /// What the box showed.
    draft: Option<String>,
    began: Instant,
    state: State,
    since: Instant,
    seen: Seen,
    /// When the box changed last; whether the agent drew anything since the
    /// last message went.
    changed: Instant,
    drawn: bool,
    /// The keys pressed to bring the draft back.
    pressed: usize,
    pressed_at: Instant,
    cleared: bool,
    /// What was typed at the terminal meanwhile.
    pub keys: Vec<BrokerMsg>,
}

impl Aside {
    /// `messages` wait; the box shows `seen` since `changed`, and the last key was
    /// typed at `typed`.
    pub fn new(
        seq: u64,
        messages: usize,
        program: Provider,
        (seen, changed): (Seen, Instant),
        typed: Option<Instant>,
        now: Instant,
    ) -> Self {
        Self {
            seq,
            program,
            messages,
            sent: 0,
            draft: None,
            began: now,
            state: State::Typed,
            since: typed.or(now.checked_sub(TYPED)).unwrap_or(now),
            seen,
            changed,
            drawn: true,
            pressed: 0,
            pressed_at: now,
            cleared: false,
            keys: Vec::new(),
        }
    }

    pub fn on_screen(&mut self, seen: Seen, now: Instant) {
        self.drawn = true;
        if self.seen != seen {
            self.seen = seen;
            self.changed = now;
        }
    }

    /// A message may be written now.
    pub fn takes(&self) -> bool {
        self.state == State::Empty
    }

    pub fn writes(&mut self, seq: u64, now: Instant) {
        self.to(State::Writing(seq), now);
        self.drawn = false;
    }

    /// The write `seq` is over. A message that isn't written is the last: a
    /// dialog took the screen.
    pub fn written(&mut self, seq: u64, ok: bool, now: Instant) {
        if self.state == State::Writing(seq) {
            self.sent += usize::from(ok);
            self.messages = if ok {
                self.messages.saturating_sub(1)
            } else {
                0
            };
            self.to(State::Written, now);
        }
    }

    /// No other message comes.
    pub fn no_more(&mut self) {
        self.messages = 0;
    }

    /// The broker is gone. The keys of a remote controller go with it, those
    /// typed at this machine stay.
    pub fn broker_gone(&mut self) {
        self.no_more();
        (self.keys).retain(|keys| {
            matches!(
                keys,
                BrokerMsg::Write {
                    not_after: None,
                    ..
                }
            )
        });
    }

    /// Where the typed text is, when it ends now.
    pub fn stopped(&self) -> Option<Draft> {
        match self.state {
            State::Typed => None,
            State::Emptying => Some(Draft::SetAside),
            _ if self.is_there() => Some(Draft::Back),
            _ => Some(Draft::SetAside),
        }
    }

    fn is_empty(&self) -> bool {
        self.seen.input == Input::Empty
    }

    fn to(&mut self, state: State, now: Instant) {
        self.state = state;
        self.since = now;
    }

    /// The box shows the draft, and not a message of ours with the same words
    /// that was just written: Claude Code still holds the draft then, and Codex
    /// brings it back at a key only.
    fn is_there(&self) -> bool {
        matches!(&self.seen.input, Input::Text(t) if Some(t) == self.draft.as_ref())
            && match self.program {
                Provider::Claude => self.seen.stashed != Some(true),
                Provider::Codex => self.sent == 0 || self.pressed > 0,
            }
    }

    fn set_aside(&mut self, now: Instant) -> Option<Do> {
        self.to(State::Emptying, now);
        Some(Do::Press(match self.program {
            Provider::Claude => CTRL_S,
            Provider::Codex => CTRL_C,
        }))
    }

    /// The next step. `held`: a dialog, a question or a menu takes the keys.
    pub fn step(&mut self, now: Instant, held: bool) -> Option<Do> {
        let waited = now.saturating_duration_since(self.since);
        let no_more =
            held || self.messages == 0 || now.saturating_duration_since(self.began) >= GIVING;
        let back = match self.state {
            State::Typed if waited < TYPED => return None,
            State::Typed => {
                // Half a frame shows half the text.
                let drawn = now.saturating_duration_since(self.changed) >= DRAWN;
                if !drawn && now.saturating_duration_since(self.began) < EMPTIED {
                    return None;
                }
                if held || !drawn || !self.seen.can_be_set_aside() {
                    return Some(Do::Over(None));
                }
                if let Input::Text(text) = &self.seen.input {
                    self.draft = Some(text.clone());
                }
                return self.set_aside(now);
            }
            State::Emptying if self.is_empty() && !no_more => {
                self.to(State::Empty, now);
                return Some(Do::Next);
            }
            State::Emptying => self.is_empty() || held || waited >= EMPTIED,
            // The message asked for is on its way: refused here, its sender would
            // have to send it again. With a dialog up, its write says so.
            State::Empty => self.messages == 0 || waited >= ANSWER,
            State::Writing(_) => held || waited >= WRITE,
            State::Written => match self.program {
                _ if no_more || waited >= EMPTIED => true,
                Provider::Claude if self.is_there() => return self.set_aside(now),
                Provider::Claude if !self.stays(waited) || !self.returns_by_key() => false,
                _ if self.is_empty() => {
                    self.to(State::Empty, now);
                    return Some(Do::Next);
                }
                _ => false,
            },
            State::Back => return self.bring_back(now, held),
        };
        if !back {
            return None;
        }
        self.to(State::Back, now);
        self.bring_back(now, held)
    }

    /// Claude Code took the message and its box is empty since: the draft is
    /// still set aside.
    fn stays(&self, waited: Duration) -> bool {
        self.is_empty() && self.seen.stashed == Some(true) && waited >= STAYS && self.drawn
    }

    /// Claude Code brings a `!` or `/` line back at a key only.
    fn returns_by_key(&self) -> bool {
        (self.draft.as_ref()).is_some_and(|draft| draft.starts_with(['!', '/']))
    }

    fn bring_back(&mut self, now: Instant, held: bool) -> Option<Do> {
        if self.is_there() {
            return Some(Do::Over(Some(Draft::Back)));
        }
        let waited = now.saturating_duration_since(self.since);
        if held || waited >= BACK + KEY {
            return Some(Do::Over(Some(Draft::SetAside)));
        }
        let late = waited >= BACK;
        match self.program {
            Provider::Claude if self.pressed == 0 && self.stays(waited) => {
                Some(self.press(CTRL_S, now))
            }
            Provider::Claude if late => Some(Do::Over(Some(Draft::SetAside))),
            Provider::Claude => None,
            Provider::Codex => {
                let since_key = now.saturating_duration_since(self.pressed_at);
                let text = matches!(self.seen.input, Input::Text(_));
                if now.saturating_duration_since(self.changed) < DRAWN {
                    return None;
                }
                let moved = self.pressed == 0 || self.changed > self.pressed_at;
                let more = !late && !self.cleared && self.pressed <= self.sent;
                if self.is_empty() && moved && more {
                    // The message sent last, or the draft when none went.
                    return Some(self.press(UP, now));
                }
                if text && self.pressed > 0 && !self.cleared && (moved || since_key >= KEY) {
                    self.cleared = !more;
                    return Some(self.press(if more { UP } else { CTRL_C }, now));
                }
                let stuck = self.pressed > 0 && since_key >= KEY;
                (self.is_empty() && (self.cleared || stuck))
                    .then_some(Do::Over(Some(Draft::SetAside)))
            }
        }
    }

    fn press(&mut self, key: &'static [u8], now: Instant) -> Do {
        self.pressed += 1;
        self.pressed_at = now;
        Do::Press(key)
    }
}

#[cfg(test)]
#[path = "worker_aside_tests.rs"]
mod tests;
