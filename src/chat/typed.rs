//! What the keys typed at the agent's terminal left in its input: a draft,
//! which a pasted prompt would be joined to and sent with. Atem sees the
//! keys, not the input itself, and tells from them alone.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Typed {
    /// The terminal input count a draft began after; `None` without one.
    draft_from: Option<u64>,
    /// Characters typed since the last Enter.
    since_enter: usize,
    /// Those of a draft from before the question on the agent's screen.
    before_question: usize,
    /// The last key was a backslash: an Enter after it is a new line.
    backslash: bool,
}

impl Typed {
    /// Terminal input `bytes`, the `input_count`th. `asking`: a question of
    /// the agent's (an approval) may be on its screen, for an Enter, a digit
    /// or a letter to answer.
    pub fn on_input(&mut self, bytes: &[u8], input_count: u64, asking: bool) {
        let backslash = std::mem::replace(&mut self.backslash, bytes.ends_with(b"\\"));
        match bytes {
            _ if is_enter(bytes) && !backslash => {
                self.since_enter = 0;
                if !asking {
                    self.before_question = 0;
                }
            }
            b"\x7f" | b"\x08" if self.since_enter == 0 => {
                self.before_question = self.before_question.saturating_sub(1);
            }
            b"\x7f" | b"\x08" => self.since_enter -= 1,
            _ if types_text(bytes) => self.since_enter += characters(bytes),
            // An answer, or a move in the question.
            _ if asking => {}
            [b'0'..=b'9' | b' '] if self.since_enter == 0 => {}
            // An arrow or a Tab may bring a whole text: an earlier prompt, a
            // suggestion.
            _ => self.since_enter += characters(bytes).max(2),
        }
        // One letter may have answered a question the hooks don't tell of.
        if self.since_enter > 1 || self.before_question > 0 {
            self.draft_from.get_or_insert(input_count.saturating_sub(1));
        } else {
            self.draft_from = None;
        }
    }

    /// The agent asks a question: what is typed next answers it.
    pub fn on_question(&mut self) {
        if self.since_enter > 1 {
            self.before_question += self.since_enter;
        }
        self.since_enter = 0;
    }

    /// Of the `input_count` inputs there were as a turn ended, those that
    /// left nothing in the agent's input.
    pub fn sent(&self, input_count: u64) -> u64 {
        self.draft_from
            .map_or(input_count, |from| from.min(input_count))
    }
}

/// An Enter, not Alt+Enter (a new line).
pub fn is_enter(bytes: &[u8]) -> bool {
    bytes.ends_with(b"\r") && !bytes.ends_with(b"\x1b\r")
}

/// Whether `bytes`, one terminal input, type text: not arrows and other keys
/// sent as an escape sequence, a control key, a digit or a space.
pub fn types_text(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"\x1b") {
        return bytes.starts_with(b"\x1b[200~");
    }
    bytes
        .iter()
        .any(|b| !b.is_ascii_control() && !b.is_ascii_digit() && *b != b' ')
}

fn characters(bytes: &[u8]) -> usize {
    String::from_utf8_lossy(bytes).chars().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: &[u8] = b"\x1b[A";
    const DOWN: &[u8] = b"\x1b[B";
    const TAB: &[u8] = b"\t";
    const DELETE: &[u8] = b"\x7f";
    const PASTE: &[u8] = b"\x1b[200~fix it\x1b[201~";

    /// What the agent's turn leaves as it ends: `None` when nothing.
    fn left(typed: &Typed, count: u64) -> Option<u64> {
        Some(typed.sent(count)).filter(|sent| *sent != count)
    }

    #[test]
    fn an_enter_sends_what_was_typed_and_a_turns_end_does_not() {
        let cases: &[(&[&[u8]], Option<u64>)] = &[
            (&[], None),
            (&[b"f", b"i", b"x"], Some(1)),
            (&[b"f", b"i", b"x", b"\r"], None),
            (&[b"o", b"k", b"\r", b"n", b"o"], Some(4)),
            (&[PASTE], Some(0)),
            (&[PASTE, b"\r"], None),
            (&["修好".as_bytes()], Some(0)),
            // An earlier prompt, a suggestion, an image.
            (&[UP], Some(0)),
            (&[TAB], Some(0)),
            (&[b"\x16"], Some(0)),
            // Deleted again.
            (&[b"n", b"o", DELETE, DELETE], None),
            (&[b"n", b"o", b"t", DELETE], Some(1)),
            (&[DELETE], None),
            // New lines, not sent.
            (&[b"o", b"k", b"\x1b\r"], Some(1)),
            (&[b"o", b"k", b"\\", b"\r"], Some(1)),
            (&[b"o", b"k", b"\\", b"\r", b"\r"], None),
            // One key: an answer.
            (&[b"y"], None),
            (&[b"2"], None),
            (&[b"2", b"1", b" "], None),
        ];
        for (keys, draft) in cases {
            let mut typed = Typed::default();
            for (n, key) in keys.iter().enumerate() {
                typed.on_input(key, n as u64 + 1, false);
            }
            assert_eq!(left(&typed, keys.len() as u64), *draft, "{keys:?}");
        }
    }

    /// Keys typed after the turn ended, or an Enter then, don't make what
    /// there was at its end more than that.
    #[test]
    fn later_keys_are_not_counted_at_a_turns_end() {
        let mut typed = Typed::default();
        typed.on_input(b"\r", 5, false);
        assert_eq!(typed.sent(3), 3);
        typed.on_input(PASTE, 6, false);
        assert_eq!(typed.sent(3), 3);
        assert_eq!(typed.sent(6), 5);
    }

    #[test]
    fn answers_to_a_question_are_no_draft_and_leave_the_one_before_it() {
        let cases: &[(&[&[u8]], bool)] = &[
            (&[b"\r"], false),
            (&[DOWN, DOWN, b"\r"], false),
            (&[DOWN, b"2"], false),
            (&[b"y"], false),
            // What to do instead.
            (&[TAB, b"n", b"o", b"\r"], false),
            // Answered, and typed on.
            (&[b"\r", b"n", b"e", b"x", b"t"], true),
            (&[b"1", b"n", b"e", b"x", b"t"], true),
            (&[b"\r", PASTE], true),
        ];
        let before: &[&[&[u8]]] = &[&[], &[b"o", b"k"]];
        for (keys, draft) in cases {
            for before in before {
                let mut typed = Typed::default();
                let mut count = 0;
                let mut press = |typed: &mut Typed, key: &[u8], asking| {
                    count += 1;
                    typed.on_input(key, count, asking);
                    count
                };
                for key in *before {
                    press(&mut typed, key, false);
                }
                typed.on_question();
                let mut count = before.len() as u64;
                for key in *keys {
                    count = press(&mut typed, key, true);
                }
                let draft = *draft || !before.is_empty();
                assert_eq!(left(&typed, count).is_some(), draft, "{before:?} {keys:?}");
                // The next Enter sends it all.
                let count = press(&mut typed, b"\r", false);
                assert_eq!(left(&typed, count), None);
            }
        }
        // A letter for each of two questions.
        let mut typed = Typed::default();
        for count in 1..=2 {
            typed.on_question();
            typed.on_input(b"y", count, true);
        }
        assert_eq!(left(&typed, 2), None);
    }
}
