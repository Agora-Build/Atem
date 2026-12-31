//! Whether the keys typed at the agent's terminal left text in its input: a
//! draft, which a pasted prompt would be joined to and sent with. Atem sees
//! the keys, not the input itself, and tells from them alone.

use crate::chat::session::types_text;

#[derive(Debug, Default)]
pub struct Typed {
    /// Characters typed and neither sent nor deleted.
    length: usize,
    /// The terminal input count before the first of them.
    from: Option<u64>,
    /// Another key than text and Backspace since the last Enter: a Tab, an
    /// arrow or a new line may have brought text, or moved in it, so only an
    /// Enter ends the draft.
    edited: bool,
    /// The last key was a backslash: an Enter after it is a new line.
    backslash: bool,
}

impl Typed {
    /// Terminal input `bytes`, the `input_count`th, which no question on the
    /// agent's screen takes. `tab_sends`: a Tab queues the text (Codex, during
    /// a turn). A deletion that leaves nothing says since which count.
    pub fn on_input(&mut self, bytes: &[u8], input_count: u64, tab_sends: bool) -> Option<u64> {
        let before = input_count.saturating_sub(1);
        let backslash = std::mem::replace(&mut self.backslash, bytes.ends_with(b"\\"));
        let enter = bytes.ends_with(b"\r") && !bytes.ends_with(b"\x1b\r") && !backslash;
        if enter || (tab_sends && bytes == b"\t") {
            *self = Self::default();
            return None;
        }
        let control = bytes.iter().any(u8::is_ascii_control);
        // Alone, a digit or a space picks from a menu.
        if types_text(bytes) || (self.length > 0 && !control) {
            self.length += String::from_utf8_lossy(bytes).chars().count();
            self.from.get_or_insert(before);
            self.edited |= control;
            return None;
        }
        self.length = if bytes.iter().all(|b| matches!(b, 0x7f | 0x08)) {
            self.length.saturating_sub(bytes.len())
        } else if bytes == b"\x15" {
            0
        } else {
            self.edited |= control;
            return None;
        };
        if self.edited {
            // More may be left than was counted.
            self.length = self.length.max(usize::from(self.from.is_some()));
        }
        (self.length == 0 && !self.edited).then(|| self.from.take().unwrap_or(before))
    }

    /// A text that was set aside is in the input again, or comes back into it by
    /// itself, after the `input_count`th input.
    pub fn is_back(&mut self, input_count: u64) {
        if self.from.is_none() {
            self.from = Some(input_count.saturating_sub(1));
            self.length = 1;
            self.edited = true;
        }
    }

    pub fn is_there(&self) -> bool {
        self.from.is_some()
    }

    /// Text typed after the `input_count`th input is there.
    pub fn since(&self, input_count: u64) -> bool {
        self.from.is_some_and(|from| from >= input_count)
    }

    /// Of `input_count` inputs, those up to which nothing is left: what a
    /// turn that ends now leaves is no draft of theirs.
    pub fn sent(&self, input_count: u64) -> u64 {
        self.from.map_or(input_count, |from| from.min(input_count))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: &[u8] = b"\x1b[A";
    const LEFT: &[u8] = b"\x1b[D";
    const DELETE: &[u8] = b"\x7f";
    const PASTE: &[u8] = b"\x1b[200~fix it\x1b[201~";

    #[test]
    fn an_enter_sends_what_was_typed_and_a_turns_end_does_not() {
        // The keys, and how many of them were sent.
        let cases: &[(&[&[u8]], u64)] = &[
            (&[], 0),
            (&[b"f", b"i", b"x"], 0),
            (&[b"f", b"i", b"x", b"\r"], 4),
            (&[b"o", b"k", b"\r", b"n", b"o"], 3),
            (&[PASTE], 0),
            (&[PASTE, b"\r"], 2),
            (&["修".as_bytes()], 0),
            (&[b"v", b"2"], 0),
            // New lines, not sent.
            (&[b"o", b"\x1b\r"], 0),
            (&[b"o", b"\\", b"\r"], 0),
            (&[b"o", b"\\", b"\r", b"\r"], 4),
            // Deleted again.
            (&[b"n", b"o", DELETE, DELETE], 4),
            (&[b"n", b"o", b"\x7f\x7f"], 3),
            (&[b"n", b"o", b"t", DELETE], 0),
            (&[b"n", b"o", b"\x15"], 3),
            // Perhaps not all of it.
            (&[b"@", b"\t", DELETE, DELETE], 0),
            (&[b"a", b"\x1b\r", b"b", b"\x15"], 0),
            (&[b"n", b"o", LEFT, DELETE, DELETE], 0),
            (&[PASTE, b"\x15"], 0),
            (&[b"@", b"\t", DELETE, DELETE, b"\r"], 5),
            // Keys that type nothing: a menu's, one that sends a command to
            // the background.
            (&[b"2"], 1),
            (&[UP, b"\t", b"\x02", DELETE, b"\x15"], 5),
            (&[b"n", b"o", b"\t"], 0),
        ];
        for (keys, sent) in cases {
            let mut typed = Typed::default();
            for (n, key) in keys.iter().enumerate() {
                typed.on_input(key, n as u64 + 1, false);
            }
            assert_eq!(typed.sent(keys.len() as u64), *sent, "{keys:?}");
        }
        // Codex queues the text.
        let mut typed = Typed::default();
        typed.on_input(b"n", 1, true);
        typed.on_input(b"\t", 2, true);
        assert_eq!(typed.sent(2), 2);
    }

    #[test]
    fn only_what_was_typed_after_an_input_is_since_it() {
        let mut typed = Typed::default();
        typed.on_input(b"n", 4, false);
        typed.on_input(b"o", 5, false);
        assert!(typed.since(3) && !typed.since(4));
        typed.on_input(b"\r", 6, false);
        assert!(!typed.since(3));
    }

    /// A Backspace held a little longer than the text leaves nothing either.
    #[test]
    fn a_deletion_that_leaves_nothing_tells_since_when() {
        let mut typed = Typed::default();
        let mut on_input = |bytes, count| typed.on_input(bytes, count, false);
        assert_eq!(on_input(DELETE, 4), Some(3));
        assert_eq!(on_input(b"n", 5), None);
        assert_eq!(on_input(b"o", 6), None);
        assert_eq!(on_input(DELETE, 7), None);
        assert_eq!(on_input(DELETE, 8), Some(4));
        assert_eq!(on_input(DELETE, 9), Some(8));
        assert_eq!(on_input(b"\x15", 10), Some(9));
        // An earlier prompt recalled.
        assert_eq!(on_input(UP, 11), None);
        assert_eq!(on_input(DELETE, 12), None);
        assert_eq!(on_input(b"\r", 13), None);
        assert_eq!(on_input(DELETE, 14), Some(13));
    }
}
