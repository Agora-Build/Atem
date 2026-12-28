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
    /// The last key was a backslash: an Enter after it is a new line.
    backslash: bool,
}

/// What the agent does with a key that types nothing.
#[derive(Debug, Clone, Copy, Default)]
pub struct Keys {
    /// A Tab queues the text (Codex, during a turn).
    pub tab_sends: bool,
    /// A Ctrl+C empties the input (between turns).
    pub ctrl_c_deletes: bool,
}

impl Typed {
    /// Terminal input `bytes`, the `input_count`th, which no question on the
    /// agent's screen takes. When it deletes the last of a draft: the count
    /// before that draft.
    pub fn on_input(&mut self, bytes: &[u8], input_count: u64, keys: Keys) -> Option<u64> {
        let backslash = std::mem::replace(&mut self.backslash, bytes.ends_with(b"\\"));
        let enter = bytes.ends_with(b"\r") && !bytes.ends_with(b"\x1b\r") && !backslash;
        if enter || (bytes == b"\t" && keys.tab_sends) {
            self.length = 0;
            self.from = None;
            return None;
        }
        if bytes == b"\x15" || (bytes == b"\x03" && keys.ctrl_c_deletes) {
            self.length = 0;
        } else if bytes.iter().all(|b| matches!(b, 0x7f | 0x08)) {
            self.length = self.length.saturating_sub(bytes.len());
        } else if types_text(bytes)
            // Alone, a digit or a space picks from a menu.
            || (self.length > 0 && !bytes.iter().any(u8::is_ascii_control))
        {
            self.length += String::from_utf8_lossy(bytes).chars().count();
            self.from.get_or_insert(input_count.saturating_sub(1));
        }
        if self.length > 0 {
            return None;
        }
        self.from.take()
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
    const DELETE: &[u8] = b"\x7f";
    const PASTE: &[u8] = b"\x1b[200~fix it\x1b[201~";

    #[test]
    fn an_enter_sends_what_was_typed_and_a_turns_end_does_not() {
        let plain = Keys::default();
        let codex = Keys {
            tab_sends: true,
            ..plain
        };
        let idle = Keys {
            ctrl_c_deletes: true,
            ..plain
        };
        // The keys, and how many of them were sent.
        let cases: &[(Keys, &[&[u8]], u64)] = &[
            (plain, &[], 0),
            (plain, &[b"f", b"i", b"x"], 0),
            (plain, &[b"f", b"i", b"x", b"\r"], 4),
            (plain, &[b"o", b"k", b"\r", b"n", b"o"], 3),
            (plain, &[PASTE], 0),
            (plain, &[PASTE, b"\r"], 2),
            (plain, &["修".as_bytes()], 0),
            (plain, &[b"v", b"2"], 0),
            // New lines, not sent.
            (plain, &[b"o", b"\x1b\r"], 0),
            (plain, &[b"o", b"\\", b"\r"], 0),
            (plain, &[b"o", b"\\", b"\r", b"\r"], 4),
            // Deleted again.
            (plain, &[b"n", b"o", DELETE, DELETE], 4),
            (plain, &[b"n", b"o", b"\x7f\x7f"], 3),
            (plain, &[b"n", b"o", b"t", DELETE], 0),
            (plain, &[PASTE, b"\x15"], 2),
            (plain, &[b"n", b"o", b"\x03"], 0),
            (idle, &[b"n", b"o", b"\x03"], 3),
            // Keys that type nothing: a menu's, one that sends a command to
            // the background, a move in the text.
            (plain, &[b"2"], 1),
            (plain, &[UP, b"\t", b"\x02", DELETE, b"\x15"], 5),
            (plain, &[b"n", b"\x1b[D", b"o", DELETE, DELETE], 5),
            (plain, &[b"n", b"o", b"\t"], 0),
            (codex, &[b"n", b"o", b"\t"], 3),
        ];
        for (agent, keys, sent) in cases {
            let mut typed = Typed::default();
            for (n, key) in keys.iter().enumerate() {
                typed.on_input(key, n as u64 + 1, *agent);
            }
            assert_eq!(typed.sent(keys.len() as u64), *sent, "{keys:?}");
        }
    }

    #[test]
    fn the_key_that_deletes_the_last_of_a_draft_tells_where_it_began() {
        let mut typed = Typed::default();
        let mut on_input = |bytes, count| typed.on_input(bytes, count, Keys::default());
        assert_eq!(on_input(b"\x7f", 4), None);
        assert_eq!(on_input(b"n", 5), None);
        assert_eq!(on_input(b"o", 6), None);
        assert_eq!(on_input(b"\x7f", 7), None);
        assert_eq!(on_input(b"\x7f", 8), Some(4));
        assert_eq!(on_input(b"\x7f", 9), None);
        assert_eq!(on_input(PASTE, 10), None);
        assert_eq!(on_input(b"\r", 11), None);
    }
}
