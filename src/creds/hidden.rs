//! Credentials' values replaced in what is shown: in a voice agent's answers
//! (`agora::Values`) and in the output of a command run with them (`run`).
//! A value is found as it is, not in another encoding, and without the
//! newlines at its end: a shell's `$(…)` and many programs drop them.
use std::cmp::Reverse;

use zeroize::Zeroizing;

/// The values, the longest first, each with what stands in its place.
pub struct Hidden(Vec<(Zeroizing<String>, String)>);

impl Hidden {
    /// `values`: an empty one has nothing to hide.
    pub fn new(mut values: Vec<(Zeroizing<String>, String)>) -> Self {
        for (value, _) in &mut values {
            let end = value.trim_end_matches(['\r', '\n']).len();
            value.truncate(end);
        }
        values.retain(|(value, _)| !value.is_empty());
        values.sort_by_key(|(value, _)| Reverse(value.len()));
        Self(values)
    }

    /// `text` with each value in it replaced, the longest where one is part
    /// of another, and none looked for in what was put there; and how much
    /// of `text` that covers. With `more` to come it stops where a value may
    /// have been cut off, for the rest to be given again with what follows.
    pub fn pass(&self, text: &[u8], more: bool) -> (Vec<u8>, usize) {
        let mut out = Vec::with_capacity(text.len());
        let mut at = 0;
        while at < text.len() {
            let rest = &text[at..];
            let cut = |v: &[u8]| v.len() > rest.len() && v.starts_with(rest);
            if more && self.0.iter().any(|(v, _)| cut(v.as_bytes())) {
                break;
            }
            match self.0.iter().find(|(v, _)| rest.starts_with(v.as_bytes())) {
                Some((value, shown)) => {
                    out.extend_from_slice(shown.as_bytes());
                    at += value.len();
                }
                None => {
                    out.push(rest[0]);
                    at += 1;
                }
            }
        }
        (out, at)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hidden(values: &[(&str, &str)]) -> Hidden {
        let own = |(value, shown): &(&str, &str)| (value.to_string().into(), shown.to_string());
        Hidden::new(values.iter().map(own).collect())
    }

    /// `text` as it is passed on when it comes in `pieces`.
    fn streamed(hidden: &Hidden, pieces: &[&[u8]]) -> String {
        let (mut shown, mut held) = (Vec::new(), Vec::new());
        for (i, piece) in pieces.iter().enumerate() {
            held.extend_from_slice(piece);
            let (out, done) = hidden.pass(&held, i + 1 < pieces.len());
            shown.extend(out);
            held.drain(..done);
        }
        assert!(held.is_empty());
        String::from_utf8(shown).unwrap()
    }

    /// Wherever the reads cut the output, in two or byte by byte, it is
    /// passed on the same: each value replaced, the longer of two that begin
    /// alike, one that begins inside a start that wasn't one, and the start
    /// of one at the very end as it is.
    #[test]
    fn a_value_is_hidden_wherever_a_read_cuts_it() {
        let values = [
            ("abab", "[A]"),
            ("ababcd", "[LONG]"),
            ("bx", "[B]"),
            ("", "[EMPTY]"),
        ];
        let values = hidden(&values);
        for (text, shown) in [
            ("abab", "[A]"),
            ("xababcdabab\n", "x[LONG][A]\n"),
            ("ababce ababab", "[A]ce [A]ab"),
            ("abx abaabab", "a[B] aba[A]"),
            ("ends in aba", "ends in aba"),
            ("né ababcd é", "né [LONG] é"),
            ("", ""),
        ] {
            let bytes = text.as_bytes();
            for cut in 0..=bytes.len() {
                let (one, two) = bytes.split_at(cut);
                assert_eq!(streamed(&values, &[one, two]), shown, "{text:?} at {cut}");
            }
            let each: Vec<&[u8]> = bytes.chunks(1).chain([&[][..]]).collect();
            assert_eq!(streamed(&values, &each), shown, "{text:?}");
        }
    }

    /// The newlines at a value's end aren't part of what is looked for, and
    /// are passed on where they are; one that is nothing else hides nothing.
    #[test]
    fn a_value_is_hidden_without_the_newlines_at_its_end() {
        let values = hidden(&[
            ("one\ntwo\n", "[KEY]"),
            ("dos\r\n", "[DOS]"),
            ("\n", "[END]"),
        ]);
        for (text, shown) in [
            ("one\ntwo\n", "[KEY]\n"),
            ("one\ntwo and more\n", "[KEY] and more\n"),
            ("dos dos\r\none\n", "[DOS] [DOS]\r\none\n"),
        ] {
            assert_eq!(streamed(&values, &[text.as_bytes()]), shown);
        }
    }

    /// Only what may be a value's start waits for more.
    #[test]
    fn a_prompt_isnt_held_back() {
        let values = hidden(&[("sk-1", "[KEY]")]);
        assert_eq!(values.pass(b"Name? ", true), (b"Name? ".to_vec(), 6));
        assert_eq!(values.pass(b"Name? sk", true), (b"Name? ".to_vec(), 6));
    }
}
