//! A host's identity as people and relays see it (designs/atem-identity.md;
//! owner decision 2026-12-16): its `atem_id`, ASCII only, and its
//! `display_name`, any script.
//!
//! - **`atem_id`** is the relay room id and, once pinned, the host's
//!   `atem_device_id` in the signed device list. [`atem_id_ok`] is its one
//!   rule: the device list's id rule ([`crate::membership::entry::id_ok`]:
//!   1 to 128 bytes of `[A-Za-z0-9._:-]`), in the relay room's own charset,
//!   `[A-Za-z0-9-]` (the relay keeps only those ASCII characters of an id,
//!   so a `.`, `_` or `:` would name another room than the host's). Every
//!   id Atem builds is one; a stored id that isn't is replaced (no non-ASCII
//!   id is kept: a host that had one pairs again).
//! - **`display_name`** is what a person calls the host: any script, emoji
//!   included. [`DisplayName::new`] is its one rule, for the host that
//!   sets it and every app that shows it:
//!   1. NFC (Unicode 18.0.0, the framing module's data);
//!   2. White_Space trimmed at both ends ([`crate::session::framing::is_white_space`]);
//!   3. nothing left: `blank`;
//!   4. a character of General Category Cc (`control`), Cf (`format`: bidi
//!      overrides, zero-width characters), Zl or Zp (`separator`) or Co
//!      (`private_use`), the first such character deciding;
//!   5. more than [`MAX_DISPLAY_NAME_CHARS`] Unicode scalar values:
//!      `too_long`.
//!
//!   On the wire a name is always its canonical form: what
//!   [`DisplayName::new`] gives back for it unchanged
//!   ([`DisplayName::read`]). **Atem's proposal, for Astation's
//!   agreement** (the r9 welcome's `display_name`, the pairing `auth`'s);
//!   vectors `designs/protocol/fixtures/session/identity-v1.json`.
use std::fmt;

use unicode_normalization::UnicodeNormalization;
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use crate::session::framing::is_white_space;

/// Whether `id` is an `atem_id`: the device list's id rule
/// ([`crate::membership::entry::id_ok`], 1 to 128 bytes) in the relay
/// room's charset, `[A-Za-z0-9-]`.
pub fn atem_id_ok(id: &str) -> bool {
    crate::membership::entry::id_ok(id)
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A display name is at most this many Unicode scalar values (after NFC
/// and trimming).
pub const MAX_DISPLAY_NAME_CHARS: usize = 64;

/// Why a text isn't a display name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayNameRefusal {
    /// Empty, or nothing but White_Space.
    Blank,
    /// A control character (General Category Cc).
    Control(char),
    /// A format character (Cf): a bidi override, a zero-width character.
    Format(char),
    /// A line or paragraph separator (Zl, Zp).
    Separator(char),
    /// A private-use character (Co).
    PrivateUse(char),
    /// More than [`MAX_DISPLAY_NAME_CHARS`] scalar values.
    TooLong,
}

impl DisplayNameRefusal {
    /// Every code, in the rule's order.
    pub const CODES: [&'static str; 6] = [
        "blank",
        "control",
        "format",
        "separator",
        "private_use",
        "too_long",
    ];

    /// The refusal's code, as the vectors name it.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Blank => "blank",
            Self::Control(_) => "control",
            Self::Format(_) => "format",
            Self::Separator(_) => "separator",
            Self::PrivateUse(_) => "private_use",
            Self::TooLong => "too_long",
        }
    }
}

impl fmt::Display for DisplayNameRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let at = |c: &char| format!("U+{:04X}", u32::from(*c));
        match self {
            Self::Blank => f.write_str("it is empty or only white space"),
            Self::Control(c) => write!(f, "it has a control character ({})", at(c)),
            Self::Format(c) => write!(
                f,
                "it has an invisible format character ({}), such as a bidi override or a zero-width character",
                at(c)
            ),
            Self::Separator(c) => {
                write!(f, "it has a line or paragraph separator ({})", at(c))
            }
            Self::PrivateUse(c) => write!(f, "it has a private-use character ({})", at(c)),
            Self::TooLong => write!(f, "it is longer than {MAX_DISPLAY_NAME_CHARS} characters"),
        }
    }
}

impl std::error::Error for DisplayNameRefusal {}

/// A host's display name: its canonical form (NFC, trimmed), checked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DisplayName(String);

impl DisplayName {
    /// `input` as a display name (the module's rule: NFC, trimmed, then
    /// checked).
    pub fn new(input: &str) -> Result<DisplayName, DisplayNameRefusal> {
        let nfc: String = input.nfc().collect();
        let name = nfc.trim_matches(is_white_space);
        if name.is_empty() {
            return Err(DisplayNameRefusal::Blank);
        }
        if let Some(refusal) = name.chars().find_map(|c| match c.general_category() {
            GeneralCategory::Control => Some(DisplayNameRefusal::Control(c)),
            GeneralCategory::Format => Some(DisplayNameRefusal::Format(c)),
            GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator => {
                Some(DisplayNameRefusal::Separator(c))
            }
            GeneralCategory::PrivateUse => Some(DisplayNameRefusal::PrivateUse(c)),
            _ => None,
        }) {
            return Err(refusal);
        }
        if name.chars().count() > MAX_DISPLAY_NAME_CHARS {
            return Err(DisplayNameRefusal::TooLong);
        }
        Ok(DisplayName(name.to_owned()))
    }

    /// A display name as it travels: only its canonical form (`text` is
    /// what [`new`](Self::new) gives back for it, unchanged); anything else
    /// is `None`.
    pub fn read(text: &str) -> Option<DisplayName> {
        DisplayName::new(text).ok().filter(|name| name.0 == text)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl fmt::Display for DisplayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for DisplayName {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_atem_id_is_the_lists_id_rule_in_the_relays_charset() {
        for id in [
            "Genie-dc1649f-956631ec",
            "mbp-e29b41d4a-550e8400",
            "a",
            "-",
            "0",
            &"h".repeat(128),
        ] {
            assert!(atem_id_ok(id), "{id}");
        }
        for id in [
            "",
            &"h".repeat(129),
            "私のパソコン端末-e29b-550e8400",
            "café-e29b-550e8400",
            "host.lan-550e8400",
            "host_1-550e8400",
            "host:1-550e8400",
            "host 1",
            "host/1",
            "host+1",
            "host\n1",
        ] {
            assert!(!atem_id_ok(id), "{id:?}");
        }
    }

    #[test]
    fn a_display_name_keeps_any_script() {
        for name in [
            "Genie",
            "私のパソコン端末",
            "내컴퓨터",
            "我的电脑 🚀",
            "Brent’s MacBook Pro",
            "Ωμέγα",
            "مرحبا",
            "a b",
            "x",
            "ㅤ", // U+3164 isn't White_Space: it reads
        ] {
            let read = DisplayName::new(name).unwrap();
            assert_eq!(read.as_str(), name);
            assert_eq!(DisplayName::read(name), Some(read));
        }
    }

    #[test]
    fn a_display_name_is_nfc_and_trimmed() {
        let cases = [
            ("e\u{301}cole", "\u{e9}cole"),
            ("  Genie  ", "Genie"),
            ("\u{3000}端末\u{3000}", "端末"),
            ("\t\nGenie\r\n", "Genie"),
            ("\u{2028}Genie\u{2029}", "Genie"),
            ("\u{85}Genie\u{a0}", "Genie"),
            // An inner space stays, as written.
            ("a  b", "a  b"),
            ("a\u{3000}b", "a\u{3000}b"),
        ];
        for (input, name) in cases {
            assert_eq!(DisplayName::new(input).unwrap().as_str(), name, "{input:?}");
            if input != name {
                assert_eq!(DisplayName::read(input), None, "{input:?} isn't canonical");
            }
            assert!(DisplayName::read(name).is_some(), "{name:?}");
        }
    }

    #[test]
    fn a_display_name_refuses_what_it_names() {
        use DisplayNameRefusal::*;
        let cases = [
            ("", Blank),
            ("   ", Blank),
            ("\u{3000}\t\u{2028}", Blank),
            ("a\u{7}b", Control('\u{7}')),
            ("a\tb", Control('\t')),
            ("a\u{1b}[31mb", Control('\u{1b}')),
            ("a\u{7f}", Control('\u{7f}')),
            ("evil\u{202e}gpj", Format('\u{202e}')),
            ("zero\u{200b}width", Format('\u{200b}')),
            ("bom\u{feff}", Format('\u{feff}')),
            ("a\u{2028}b", Separator('\u{2028}')),
            ("a\u{2029}b", Separator('\u{2029}')),
            ("pua\u{e000}", PrivateUse('\u{e000}')),
            ("pua\u{f0000}", PrivateUse('\u{f0000}')),
            (&"名".repeat(65), TooLong),
            // The first offending character decides; the length last.
            ("a\u{200b}b\u{7}", Format('\u{200b}')),
            (&format!("{}\u{7}", "a".repeat(70)), Control('\u{7}')),
        ];
        for (input, refusal) in cases {
            assert_eq!(DisplayName::new(input), Err(refusal), "{input:?}");
            assert_eq!(DisplayName::read(input), None, "{input:?}");
        }
        assert!(DisplayName::new(&"名".repeat(64)).is_ok());
        assert!(DisplayName::new(&format!(" {} ", "名".repeat(64))).is_ok());
        // Counted in scalar values after NFC: 64 decomposed é are 64.
        assert!(DisplayName::new(&"e\u{301}".repeat(64)).is_ok());
        // An emoji ZWJ sequence: ZWJ is Cf, so the rule refuses it, as it
        // does every zero-width character. A single emoji, with its
        // variation selector (Mn) or skin tone (Sk), reads.
        assert_eq!(DisplayName::new("👨\u{200d}💻"), Err(Format('\u{200d}')));
        for emoji in ["🚀", "❤\u{fe0f}", "👍\u{1f3fd}", "🇯🇵"] {
            assert!(DisplayName::read(emoji).is_some(), "{emoji}");
        }
    }

    #[test]
    fn every_refusal_has_its_code_and_a_reason() {
        use DisplayNameRefusal::*;
        let all = [
            Blank,
            Control('\u{7}'),
            Format('\u{202e}'),
            Separator('\u{2028}'),
            PrivateUse('\u{e000}'),
            TooLong,
        ];
        assert_eq!(
            all.iter().map(DisplayNameRefusal::code).collect::<Vec<_>>(),
            DisplayNameRefusal::CODES
        );
        assert_eq!(
            Control('\u{7}').to_string(),
            "it has a control character (U+0007)"
        );
        assert_eq!(
            Format('\u{202e}').to_string(),
            "it has an invisible format character (U+202E), such as a bidi override or a zero-width character"
        );
        assert_eq!(TooLong.to_string(), "it is longer than 64 characters");
        assert_eq!(Blank.to_string(), "it is empty or only white space");
    }
}
