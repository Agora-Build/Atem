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
//!   3. nothing left, or nothing a reader would see (every character
//!      [`is_blank_like`]: White_Space, a format character, a variation
//!      selector, another default-ignorable code point, U+2800 BRAILLE
//!      PATTERN BLANK): `blank`;
//!   4. a character of General Category Cc (`control`), Cf (`format`), Zl
//!      or Zp (`separator`) or Co (`private_use`), the first such character
//!      deciding; except the format characters real text needs, each only
//!      where it belongs (owner's rulings, 2026-12-17): U+200D ZERO WIDTH
//!      JOINER (emoji ZWJ sequences such as 👨‍💻) and U+200C ZERO WIDTH
//!      NON-JOINER (Persian and Indic scripts), each only between two
//!      visible characters (never first, last, doubled or beside white
//!      space; before it, a variation selector or combining mark counts
//!      with its base), and the tag characters U+E0020–U+E007F only in a
//!      flag tag sequence (U+1F3F4, then U+E0020–U+E007E, ended by U+E007F
//!      CANCEL TAG: subdivision flags such as 🏴󠁧󠁢󠁳󠁣󠁴󠁿). Every other Cf stays
//!      refused: the bidi controls (U+061C, U+200E, U+200F, U+202A–U+202E,
//!      U+2066–U+2069), U+200B, U+2060, U+FEFF among them;
//!   5. more than [`MAX_DISPLAY_NAME_CHARS`] Unicode scalar values:
//!      `too_long`.
//!
//!   Combining marks aren't counted apart: within the 64 scalar values a
//!   base may carry many (a UI clips what it shows). Names aren't unique,
//!   and two may look alike: an app shows the `atem_id` beside the name
//!   wherever a host is chosen (designs/atem-identity.md).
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

/// The format (Cf) characters a display name may hold, each only where it
/// belongs ([`DisplayName::new`]'s step 4): U+200C ZERO WIDTH NON-JOINER
/// (Persian, Indic scripts), U+200D ZERO WIDTH JOINER (emoji ZWJ
/// sequences) and the tag characters U+E0020–U+E007F (subdivision flags).
/// Owner's ruling, 2026-12-17.
pub fn is_joiner(c: char) -> bool {
    matches!(c, '\u{200c}' | '\u{200d}' | '\u{e0020}'..='\u{e007f}')
}

/// A variation selector (U+180B–U+180D, U+180F, U+FE00–U+FE0F,
/// U+E0100–U+E01EF).
pub(crate) fn is_variation_selector(c: char) -> bool {
    matches!(c, '\u{180b}'..='\u{180d}' | '\u{180f}' | '\u{fe00}'..='\u{fe0f}' | '\u{e0100}'..='\u{e01ef}')
}

/// Other_Default_Ignorable_Code_Point (Unicode's PropList; fillers and
/// reserved ignorables, unassigned ones included).
fn is_other_default_ignorable(c: char) -> bool {
    matches!(
        c,
        '\u{34f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}'
            | '\u{2065}'
            | '\u{3164}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{e0000}'
            | '\u{e0002}'..='\u{e001f}'
            | '\u{e0080}'..='\u{e00ff}'
            | '\u{e01f0}'..='\u{e0fff}'
    )
}

/// Whether `c` shows as nothing: White_Space, a format character (Cf), a
/// variation selector, another default-ignorable code point, or U+2800
/// BRAILLE PATTERN BLANK. A name of nothing else is `blank`.
pub fn is_blank_like(c: char) -> bool {
    is_white_space(c)
        || c.general_category() == GeneralCategory::Format
        || is_variation_selector(c)
        || is_other_default_ignorable(c)
        || c == '\u{2800}'
}

/// A combining mark (Mn, Me) or a variation selector: it belongs to the
/// character before it.
pub(crate) fn is_attached(c: char) -> bool {
    is_variation_selector(c)
        || matches!(
            c.general_category(),
            GeneralCategory::NonspacingMark | GeneralCategory::EnclosingMark
        )
}

/// A character a joiner may stand beside: one a reader sees (not blank-like,
/// not attached to another).
pub(crate) fn is_visible(c: char) -> bool {
    !is_blank_like(c) && !is_attached(c)
}

/// Whether the joiner at `i` stands where it belongs: ZWJ and ZWNJ between
/// two visible characters (the one before found past any marks attached to
/// it), a tag character inside a flag tag sequence (`tags[i]`).
pub(crate) fn joiner_in_place(chars: &[char], tags: &[bool], i: usize) -> bool {
    match chars[i] {
        '\u{200c}' | '\u{200d}' => {
            let before = chars[..i].iter().rev().find(|c| !is_attached(**c));
            let after = chars.get(i + 1);
            before.is_some_and(|c| is_visible(*c)) && after.is_some_and(|c| is_visible(*c))
        }
        _ => tags[i],
    }
}

/// Which positions hold a flag tag sequence's tags: U+1F3F4 WAVING BLACK
/// FLAG, then one or more of U+E0020–U+E007E, ended by U+E007F CANCEL TAG.
pub(crate) fn tag_sequences(chars: &[char]) -> Vec<bool> {
    let mut tags = vec![false; chars.len()];
    for (i, c) in chars.iter().enumerate() {
        if *c != '\u{1f3f4}' {
            continue;
        }
        let mut j = i + 1;
        while chars
            .get(j)
            .is_some_and(|c| ('\u{e0020}'..='\u{e007e}').contains(c))
        {
            j += 1;
        }
        if j > i + 1 && chars.get(j) == Some(&'\u{e007f}') {
            tags[i + 1..=j].fill(true);
        }
    }
    tags
}

/// Why a text isn't a display name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayNameRefusal {
    /// Empty, or nothing a reader would see ([`is_blank_like`]).
    Blank,
    /// A control character (General Category Cc).
    Control(char),
    /// A format character (Cf) other than a joiner where it belongs
    /// ([`is_joiner`]): a bidi control, a zero-width space, a word joiner,
    /// a byte order mark, a ZWJ at an end or doubled, a stray tag.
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
            Self::Blank => f.write_str(
                "it is empty or shows nothing (only white space or invisible characters)",
            ),
            Self::Control(c) => write!(f, "it has a control character ({})", at(c)),
            Self::Format(c) => write!(
                f,
                "it has an invisible format character ({}), such as a bidi control or a zero-width space",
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
        if name.chars().all(is_blank_like) {
            return Err(DisplayNameRefusal::Blank);
        }
        let chars: Vec<char> = name.chars().collect();
        let tags = tag_sequences(&chars);
        for (i, &c) in chars.iter().enumerate() {
            let refusal = match c.general_category() {
                GeneralCategory::Control => DisplayNameRefusal::Control(c),
                GeneralCategory::Format if is_joiner(c) && joiner_in_place(&chars, &tags, i) => {
                    continue;
                }
                GeneralCategory::Format => DisplayNameRefusal::Format(c),
                GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator => {
                    DisplayNameRefusal::Separator(c)
                }
                GeneralCategory::PrivateUse => DisplayNameRefusal::PrivateUse(c),
                _ => continue,
            };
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
            "ㅤGenie", // U+3164 (a filler) beside text reads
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
        // Emoji, with a variation selector (Mn), a skin tone (Sk), ZWJ
        // sequences and tag sequences (the owner's ruling, 2026-12-17), and
        // ZWNJ in Persian, read as they are.
        for name in [
            "🚀",
            "❤\u{fe0f}",
            "👍\u{1f3fd}",
            "🇯🇵",
            "👨\u{200d}💻",
            "🏳\u{fe0f}\u{200d}🌈",
            "🏴\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
            "خانه\u{200c}ی من",
        ] {
            assert!(DisplayName::read(name).is_some(), "{name}");
        }
        // Every other format character stays refused.
        for c in [
            '\u{61c}',
            '\u{200e}',
            '\u{200f}',
            '\u{202a}',
            '\u{202b}',
            '\u{202c}',
            '\u{202d}',
            '\u{202e}',
            '\u{2066}',
            '\u{2067}',
            '\u{2068}',
            '\u{2069}',
            '\u{200b}',
            '\u{2060}',
            '\u{feff}',
            '\u{ad}',
            '\u{e0001}',
        ] {
            assert_eq!(DisplayName::new(&format!("a{c}b")), Err(Format(c)), "{c:?}");
        }
        // What shows as nothing is blank: joiners, tags, fillers,
        // variation selectors, a Braille blank, unassigned ignorables.
        for blank in [
            "\u{200d}",
            "\u{200c} \u{200d}",
            "\u{e0067}\u{e007f}",
            "\u{3164}",
            "\u{fe0f}",
            "\u{34f}",
            "\u{2800}",
            "\u{115f}\u{1160}",
            "\u{e0100}",
            "\u{2065}",
            "\u{e0080}",
            "\u{feff}",
        ] {
            assert_eq!(DisplayName::new(blank), Err(Blank), "{blank:?}");
        }
        // A joiner only where it belongs: between two visible characters,
        // tags only in a flag tag sequence.
        for (name, c) in [
            ("Genie\u{200d}", '\u{200d}'),
            ("\u{200d}Genie", '\u{200d}'),
            ("a\u{200d}\u{200d}b", '\u{200d}'),
            ("a\u{200d} b", '\u{200d}'),
            ("a \u{200d}b", '\u{200d}'),
            ("a\u{200d}\u{301}b", '\u{200d}'),
            ("a\u{200d}\u{fe0f}", '\u{200d}'),
            ("Genie\u{200c}", '\u{200c}'),
            ("a\u{200c}\u{200d}b", '\u{200c}'),
            ("Genie\u{e0041}", '\u{e0041}'),
            ("Genie\u{e007f}", '\u{e007f}'),
            ("🏴\u{e0067}\u{e0062}", '\u{e0067}'),
            ("🏴\u{e007f}", '\u{e007f}'),
            ("x\u{e0067}\u{e007f}", '\u{e0067}'),
            ("🏴\u{e0067}\u{e007f}\u{e007f}", '\u{e007f}'),
        ] {
            assert_eq!(DisplayName::new(name), Err(Format(c)), "{name:?}");
        }
        // Before a joiner, a variation selector or a mark goes with its
        // base: 🏳️‍🌈, a skin tone, an accented letter.
        for name in [
            "🏳\u{fe0f}\u{200d}🌈",
            "👩\u{1f3fd}\u{200d}💻",
            "e\u{301}\u{200d}x",
            "🏴\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f} Genie",
        ] {
            assert!(DisplayName::new(name).is_ok(), "{name:?}");
        }
        // Combining marks aren't bounded apart from the 64 scalar values.
        assert!(DisplayName::new(&format!("a{}", "\u{301}".repeat(63))).is_ok());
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
            "it has an invisible format character (U+202E), such as a bidi control or a zero-width space"
        );
        assert_eq!(TooLong.to_string(), "it is longer than 64 characters");
        assert_eq!(
            Blank.to_string(),
            "it is empty or shows nothing (only white space or invisible characters)"
        );
    }
}
