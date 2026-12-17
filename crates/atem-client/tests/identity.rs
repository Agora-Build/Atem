//! `designs/protocol/fixtures/session/identity-v1.json`: a host's identity
//! as the shared core checks it (designs/atem-identity.md; owner decision
//! 2026-12-16): the `atem_id` rule (`identity::atem_id_ok`, ASCII only)
//! and the `display_name` rule (`identity::DisplayName`: NFC, trimmed,
//! 1-64 scalar values, no Cc, Cf, Zl, Zp or Co), each case's expected
//! result written here by hand.
//!
//! `write_identity_vectors` (ignored) writes the file from
//! `identity_vectors`. The other tests read the file: that it is what the
//! generator makes now, and that the core reads every case as it says. The
//! Swift, Kotlin and WASM suites and the FFI's own test run the same file
//! through `atem_id_ok` and `display_name_check`;
//! `scripts/check-r9-vectors.py` checks it with readers of its own.
mod support;

use atem_client::identity::{DisplayName, DisplayNameRefusal, MAX_DISPLAY_NAME_CHARS, atem_id_ok};
use serde_json::{Value, json};
use support::{fixtures_dir, load};

const FILE: &str = "session/identity-v1";

const NOTE: &str = "A host's identity as the shared core checks it (designs/atem-identity.md; owner decision 2026-12-16; the display_name and its rule are Atem's proposal, for Astation's agreement). atem_id: valid iff 1-128 bytes of [A-Za-z0-9-] (the device list's id rule, 1-128 bytes of [A-Za-z0-9._:-], in the relay room's charset; ASCII only). display_name: the input NFC-normalized (Unicode 18.0.0), then White_Space trimmed at both ends; refused blank when nothing is left or every character shows as nothing (White_Space, Cf, a variation selector U+180B-U+180D, U+180F, U+FE00-U+FE0F, U+E0100-U+E01EF, an Other_Default_Ignorable_Code_Point U+034F, U+115F-U+1160, U+17B4-U+17B5, U+2065, U+3164, U+FFA0, U+FFF0-U+FFF8, U+E0000, U+E0002-U+E001F, U+E0080-U+E00FF, U+E01F0-U+E0FFF, or U+2800), else at the first character of General Category Cc (control), Cf (format), Zl or Zp (separator) or Co (private_use), with that character as at (U+XXXX), the joiners where they belong excepted (owner's rulings 2026-12-17): U+200D and U+200C only between two visible characters (not first, last, doubled, or beside White_Space, a Cf, a default-ignorable, a variation selector or a combining mark Mn/Me; before it, variation selectors and combining marks are skipped to their base), the tag characters U+E0020-U+E007F only in a flag tag sequence (U+1F3F4, one or more of U+E0020-U+E007E, then U+E007F); every other Cf (the bidi controls, U+200B, U+2060, U+FEFF among them) refused. Every character in these vectors is assigned, or reserved default-ignorable, in Unicode 15.0, so a checker on older Unicode data (Python 3.12's unicodedata is 15.0.0) agrees with the 18.0.0 rule, else too_long beyond 64 Unicode scalar values; otherwise display_name is the name. wire: whether the input is a name as it travels (the r9 welcome's display_name, the pairing auth's): exactly its own display_name.";

/// A display-name case read as `name`.
fn reads(case: &str, input: &str, name: &str) -> Value {
    json!({"name": case, "input": input, "display_name": name, "wire": input == name})
}

/// A display-name case refused with `code` (at `at`, for a character).
fn refused(case: &str, input: &str, code: &str, at: Option<char>) -> Value {
    let at = at.map(|c| format!("U+{:04X}", u32::from(c)));
    json!({"name": case, "input": input, "refused": code, "at": at, "wire": false})
}

fn identity_vectors() -> Value {
    let id = |name: &str, id: &str, valid: bool| json!({"name": name, "id": id, "valid": valid});
    let atem_ids = vec![
        id("built_short_host", "mbp-e29b41d4a-550e8400", true),
        id("built_long_host", "MacBook-Prol-550e8400", true),
        id("built_no_host", "e29b41d4a716-550e8400", true),
        id("one_letter", "a", true),
        id("a_hyphen", "-", true),
        id("128_bytes", &"h".repeat(128), true),
        id("empty", "", false),
        id("129_bytes", &"h".repeat(129), false),
        id("cjk", "私のパソコン端末-e29b-550e8400", false),
        id("hangul", "내컴퓨터-e29b41d4-550e8400", false),
        id("latin_accent", "café-e29b41d4-550e8400", false),
        id("a_dot", "host.lan-550e8400", false),
        id("an_underscore", "host_1-550e8400", false),
        id("a_colon", "host:1-550e8400", false),
        id("a_space", "host 1", false),
        id("a_slash", "host/1", false),
        id("a_plus", "host+1", false),
        id("a_newline", "host\n1", false),
    ];
    let max = "名".repeat(MAX_DISPLAY_NAME_CHARS);
    let over = "名".repeat(MAX_DISPLAY_NAME_CHARS + 1);
    let names = vec![
        reads("ascii", "Genie", "Genie"),
        reads("japanese", "私のパソコン端末", "私のパソコン端末"),
        reads("korean", "내컴퓨터", "내컴퓨터"),
        reads("chinese_and_emoji", "我的电脑 🚀", "我的电脑 🚀"),
        reads("greek", "Ωμέγα", "Ωμέγα"),
        reads("arabic", "مرحبا", "مرحبا"),
        reads(
            "an_apostrophe",
            "Brent’s MacBook Pro",
            "Brent’s MacBook Pro",
        ),
        reads("emoji_variation_selector", "❤\u{fe0f}", "❤\u{fe0f}"),
        reads("emoji_skin_tone", "👍\u{1f3fd}", "👍\u{1f3fd}"),
        reads("flag", "🇯🇵", "🇯🇵"),
        reads("emoji_zwj_sequence", "👨\u{200d}💻", "👨\u{200d}💻"),
        reads(
            "emoji_zwj_rainbow_flag",
            "🏳\u{fe0f}\u{200d}🌈",
            "🏳\u{fe0f}\u{200d}🌈",
        ),
        reads(
            "subdivision_flag_tag_sequence",
            "🏴\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
            "🏴\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
        ),
        reads(
            "persian_zero_width_non_joiner",
            "خانه\u{200c}ی من",
            "خانه\u{200c}ی من",
        ),
        reads(
            "an_emoji_zwj_sequence_with_a_skin_tone",
            "👩\u{1f3fd}\u{200d}💻",
            "👩\u{1f3fd}\u{200d}💻",
        ),
        reads(
            "a_subdivision_flag_beside_text",
            "Genie 🏴\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
            "Genie 🏴\u{e0067}\u{e0062}\u{e0073}\u{e0063}\u{e0074}\u{e007f}",
        ),
        reads("a_filler_beside_text", "\u{3164}Genie", "\u{3164}Genie"),
        reads(
            "combining_marks_within_the_bound",
            &format!("a{}", "\u{301}".repeat(63)),
            &format!("\u{e1}{}", "\u{301}".repeat(62)),
        ),
        reads(
            "a_name_and_an_emoji_sequence",
            "Brent 👨\u{200d}💻",
            "Brent 👨\u{200d}💻",
        ),
        reads("inner_spaces_kept", "a  b", "a  b"),
        reads("inner_ideographic_space_kept", "a\u{3000}b", "a\u{3000}b"),
        reads("one_character", "x", "x"),
        reads("64_characters", &max, &max),
        reads("nfc", "e\u{301}cole", "\u{e9}cole"),
        reads("nfc_hangul_jamo", "\u{1100}\u{1161}", "\u{ac00}"),
        reads(
            "64_decomposed_characters",
            &"e\u{301}".repeat(MAX_DISPLAY_NAME_CHARS),
            &"\u{e9}".repeat(MAX_DISPLAY_NAME_CHARS),
        ),
        reads("trimmed_spaces", "  Genie  ", "Genie"),
        reads("trimmed_ideographic_space", "\u{3000}端末\u{3000}", "端末"),
        reads("trimmed_tab_and_newlines", "\t\nGenie\r\n", "Genie"),
        reads("trimmed_separators", "\u{2028}Genie\u{2029}", "Genie"),
        reads("trimmed_nel_and_nbsp", "\u{85}Genie\u{a0}", "Genie"),
        reads("trimmed_then_64", &format!(" {max} "), &max),
        refused("empty", "", "blank", None),
        refused("only_spaces", "   ", "blank", None),
        refused("only_white_space", "\u{3000}\t\u{2028}", "blank", None),
        refused("a_bell", "a\u{7}b", "control", Some('\u{7}')),
        refused("an_inner_tab", "a\tb", "control", Some('\t')),
        refused(
            "an_escape_sequence",
            "a\u{1b}[31mb",
            "control",
            Some('\u{1b}'),
        ),
        refused("a_delete", "a\u{7f}", "control", Some('\u{7f}')),
        refused("a_c1_control", "a\u{9b}b", "control", Some('\u{9b}')),
        refused(
            "a_bidi_override",
            "evil\u{202e}gpj",
            "format",
            Some('\u{202e}'),
        ),
        refused("a_bidi_isolate", "a\u{2066}b", "format", Some('\u{2066}')),
        refused(
            "a_zero_width_space",
            "zero\u{200b}width",
            "format",
            Some('\u{200b}'),
        ),
        refused(
            "a_left_to_right_mark",
            "a\u{200e}b",
            "format",
            Some('\u{200e}'),
        ),
        refused(
            "a_right_to_left_mark",
            "a\u{200f}b",
            "format",
            Some('\u{200f}'),
        ),
        refused(
            "an_arabic_letter_mark",
            "a\u{61c}b",
            "format",
            Some('\u{61c}'),
        ),
        refused("a_bidi_embedding", "a\u{202a}b", "format", Some('\u{202a}')),
        refused(
            "a_pop_directional_isolate",
            "a\u{2069}b",
            "format",
            Some('\u{2069}'),
        ),
        refused("a_word_joiner", "a\u{2060}b", "format", Some('\u{2060}')),
        refused("a_language_tag", "a\u{e0001}b", "format", Some('\u{e0001}')),
        refused("only_joiners", "\u{200d}\u{200c}", "blank", None),
        refused("only_a_hangul_filler", "\u{3164}", "blank", None),
        refused("only_a_variation_selector", "\u{fe0f}", "blank", None),
        refused("only_a_grapheme_joiner", "\u{34f}", "blank", None),
        refused("only_a_braille_blank", "\u{2800}", "blank", None),
        refused("only_hangul_fillers", "\u{115f}\u{1160}", "blank", None),
        refused("only_a_supplementary_selector", "\u{e0100}", "blank", None),
        refused(
            "only_unassigned_ignorables",
            "\u{2065}\u{e0080}",
            "blank",
            None,
        ),
        refused("a_zwj_last", "Genie\u{200d}", "format", Some('\u{200d}')),
        refused("a_zwj_first", "\u{200d}Genie", "format", Some('\u{200d}')),
        refused(
            "a_zwj_doubled",
            "a\u{200d}\u{200d}b",
            "format",
            Some('\u{200d}'),
        ),
        refused(
            "a_zwj_before_a_space",
            "a\u{200d} b",
            "format",
            Some('\u{200d}'),
        ),
        refused(
            "a_zwj_before_a_mark",
            "a\u{200d}\u{301}b",
            "format",
            Some('\u{200d}'),
        ),
        refused("a_zwnj_last", "Genie\u{200c}", "format", Some('\u{200c}')),
        refused("a_stray_tag", "Genie\u{e0041}", "format", Some('\u{e0041}')),
        refused(
            "a_stray_cancel_tag",
            "Genie\u{e007f}",
            "format",
            Some('\u{e007f}'),
        ),
        refused(
            "a_flag_tag_sequence_not_ended",
            "🏴\u{e0067}\u{e0062}",
            "format",
            Some('\u{e0067}'),
        ),
        refused(
            "tags_without_the_flag",
            "x\u{e0067}\u{e0062}\u{e007f}",
            "format",
            Some('\u{e0067}'),
        ),
        refused(
            "only_tag_characters",
            "\u{e0067}\u{e0062}\u{e007f}",
            "blank",
            None,
        ),
        refused(
            "a_byte_order_mark",
            "bom\u{feff}",
            "format",
            Some('\u{feff}'),
        ),
        refused(
            "a_soft_hyphen",
            "soft\u{ad}hyphen",
            "format",
            Some('\u{ad}'),
        ),
        refused(
            "a_line_separator",
            "a\u{2028}b",
            "separator",
            Some('\u{2028}'),
        ),
        refused(
            "a_paragraph_separator",
            "a\u{2029}b",
            "separator",
            Some('\u{2029}'),
        ),
        refused(
            "private_use",
            // U+E001, not U+E000: the Swift suite uses U+E000 as its
            // stand-in for U+FEFF and refuses a vector file that holds it.
            "pua\u{e001}",
            "private_use",
            Some('\u{e001}'),
        ),
        refused(
            "private_use_plane_15",
            "pua\u{f0000}",
            "private_use",
            Some('\u{f0000}'),
        ),
        refused("65_characters", &over, "too_long", None),
        refused(
            "first_offender_decides",
            "a\u{200b}b\u{7}",
            "format",
            Some('\u{200b}'),
        ),
        refused(
            "a_character_before_the_length",
            &format!("{}\u{7}", "a".repeat(70)),
            "control",
            Some('\u{7}'),
        ),
    ];
    json!({
        "name": FILE,
        "kind": "vectors",
        "requires": "identity",
        "note": NOTE,
        "unicode_version": "18.0.0",
        "max_display_name_chars": MAX_DISPLAY_NAME_CHARS,
        "atem_id": atem_ids,
        "display_name": names,
    })
}

#[test]
#[ignore = "writes the identity vectors"]
fn write_identity_vectors() {
    let mut text = serde_json::to_string_pretty(&identity_vectors()).unwrap();
    text.push('\n');
    let path = fixtures_dir().join(format!("{FILE}.json"));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

#[test]
fn identity_file_is_what_the_generator_makes() {
    assert_eq!(
        load(FILE),
        identity_vectors(),
        "regenerate with write_identity_vectors"
    );
}

#[test]
fn atem_ids_read_as_the_vectors_say() {
    let file = load(FILE);
    let cases = file["atem_id"].as_array().unwrap();
    for case in cases {
        let id = case["id"].as_str().unwrap();
        assert_eq!(atem_id_ok(id), case["valid"] == true, "{}", case["name"]);
    }
    assert!(cases.iter().any(|c| c["valid"] == true));
    assert!(cases.iter().any(|c| c["valid"] == false));
}

#[test]
fn display_names_read_as_the_vectors_say() {
    let file = load(FILE);
    let (major, minor, patch) = atem_client::session::framing::UNICODE_VERSION;
    assert_eq!(file["unicode_version"], format!("{major}.{minor}.{patch}"));
    let cases = file["display_name"].as_array().unwrap();
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let input = case["input"].as_str().unwrap();
        match DisplayName::new(input) {
            Ok(read) => {
                assert_eq!(read.as_str(), case["display_name"], "{name}");
                assert!(case.get("refused").is_none(), "{name}");
            }
            Err(refusal) => {
                assert_eq!(refusal.code(), case["refused"], "{name}");
                let at = match refusal {
                    DisplayNameRefusal::Control(c)
                    | DisplayNameRefusal::Format(c)
                    | DisplayNameRefusal::Separator(c)
                    | DisplayNameRefusal::PrivateUse(c) => json!(format!("U+{:04X}", u32::from(c))),
                    DisplayNameRefusal::Blank | DisplayNameRefusal::TooLong => Value::Null,
                };
                assert_eq!(at, case["at"], "{name}");
            }
        }
        assert_eq!(
            DisplayName::read(input).is_some(),
            case["wire"] == true,
            "{name}: wire"
        );
    }
    // Every refusal code, and names that read as they are and as changed.
    for code in DisplayNameRefusal::CODES {
        assert!(cases.iter().any(|c| c["refused"] == code), "{code}");
    }
    assert!(cases.iter().any(|c| c["wire"] == true));
    assert!(
        cases
            .iter()
            .any(|c| c.get("display_name").is_some() && c["wire"] == false)
    );
}

/// No shared vector file holds U+E000: the Swift conformance suite uses it
/// as its stand-in for U+FEFF (NSString drops a leading byte order mark)
/// and refuses a file that holds it, so a case that needs a private-use
/// character takes another one (U+E001). Caught here, not only on macOS.
#[test]
fn no_vector_file_holds_the_swift_stand_in() {
    fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|e| e == "json") {
                let bytes = std::fs::read(&path).unwrap();
                if bytes.windows(3).any(|w| w == [0xEE, 0x80, 0x80]) {
                    found.push(path.display().to_string());
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(&support::fixtures_dir(), &mut found);
    assert!(found.is_empty(), "U+E000 in {found:?}");
}
