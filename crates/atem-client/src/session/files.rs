//! Files in chat (designs/protocol/atem-session-v1.md §6 "Files"): what a
//! device sends beside a prompt.
//!
//! The app uploads each file first (`file_open`, `file_put` piece by piece,
//! each answered by `file_state`), then names the files in its `submit`
//! (`files`, their ids). An upload that was cut goes on from the `received`
//! that `file_open` answers. `file_drop` removes a file no message named.
//!
//! An own device that hasn't a message's file asks for it piece by piece
//! (`file_get`, answered by `file_data`) and compares the whole with the
//! `digest` the message gives.
//!
//! The rules here are the app's to check before it sends and the host's to
//! enforce (`invalid_request`). A name is only ever shown, and used as one
//! path component on the host.
use serde::{Deserialize, Serialize};
use unicode_normalization::{UnicodeNormalization, is_nfc};
use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};

use super::wire::{is_digest, is_uuid_v4};

/// One file: 50 MB.
pub const MAX_FILE_BYTES: u64 = 50 * 1024 * 1024;
/// Files per message.
pub const MAX_FILES: usize = 10;
/// The bytes one `file_put` or `file_data` carries, before base64.
pub const PIECE_BYTES: usize = 96 * 1024;
pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_MEDIA_TYPE_BYTES: usize = 127;

/// A file as its sender describes it (`file_open`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatFile {
    /// UUID v4, the app's: the same file in one session.
    pub file_id: String,
    pub name: String,
    pub size: u64,
    /// Lowercase hex SHA-256 of the whole file.
    pub digest: String,
    /// As the sender says; shown, never trusted.
    pub media_type: String,
}

impl ChatFile {
    /// Its rules; the error names the field.
    pub fn check(&self) -> Result<(), &'static str> {
        let ok = |good: bool, field| if good { Ok(()) } else { Err(field) };
        ok(is_uuid_v4(&self.file_id), "file_id")?;
        ok(is_file_name(&self.name), "name")?;
        ok(self.size <= MAX_FILE_BYTES, "size")?;
        ok(is_digest(&self.digest), "digest")?;
        ok(is_media_type(&self.media_type), "media_type")
    }
}

/// How far a file is on the host (`file_state`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileState {
    pub file_id: String,
    /// The bytes the host has: where the next piece starts.
    pub received: u64,
    /// The whole file is there and its digest matches.
    pub ready: bool,
}

/// A character no name holds: a control (Cc), an invisible formatting
/// character (Cf: bidirectional overrides, zero-width ones), a line or
/// paragraph separator.
fn hidden(c: char) -> bool {
    matches!(
        c.general_category(),
        GeneralCategory::Control
            | GeneralCategory::Format
            | GeneralCategory::LineSeparator
            | GeneralCategory::ParagraphSeparator
    )
}

/// 1 to 255 bytes in NFC (one spelling, so a path to it survives a program
/// that composes text), no `/`, no hidden character, not `.` or `..`.
pub fn is_file_name(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name != "."
        && name != ".."
        && !name.chars().any(|c| c == '/' || hidden(c))
        && is_nfc(name)
}

/// 1 to 127 printable ASCII characters.
pub fn is_media_type(media_type: &str) -> bool {
    (1..=MAX_MEDIA_TYPE_BYTES).contains(&media_type.len())
        && media_type.bytes().all(|b| (0x20..0x7f).contains(&b))
}

/// `name`, a file's name on the sender's disk, as one [`is_file_name`]
/// takes: in NFC, hidden characters left out, `/` as `_`, cut to 255 bytes with its
/// extension kept, `file` when nothing is left.
pub fn file_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| !hidden(*c))
        .map(|c| if c == '/' { '_' } else { c })
        .nfc()
        .collect();
    let clean = match clean.trim() {
        "" | "." | ".." => "file",
        rest => rest,
    };
    if clean.len() <= MAX_NAME_BYTES {
        return clean.to_string();
    }
    // An extension longer than this is no extension.
    let extension = match clean.rfind('.') {
        Some(dot) if dot > 0 && clean.len() - dot <= 32 => &clean[dot..],
        _ => "",
    };
    let mut end = MAX_NAME_BYTES - extension.len();
    while !clean.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{extension}", &clean[..end])
}

/// A `submit`'s `files`: 1 to 10 distinct ids.
pub fn check_file_ids(ids: &[String]) -> bool {
    (1..=MAX_FILES).contains(&ids.len())
        && ids
            .iter()
            .enumerate()
            .all(|(i, id)| is_uuid_v4(id) && !ids[..i].contains(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_name_is_one_plain_path_component() {
        for good in [
            "report.pdf",
            "a b (1).txt",
            "日本語.png",
            "...",
            ".env",
            "Screenshot 2026-12-29 at 3.04.05\u{202f}PM.png",
            &"a".repeat(255),
        ] {
            assert!(is_file_name(good), "{good:?}");
            assert_eq!(file_name(good), good);
        }
        for (bad, cleaned) in [
            ("", "file"),
            (".", "file"),
            ("..", "file"),
            ("a/b", "a_b"),
            ("../x", ".._x"),
            ("a\nb", "ab"),
            ("a\0b", "ab"),
            ("exe\u{202e}gpj.sh", "exegpj.sh"),
            ("a\u{200b}b", "ab"),
            ("a\u{2028}b", "ab"),
            ("e\u{301}cole.txt", "\u{e9}cole.txt"),
            ("e\u{200b}\u{301}", "\u{e9}"),
        ] {
            assert!(!is_file_name(bad), "{bad:?}");
            assert_eq!(file_name(bad), cleaned, "{bad:?}");
            assert!(is_file_name(&file_name(bad)));
        }
    }

    #[test]
    fn a_long_name_is_cut_with_its_extension_kept() {
        let name = file_name(&format!("{}.pdf", "é".repeat(200)));
        assert!(name.len() <= 255 && name.ends_with("é.pdf"), "{name}");
        assert!(is_file_name(&name));
        let name = file_name(&format!("a.{}", "b".repeat(400)));
        assert_eq!(name.len(), 255);
        assert!(is_file_name(&name));
    }

    #[test]
    fn a_message_names_one_to_ten_different_files() {
        let id = |n: usize| format!("11111111-1111-4111-8111-{n:012}");
        let ids = |n: usize| (0..n).map(id).collect::<Vec<_>>();
        assert!(check_file_ids(&ids(1)) && check_file_ids(&ids(10)));
        assert!(!check_file_ids(&[]) && !check_file_ids(&ids(11)));
        assert!(!check_file_ids(&[id(1), id(1)]));
        assert!(!check_file_ids(&["../../etc/passwd".into()]));
    }
}
