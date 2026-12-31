//! A prompt's files (designs/agent-chat-host.md "Files"): how the agent is
//! told of them, and how the chat history reads them back.
//!
//! The agent gets the sender's text and then a block, one line per file:
//!
//! ```text
//! Files from the sender, saved on this machine:
//! /home/me/.config/atem/runtime/files/ses-…/<file id>/report.pdf (123456 bytes, application/pdf)
//! ```
//!
//! The agent's own record of the prompt is the only copy of the history, so
//! the block holds all the history shows: it is read back from it
//! ([`split`]) live, after a reload and after a restart alike. What follows
//! a path also keeps Claude from reading a pasted line that is an image's
//! path as an attached image, which would change the prompt's text.
use std::borrow::Cow;
use std::path::{Path, PathBuf};

use atem_client::session::files::{ChatFile, is_file_name, is_media_type};
use atem_client::session::wire::{is_session_id, is_uuid_v4};
use serde::{Deserialize, Serialize};

const HEADER: &str = "Files from the sender, saved on this machine:";

/// The folder of every session's files in the runtime's state directory:
/// `<state>/files/<session>/<file id>/<name>`.
pub const FOLDER: &str = "files";

/// Where a file's record stands in its session's folder: beside its
/// directory.
pub fn record(session: &Path, file_id: &str) -> PathBuf {
    session.join(format!("{file_id}.json"))
}

/// The files one message shows, at most: a record may hold several sends.
const MAX_SHOWN: usize = 100;

/// More than a file's record is.
const MAX_RECORD: u64 = 4096;

/// A file of a user message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileRef {
    pub file_id: String,
    pub name: String,
    pub size: u64,
    pub media_type: String,
    /// Where it stands on this host; never sent.
    pub path: String,
}

impl FileRef {
    /// The file is no longer on this host.
    pub fn removed(&self) -> bool {
        !Path::new(&self.path).is_file()
    }

    /// The digest its sender named, from the record beside its directory
    /// (`runtime/chat_files.rs`), while the file is on this host.
    pub fn digest(&self) -> Option<String> {
        #[derive(Deserialize)]
        struct Record {
            file: ChatFile,
        }
        if self.removed() {
            return None;
        }
        let record = record(Path::new(&self.path).parent()?.parent()?, &self.file_id);
        let meta = std::fs::symlink_metadata(&record).ok()?;
        let small = meta.is_file() && meta.len() <= MAX_RECORD;
        let bytes = small.then(|| std::fs::read(record).ok())??;
        let record: Record = serde_json::from_slice(&bytes).ok()?;
        let good = record.file.check().is_ok();
        good.then_some(record.file.digest)
    }

    /// What it adds to its message's size, its digest's 64 bytes among it.
    pub fn bytes(&self) -> usize {
        self.file_id.len() + self.name.len() + self.media_type.len() + 64
    }

    fn line(&self) -> String {
        format!("{} ({} bytes, {})", self.path, self.size, self.media_type)
    }

    /// A [`Self::line`] read back; none for any other line.
    fn read(line: &str) -> Option<Self> {
        let facts_end = line.strip_suffix(')')?;
        line.rmatch_indices(" (").find_map(|(at, open)| {
            // The facts first: only a few of a long line's ` (` have them.
            let facts = &facts_end[at + open.len()..];
            let digits = facts.bytes().take_while(u8::is_ascii_digit).count();
            let (size, rest) = facts.split_at(digits);
            let media_type = rest.strip_prefix(" bytes, ")?;
            let size = size.parse().ok().filter(|_| is_media_type(media_type))?;
            let path = &line[..at];
            let mut parts = path.rsplit('/');
            let (name, file_id, session) = (parts.next()?, parts.next()?, parts.next()?);
            let ours = path.starts_with('/')
                && is_file_name(name)
                && is_uuid_v4(file_id)
                && is_session_id(session)
                && parts.next() == Some(FOLDER);
            ours.then(|| Self {
                file_id: file_id.to_string(),
                name: name.to_string(),
                size,
                media_type: media_type.to_string(),
                path: path.to_string(),
            })
        })
    }
}

/// What the agent gets: the sender's `text`, then its `files`.
pub fn prompt(text: &str, files: &[FileRef]) -> String {
    if files.is_empty() {
        return text.to_string();
    }
    let mut out = String::new();
    if !text.trim().is_empty() {
        out.push_str(text.trim_end());
        out.push_str("\n\n");
    }
    out.push_str(HEADER);
    for file in files {
        out.push('\n');
        out.push_str(&file.line());
    }
    out
}

/// A user message's text as the agent recorded it: the sender's own, and the
/// files named in it. Every whole block is taken off: Claude folds messages
/// it took while it worked into one record.
pub fn split(text: &str) -> (Cow<'_, str>, Vec<FileRef>) {
    let mut files = Vec::new();
    if !text.contains(HEADER) {
        return (Cow::Borrowed(text), files);
    }
    let mut own: Vec<&str> = Vec::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let named = files.len();
        if line.trim() == HEADER {
            while let Some(file) = lines.peek().and_then(|l| FileRef::read(l.trim())) {
                files.push(file);
                lines.next();
            }
        }
        if files.len() == named {
            own.push(line);
        } else {
            while own.last().is_some_and(|l| l.trim().is_empty()) {
                own.pop();
            }
        }
    }
    if files.is_empty() {
        return (Cow::Borrowed(text), files);
    }
    files.truncate(MAX_SHOWN);
    (Cow::Owned(own.join("\n").trim_end().to_string()), files)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn file(name: &str) -> FileRef {
        let file_id = "11111111-1111-4111-8111-000000000001";
        FileRef {
            file_id: file_id.into(),
            name: name.into(),
            size: 123_456,
            media_type: "text/plain; charset=utf-8".into(),
            path: format!("/home/me/.config/atem/runtime/files/ses-abcdefgh2345/{file_id}/{name}"),
        }
    }

    #[test]
    fn what_the_agent_gets_reads_back_as_the_text_and_its_files() {
        let names = [
            "report.pdf",
            "a b (1).txt",
            "日本語 (2 bytes, x).png",
            "x (3 bytes, y)",
            "photo.JPG",
        ];
        let files: Vec<FileRef> = names.iter().map(|n| file(n)).collect();
        let sent = prompt("look at these\n\nplease\n", &files);
        let reads = |sent: &str, own: &str, files: &[FileRef]| {
            assert_eq!(split(sent), (Cow::Borrowed(own), files.to_vec()));
        };
        reads(&sent, "look at these\n\nplease", &files);
        // Claude takes a pasted line that ends as an image's name does for
        // the image itself.
        for line in sent.lines() {
            assert!(!line.to_lowercase().ends_with(".png") && !line.ends_with(".JPG"));
        }
        let only = prompt("  ", &files[..1]);
        assert!(only.starts_with(HEADER));
        reads(&only, "", &files[..1]);
        assert_eq!(prompt("just text\n", &[]), "just text\n");
        // As an agent may record it: blank lines and trailing space gone.
        let squeezed = sent.replace("\n\n", "\n") + " \n";
        reads(&squeezed, "look at these\nplease", &files);
        // Two sends in one record, and text after them.
        let folded = format!("{sent}\n{}\nand more", prompt("again", &files[..1]));
        let both = [&files[..], &files[..1]].concat();
        reads(&folded, "look at these\n\nplease\nagain\nand more", &both);
        // A name that reads as the block's first line.
        let named = [file(HEADER), file("a.txt")];
        reads(&prompt("hi", &named), "hi", &named);
        // A line of many openings costs no more than its length.
        let hostile = format!("{HEADER}\n/{})", " (".repeat(500_000));
        assert_eq!(split(&hostile).1, []);
        // More than any sender names.
        let many = prompt("hi", &vec![file("a.txt"); 1000]);
        assert_eq!(split(&many).1.len(), MAX_SHOWN);
    }

    #[test]
    fn only_atems_own_block_is_taken_off() {
        let good = prompt("hi", &[file("a.txt")]);
        for text in [
            "hi".to_string(),
            HEADER.to_string(),
            format!("hi\n{HEADER}\n"),
            format!("hi {}", prompt("", &[file("a.txt")])),
            good.replace("/runtime/files/", "/runtime/other/"),
            good.replace("ses-abcdefgh2345", "ses-x"),
            good.replace("11111111-1111-4111-8111-000000000001", "1"),
            good.replace("123456 bytes", "many bytes"),
            good.replace("/home", "home"),
        ] {
            assert_eq!(
                split(&text),
                (Cow::Borrowed(&text[..]), Vec::new()),
                "{text}"
            );
        }
    }
}
