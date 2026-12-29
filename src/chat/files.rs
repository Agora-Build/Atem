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
use std::path::Path;

use atem_client::session::files::{MAX_FILES, is_file_name, is_media_type};
use atem_client::session::wire::{is_session_id, is_uuid_v4};
use serde::{Deserialize, Serialize};

const HEADER: &str = "Files from the sender, saved on this machine:";

/// The folder of every session's files in the runtime's state directory:
/// `<state>/files/<session>/<file id>/<name>`.
pub const FOLDER: [&str; 2] = ["runtime", "files"];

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

    /// What it adds to its message's size.
    pub fn bytes(&self) -> usize {
        self.file_id.len() + self.name.len() + self.media_type.len()
    }

    fn line(&self) -> String {
        format!("{} ({} bytes, {})", self.path, self.size, self.media_type)
    }

    /// A [`Self::line`] read back; none for any other line.
    fn read(line: &str) -> Option<Self> {
        let facts_end = line.strip_suffix(')')?;
        line.rmatch_indices(" (").find_map(|(at, open)| {
            let path = &line[..at];
            let (size, media_type) = facts_end[at + open.len()..].split_once(" bytes, ")?;
            let mut parts = path.rsplit('/');
            let (name, file_id, session) = (parts.next()?, parts.next()?, parts.next()?);
            let ours = path.starts_with('/')
                && is_file_name(name)
                && is_uuid_v4(file_id)
                && is_session_id(session)
                && parts.next() == Some(FOLDER[1])
                && parts.next() == Some(FOLDER[0])
                && is_media_type(media_type);
            Some(Self {
                file_id: file_id.to_string(),
                name: name.to_string(),
                size: size.parse().ok().filter(|_| ours)?,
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
/// files named at its end. Without such a block, the text as it is.
pub fn split(text: &str) -> (&str, Vec<FileRef>) {
    let whole = (text, Vec::new());
    let Some(at) = text.rfind(HEADER) else {
        return whole;
    };
    let own = &text[..at];
    let Some(block) = text[at + HEADER.len()..].strip_prefix('\n') else {
        return whole;
    };
    if !own.is_empty() && !own.ends_with('\n') {
        return whole;
    }
    let lines = block.lines().map(str::trim).filter(|l| !l.is_empty());
    let files: Option<Vec<FileRef>> = lines.map(FileRef::read).collect();
    match files {
        Some(files) if (1..=MAX_FILES).contains(&files.len()) => (own.trim_end(), files),
        _ => whole,
    }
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
        assert_eq!(split(&sent), ("look at these\n\nplease", files.clone()));
        // Claude takes a pasted line that ends as an image's name does for
        // the image itself.
        for line in sent.lines() {
            assert!(!line.to_lowercase().ends_with(".png") && !line.ends_with(".JPG"));
        }
        let only = prompt("  ", &files[..1]);
        assert!(only.starts_with(HEADER));
        assert_eq!(split(&only), ("", files[..1].to_vec()));
        assert_eq!(prompt("just text\n", &[]), "just text\n");
        // As an agent may record it: blank lines and trailing space gone.
        let squeezed = sent.replace("\n\n", "\n") + " \n";
        assert_eq!(split(&squeezed), ("look at these\nplease", files));
    }

    #[test]
    fn only_atems_own_block_at_the_end_is_taken_off() {
        let good = prompt("hi", &[file("a.txt")]);
        for text in [
            "hi".to_string(),
            HEADER.to_string(),
            format!("hi\n{HEADER}\n"),
            format!("hi {}", prompt("", &[file("a.txt")])),
            format!("{good}\nand more"),
            good.replace("/runtime/files/", "/somewhere/files/"),
            good.replace("ses-abcdefgh2345", "ses-x"),
            good.replace("11111111-1111-4111-8111-000000000001", "1"),
            good.replace("123456 bytes", "many bytes"),
            good.replace("/home", "home"),
        ] {
            assert_eq!(split(&text), (text.as_str(), Vec::new()), "{text}");
        }
    }
}
