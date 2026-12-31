//! Incremental reader for Claude Code's session transcript (JSONL).

use std::collections::{HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::chat::adapter::{LogItem, Outcome, Part, ToolResultKind};
use crate::chat::shell;

const SEEN_CAP: usize = 10_000;
/// Text of the user entry Claude writes when the user interrupts a turn.
const INTERRUPT_MARKER: &str = "[Request interrupted by user";
/// What Claude's tool result says when the user refused a tool call at its
/// permission dialog.
const REJECTED: [&str; 2] = [
    "doesn't want to proceed with this tool use",
    "tool use was rejected",
];
/// Tool calls remembered for their results (oldest dropped beyond this).
const TOOL_USES_CAP: usize = 512;
/// A tool input larger than this (as JSON) is not remembered.
const TOOL_INPUT_CAP: usize = 256 * 1024;
/// Text kept of an error result.
const RESULT_TEXT_CAP: usize = 2048;

pub struct TranscriptReader {
    path: PathBuf,
    offset: u64,
    pending: Vec<u8>,
    seen: HashSet<String>,
    seen_order: VecDeque<String>,
    turn_id: String,
    seen_cap: usize,
    /// tool_use id → (name, input as compact JSON), for error results.
    tool_uses: VecDeque<(String, String, String)>,
    /// The `!` command whose output the next entry has.
    shell: Option<String>,
}

impl TranscriptReader {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            pending: Vec::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            turn_id: String::new(),
            seen_cap: SEEN_CAP,
            tool_uses: VecDeque::new(),
            shell: None,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(test)]
    fn reread_from_start(&mut self) {
        self.offset = 0;
        self.pending.clear();
    }

    /// Read new complete lines since the last call and map them to LogItems.
    pub fn poll(&mut self) -> Vec<LogItem> {
        let mut out = Vec::new();
        let Ok(mut file) = std::fs::File::open(&self.path) else {
            return out;
        };
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len < self.offset {
            // truncated or replaced: start over (the seen set prevents duplicates)
            self.offset = 0;
            self.pending.clear();
        }
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return out;
        }
        let mut buf = Vec::new();
        if file.read_to_end(&mut buf).is_err() {
            return out;
        }
        self.offset += buf.len() as u64;
        self.pending.extend_from_slice(&buf);

        let mut garbage = false;
        let Some(last_nl) = self.pending.iter().rposition(|b| *b == b'\n') else {
            return out;
        };
        let rest = self.pending.split_off(last_nl + 1);
        let complete = std::mem::replace(&mut self.pending, rest);
        for line in complete[..last_nl].split(|b| *b == b'\n') {
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            match serde_json::from_slice::<Value>(line) {
                Ok(v) => self.map_entry(&v, &mut out),
                Err(_) => {
                    if !garbage {
                        garbage = true;
                        out.push(LogItem::Problem {
                            detail: "transcript line is not valid JSON".into(),
                            fatal: false,
                        });
                    }
                }
            }
        }
        out
    }

    fn remember(&mut self, uuid: &str) -> bool {
        if self.seen.contains(uuid) {
            return false;
        }
        self.seen.insert(uuid.to_string());
        self.seen_order.push_back(uuid.to_string());
        if self.seen_order.len() > self.seen_cap
            && let Some(old) = self.seen_order.pop_front()
        {
            self.seen.remove(&old);
        }
        true
    }

    fn map_entry(&mut self, v: &Value, out: &mut Vec<LogItem>) {
        let kind = v.get("type").and_then(Value::as_str).unwrap_or("");
        if kind == "attachment" {
            self.queued_command(v, out);
            return;
        }
        if kind == "queue-operation" {
            if let Some(operation) = v.get("operation").and_then(Value::as_str) {
                let waits = operation == "enqueue";
                out.push(LogItem::Queued { waits });
            }
            return;
        }
        if kind == "system" {
            // A few commands are recorded so (Claude Code 2.1.295's `/btw`).
            let text = v.get("content").and_then(Value::as_str).unwrap_or("");
            if ends_a_command(text) {
                self.command_ended(v, LogItem::CommandEnded, out);
            } else if let Some(name) = text.strip_prefix(UNKNOWN_COMMAND) {
                // Perhaps with a sentence after it.
                let name = name.split_whitespace().next().unwrap_or_default();
                let name = name.trim_end_matches('.').to_string();
                self.command_ended(v, LogItem::UnknownCommand { name }, out);
            }
            return;
        }
        if kind != "user" && kind != "assistant" {
            return;
        }
        let Some(uuid) = v.get("uuid").and_then(Value::as_str) else {
            out.push(LogItem::Problem {
                detail: format!("{kind} transcript entry has no uuid"),
                fatal: true,
            });
            return;
        };
        if v.get("isSidechain").and_then(Value::as_bool) == Some(true)
            || v.get("isMeta").and_then(Value::as_bool) == Some(true)
        {
            return;
        }
        let ts = created_at_ms(v);
        let prompt_id = v.get("promptId").and_then(Value::as_str);

        if kind == "user" {
            let content = v.pointer("/message/content");
            let text = match content {
                Some(Value::String(s)) => Some(s.clone()),
                Some(Value::Array(blocks)) => {
                    let texts: Vec<&str> = blocks
                        .iter()
                        .filter(|b| b.get("type").and_then(Value::as_str) == Some("text"))
                        .filter_map(|b| b.get("text").and_then(Value::as_str))
                        .collect();
                    if texts.is_empty() {
                        None
                    } else {
                        Some(texts.join("\n"))
                    }
                }
                _ => None,
            };
            let Some(text) = text else {
                // tool_result only (or unknown): no message
                if !self.remember(uuid) {
                    return;
                }
                self.tool_results(content, ts, out);
                if let Some(p) = prompt_id {
                    self.turn_id = p.to_string();
                }
                return;
            };
            // A skill or a command of the project's starts a turn, its name
            // after its message; Claude's own name themselves first.
            let started = turn_command(&text);
            if started.is_none()
                && (text.starts_with("<command-") || text.starts_with("<local-command-"))
            {
                if ends_a_command(&text) {
                    self.command_ended(v, LogItem::CommandEnded, out);
                }
                return;
            }
            if !self.remember(uuid) {
                return;
            }
            // A message says where it came from, also one that has the tags
            // of a `!` command for its text; a command and its output don't.
            let message = ["origin", "promptSource"]
                .iter()
                .any(|k| v.get(k).is_some());
            if let Some(id) = self.shell.take()
                && !message
                && let Some((text, exit_code)) = shell_output(&text)
            {
                out.push(LogItem::ShellOutput {
                    id,
                    turn_id: self.turn_id.clone(),
                    text: shell::output(&text),
                    exit_code,
                });
                return;
            }
            self.tool_results(content, ts, out);
            // Esc during a reply, or deny/Esc at a permission prompt ("… for tool
            // use"); interruptedMessageId is present only in the first case.
            if text.starts_with(INTERRUPT_MARKER) {
                let turn_id = prompt_id
                    .map(str::to_string)
                    .unwrap_or_else(|| self.turn_id.clone());
                out.push(LogItem::TurnEnded {
                    turn_id,
                    outcome: Outcome::Interrupted,
                    at_ms: ts,
                });
                return;
            }
            self.turn_id = prompt_id.unwrap_or(uuid).to_string();
            if let Some(command) = tagged(&text, "bash-input").filter(|_| !message) {
                self.shell = Some(uuid.to_string());
                out.push(LogItem::Shell {
                    id: uuid.to_string(),
                    turn_id: self.turn_id.clone(),
                    // As it was typed: only the output is escaped.
                    text: format!("!{command}"),
                    created_at_ms: ts,
                });
                return;
            }
            out.push(LogItem::UserMessage {
                id: uuid.to_string(),
                turn_id: self.turn_id.clone(),
                text: started.unwrap_or_else(|| without_paste_tags(&text)),
                created_at_ms: ts,
            });
            return;
        }

        // assistant
        let Some(message_id) = v.pointer("/message/id").and_then(Value::as_str) else {
            out.push(LogItem::Problem {
                detail: "assistant transcript entry has no message.id".into(),
                fatal: true,
            });
            return;
        };
        if !self.remember(uuid) {
            return;
        }
        let blocks: &[Value] = v
            .pointer("/message/content")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        // An API error Claude Code reports as its own message (a refused
        // login, a limit, a service that stays down).
        let error = v.get("isApiErrorMessage") == Some(&Value::Bool(true));
        let multi = blocks.len() > 1;
        for (i, b) in blocks.iter().enumerate() {
            let id = if multi {
                format!("{uuid}:{i}")
            } else {
                uuid.to_string()
            };
            let part = match b.get("type").and_then(Value::as_str) {
                Some("text") => Part::Text {
                    id,
                    markdown: b
                        .get("text")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                },
                Some("tool_use") => {
                    let name = b
                        .get("name")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    self.remember_tool_use(b, &name);
                    let summary = summarize_tool(&name, b.get("input").unwrap_or(&Value::Null));
                    Part::Tool { id, name, summary }
                }
                _ => continue,
            };
            out.push(LogItem::AssistantPart {
                message_id: message_id.to_string(),
                part,
                turn_id: self.turn_id.clone(),
                created_at_ms: ts,
                error,
            });
        }
        if v.pointer("/message/stop_reason").and_then(Value::as_str) == Some("end_turn") {
            out.push(LogItem::TurnEnded {
                turn_id: self.turn_id.clone(),
                outcome: Outcome::Done,
                at_ms: ts,
            });
        }
    }
}

/// Whether an entry's text is what a command of Claude's own said, written
/// when it ends.
fn ends_a_command(text: &str) -> bool {
    text.starts_with("<local-command-stdout>") || text.starts_with("<local-command-stderr>")
}

/// What is in the tag `name`, when `text` is that and nothing else.
fn tagged<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(&format!("<{name}>"))?;
    rest.strip_suffix(&format!("</{name}>"))
}

/// What a `!` command printed, and its exit code where one is told, when
/// `text` is the entry of that: what went to stdout, then what went to
/// stderr, which stands alone for a command that couldn't be started.
fn shell_output(text: &str) -> Option<(String, Option<u8>)> {
    let coded = (text.strip_suffix("</bash-exit-code>"))
        .and_then(|text| text.rsplit_once("<bash-exit-code>"));
    let (text, code) = coded.map_or((text, None), |(text, code)| (text, code.parse().ok()));
    let (out, err) = match tagged(text, "bash-stderr") {
        Some(err) => ("", err),
        None => (text.strip_prefix("<bash-stdout>"))?
            .strip_suffix("</bash-stderr>")?
            .rsplit_once("</bash-stdout><bash-stderr>")?,
    };
    // Of a long output Claude Code keeps the start, and says so.
    let kept = (out.strip_prefix("<persisted-output>\n"))
        .and_then(|text| text.strip_suffix("</persisted-output>"));
    let mut printed = without_entities(kept.unwrap_or(out));
    if !printed.is_empty() && !printed.ends_with('\n') && !err.is_empty() {
        printed.push('\n');
    }
    printed.push_str(&without_entities(err));
    Some((printed, code))
}

/// `text` as a command printed it: Claude Code escapes these three in every
/// output (2.1.358, captured).
fn without_entities(text: &str) -> String {
    (text.replace("&lt;", "<").replace("&gt;", ">")).replace("&amp;", "&")
}

/// What Claude Code records for a command it doesn't know (2.1.357).
const UNKNOWN_COMMAND: &str = "Unknown command: /";

/// The command an entry starts a turn with, as it was typed
/// (`<command-message>NAME</command-message>\n<command-name>/NAME</command-name>`
/// and, with arguments, `<command-args>…</command-args>`).
fn turn_command(text: &str) -> Option<String> {
    if !text.starts_with("<command-message>") {
        return None;
    }
    let tag = |name: &str| {
        let (_, rest) = text.split_once(&format!("<{name}>"))?;
        Some(rest.split_once(&format!("</{name}>"))?.0)
    };
    let (name, args) = (tag("command-name")?, tag("command-args").unwrap_or(""));
    Some(format!("{name} {args}").trim_end().to_string())
}

impl TranscriptReader {
    fn command_ended(&mut self, v: &Value, item: LogItem, out: &mut Vec<LogItem>) {
        let uuid = v.get("uuid").and_then(Value::as_str);
        if v.get("isSidechain").and_then(Value::as_bool) != Some(true)
            && uuid.is_some_and(|uuid| self.remember(uuid))
        {
            out.push(item);
        }
    }

    /// Input the user sent while Claude worked, taken into the running turn
    /// at a tool boundary (Claude Code 2.1.302: an `attachment` record of
    /// type `queued_command`, `commandMode` `prompt`, its `prompt` the text;
    /// no user entry is written for it): a user message in the current
    /// turn. Input queued while Claude writes text waits for the turn's end
    /// and becomes a user entry of its own (`promptSource` `queued`).
    fn queued_command(&mut self, v: &Value, out: &mut Vec<LogItem>) {
        let a = v.get("attachment");
        let queued = a.and_then(|a| a.get("type")).and_then(Value::as_str)
            == Some("queued_command")
            && a.and_then(|a| a.get("commandMode")).and_then(Value::as_str) == Some("prompt");
        if !queued
            || v.get("isSidechain").and_then(Value::as_bool) == Some(true)
            || v.get("isMeta").and_then(Value::as_bool) == Some(true)
            || self.turn_id.is_empty()
        {
            return;
        }
        let (Some(uuid), Some(text)) = (
            v.get("uuid").and_then(Value::as_str),
            a.and_then(|a| a.get("prompt")).and_then(Value::as_str),
        ) else {
            return;
        };
        if !self.remember(uuid) {
            return;
        }
        out.push(LogItem::UserMessage {
            id: uuid.to_string(),
            turn_id: self.turn_id.clone(),
            text: without_paste_tags(text),
            created_at_ms: created_at_ms(v),
        });
    }

    fn remember_tool_use(&mut self, block: &Value, name: &str) {
        let Some(id) = block.get("id").and_then(Value::as_str) else {
            return;
        };
        // serde_json's map keeps keys sorted: compact output is canonical.
        let input = block.get("input").map(Value::to_string).unwrap_or_default();
        if input.len() > TOOL_INPUT_CAP {
            return;
        }
        if self.tool_uses.len() >= TOOL_USES_CAP {
            self.tool_uses.pop_front();
        }
        self.tool_uses
            .push_back((id.to_string(), name.to_string(), input));
    }

    /// Error `tool_result`s of remembered tool calls → `ToolResult`.
    fn tool_results(&mut self, content: Option<&Value>, ts: i64, out: &mut Vec<LogItem>) {
        let Some(Value::Array(blocks)) = content else {
            return;
        };
        for b in blocks {
            if b.get("type").and_then(Value::as_str) != Some("tool_result")
                || b.get("is_error").and_then(Value::as_bool) != Some(true)
            {
                continue;
            }
            let Some(id) = b.get("tool_use_id").and_then(Value::as_str) else {
                continue;
            };
            let Some(pos) = self.tool_uses.iter().position(|(t, _, _)| t == id) else {
                continue;
            };
            let (_, tool_name, input) = self.tool_uses.remove(pos).unwrap();
            let text = match b.get("content") {
                Some(Value::String(s)) => s.clone(),
                Some(Value::Array(parts)) => parts
                    .iter()
                    .filter_map(|p| p.get("text").and_then(Value::as_str))
                    .collect::<Vec<_>>()
                    .join("\n"),
                _ => String::new(),
            };
            let kind = if REJECTED.iter().any(|r| text.contains(r)) {
                ToolResultKind::Rejected
            } else {
                ToolResultKind::Failed
            };
            out.push(LogItem::ToolResult {
                tool_name,
                input,
                kind,
                text: truncate(&text, RESULT_TEXT_CAP),
                at_ms: ts,
            });
        }
    }
}

/// A prompt's text without the tags Claude Code (seen in 2.1.354 to 2.1.358)
/// records around each paste of several lines: `<pasted_content id="9957">`
/// on the line before it and `</pasted_content id="9957">` on the line after
/// it, blank lines around both. A paste can stand between typed text or
/// other pastes. Such a tag in the paste itself is recorded with a backslash
/// after its `<`, which goes too ([`without_tag_escape`]).
pub(super) fn without_paste_tags(text: &str) -> String {
    const OPEN: &str = "<pasted_content id=\"";
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, tagged)) = rest.split_once(OPEN)
        && let Some((id, body)) = tagged.split_once("\">\n")
        && !id.is_empty()
        && id.bytes().all(|b| b.is_ascii_hexdigit())
        && let Some((paste, after)) = body.split_once(&format!("\n</pasted_content id=\"{id}\">"))
    {
        out.push_str(before);
        out.push_str(&without_tag_escape(paste));
        rest = after;
    }
    if rest.len() == text.len() {
        return text.to_string();
    }
    out.push_str(rest);
    out.trim_matches('\n').to_string()
}

/// `text` without the backslash Claude Code puts after the `<` of a paste tag
/// that stands in a paste. It adds none where there is one, so a text sent
/// with that backslash reads without it too, and prompts are compared
/// without it (`session.rs`, `squash`).
pub(in crate::chat) fn without_tag_escape(text: &str) -> String {
    text.replace("<\\pasted_content", "<pasted_content")
        .replace("<\\/pasted_content", "</pasted_content")
}

fn created_at_ms(v: &Value) -> i64 {
    v.get("timestamp")
        .and_then(Value::as_str)
        .and_then(parse_rfc3339_ms)
        .unwrap_or(0)
}

/// Minimal RFC 3339 parser (`YYYY-MM-DDTHH:MM:SS[.fff](Z|±HH:MM)`) to unix ms.
pub(crate) fn parse_rfc3339_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !(b[10] == b'T' || b[10] == b't') {
        return None;
    }
    if b[13] != b':' || b[16] != b':' {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let d = b.get(r)?;
        if d.is_empty() || !d.iter().all(u8::is_ascii_digit) {
            return None;
        }
        d.iter()
            .try_fold(0i64, |a, c| Some(a * 10 + i64::from(c - b'0')))
    };
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let dim = match mo {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + i64::from(leap),
        _ => return None,
    };
    if !(1..=dim).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    let mut i = 19;
    let mut ms = 0i64;
    if b[i] == b'.' {
        i += 1;
        let start = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let frac = &b[start..i];
        if frac.is_empty() {
            return None;
        }
        for k in 0..3 {
            ms = ms * 10 + i64::from(frac.get(k).map_or(0, |c| c - b'0'));
        }
    }
    let offset_min = match b.get(i..)? {
        b"Z" | b"z" => 0,
        t if t.len() == 6 && (t[0] == b'+' || t[0] == b'-') && t[3] == b':' => {
            let hh = num(i + 1..i + 3)?;
            let mm = num(i + 4..i + 6)?;
            let v = hh * 60 + mm;
            if t[0] == b'-' { -v } else { v }
        }
        _ => return None,
    };
    // days from civil (Howard Hinnant)
    let yy = if mo <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if mo > 2 { mo - 3 } else { mo + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(((days * 86_400 + h * 3600 + mi * 60 + sec - offset_min * 60) * 1000) + ms)
}

/// One-line, bounded description of a tool call (≤120 chars).
pub fn summarize_tool(name: &str, input: &Value) -> String {
    let s = |k: &str| input.get(k).and_then(Value::as_str);
    if crate::chat::approvals::is_mcp(name) {
        return truncate(&crate::chat::approvals::mcp_asks(input), 120);
    }
    let raw = match name {
        "Bash" => s("command").map(|c| c.lines().next().unwrap_or("")),
        "Read" | "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            s("file_path").or_else(|| s("notebook_path"))
        }
        "Glob" | "Grep" => s("pattern"),
        "WebFetch" => s("url"),
        "WebSearch" => s("query"),
        _ => crate::chat::approvals::asks(name, input)
            .and_then(|t| t.lines().find(|line| !line.trim().is_empty())),
    }
    .unwrap_or("");
    truncate(&crate::memory::secrets::redact_secrets(raw), 120)
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max - 1).collect();
    t.push('…');
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::adapter::LogItem as L;
    use std::io::Write;

    const BASIC: &str = include_str!("../../../tests/fixtures/chat/claude/session-basic.jsonl");

    fn reader_with(content: &str) -> (tempfile::TempDir, TranscriptReader) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("t.jsonl");
        std::fs::write(&p, content).unwrap();
        (dir, TranscriptReader::new(p))
    }

    fn user_line(uuid: &str, extra: &str, content: &str) -> String {
        format!(
            r#"{{"type":"user","uuid":"{uuid}","timestamp":"2026-10-15T01:02:03.456Z",{extra}"message":{{"role":"user","content":{content}}}}}"#
        ) + "\n"
    }

    /// The shapes Claude Code 2.1.358 records for pasted text.
    #[test]
    fn a_pasted_prompt_reads_as_it_was_sent() {
        let tag = |id: &str, text: &str| {
            format!("<pasted_content id=\"{id}\">\n{text}\n</pasted_content id=\"{id}\">")
        };
        let task = "[atem H1QC] Atem task\n\nWhat is 3 x 17?\n[atem H1QC] end prompt";
        // The paste alone: as a prompt, and as one queued during a tool.
        assert_eq!(
            without_paste_tags(&format!("\n\n{}\n", tag("9957", task))),
            task
        );
        assert_eq!(without_paste_tags(&tag("9957", task)), task);
        // Between typed text, and two of them.
        assert_eq!(
            without_paste_tags(&format!("Look:\n\n{}\n\nThanks", tag("fc3a", "a\nb"))),
            "Look:\n\na\nb\n\nThanks"
        );
        assert_eq!(
            without_paste_tags(&format!("{}\n{}", tag("fc3a", "a\nb"), tag("0b1d", "c\nd"))),
            "a\nb\nc\nd"
        );
        // A tag in the paste is part of it; Claude puts a backslash in it.
        let quoted = format!("See\n{}\n<pasted_content>", tag("fc3a", "a\nb"));
        let recorded = quoted
            .replace("<pasted", "<\\pasted")
            .replace("</pasted", "<\\/pasted");
        assert_eq!(without_paste_tags(&tag("9957", &recorded)), quoted);
        // No such pair: nothing is taken.
        for text in [
            "",
            "\nplain\n",
            "<pasted_content id=\"9957\">\nno end",
            "<pasted_content id=\"9957\">\nx\n</pasted_content id=\"fc3a\">",
            "<pasted_content id=\"\">\nx\n</pasted_content id=\"\">",
        ] {
            assert_eq!(without_paste_tags(text), text);
        }
    }

    fn shell_line(uuid: &str, time: &str, content: &str) -> String {
        let content = Value::from(content);
        format!(
            r#"{{"type":"user","uuid":"{uuid}","timestamp":"2026-12-31T{time}Z","message":{{"role":"user","content":{content}}}}}"#
        ) + "\n"
    }

    fn shell(id: &str, text: &str, created_at_ms: i64) -> LogItem {
        L::Shell {
            id: id.into(),
            turn_id: id.into(),
            text: text.into(),
            created_at_ms,
        }
    }

    fn printed(id: &str, text: &str, exit_code: Option<u8>) -> LogItem {
        L::ShellOutput {
            id: id.into(),
            turn_id: id.into(),
            text: text.into(),
            exit_code,
        }
    }

    /// What Claude Code 2.1.358 records for `!` commands, once they are over
    /// (captured): the command, then what it printed.
    #[test]
    fn a_shell_command_is_read_with_its_output() {
        let ran = "<bash-input>echo started; sleep 4.13; echo it-went-to-its-end</bash-input>";
        let (_d, mut r) = reader_with(&shell_line("u1", "06:07:37.297", ran));
        let text = "!echo started; sleep 4.13; echo it-went-to-its-end";
        assert_eq!(r.poll(), [shell("u1", text, 1_798_697_257_297)]);
        let out =
            "<bash-stdout>started\nit-went-to-its-end</bash-stdout><bash-stderr></bash-stderr>";
        let two = "<bash-input>echo first-line\necho second-line</bash-input>";
        let of_two =
            "<bash-stdout>first-line\nsecond-line</bash-stdout><bash-stderr></bash-stderr>";
        let answer = r#"{"type":"assistant","uuid":"a1","message":{"id":"m1","stop_reason":"end_turn","content":[{"type":"text","text":"It ran."}]}}"#;
        let more = shell_line("u2", "06:07:41.452", out)
            + answer
            + "\n"
            + &shell_line("u3", "06:08:00.000", two)
            + &shell_line("u4", "06:08:00.022", of_two);
        std::fs::OpenOptions::new()
            .append(true)
            .open(r.path())
            .and_then(|mut f| f.write_all(more.as_bytes()))
            .unwrap();
        let items = r.poll();
        assert_eq!(items[0], printed("u1", "started\nit-went-to-its-end", None));
        // The answer is in the command's turn.
        assert!(
            matches!(&items[1], L::AssistantPart { turn_id, .. } if turn_id == "u1"),
            "{items:?}"
        );
        assert!(matches!(&items[2], L::TurnEnded { turn_id, .. } if turn_id == "u1"));
        assert_eq!(
            items[3..],
            [
                shell(
                    "u3",
                    "!echo first-line\necho second-line",
                    1_798_697_280_000
                ),
                printed("u3", "first-line\nsecond-line", None),
            ]
        );
    }

    #[test]
    fn an_output_has_stdout_then_stderr() {
        let out = |text: &str| shell_output(text).unwrap();
        let both = |out: &str, err: &str| {
            format!("<bash-stdout>{out}</bash-stdout><bash-stderr>{err}</bash-stderr>")
        };
        assert_eq!(out(&both("", "")), (String::new(), None));
        assert_eq!(out(&both("a", "b\n")), ("a\nb\n".into(), None));
        assert_eq!(out(&both("a\n", "b")), ("a\nb".into(), None));
        assert_eq!(out(&both("", "b")), ("b".into(), None));
        // A command that couldn't be started.
        assert_eq!(
            out("<bash-stderr>Command failed: no shell</bash-stderr>"),
            ("Command failed: no shell".into(), None)
        );
        // The code, where Claude records one.
        let coded = both("a", "") + "<bash-exit-code>3</bash-exit-code>";
        assert_eq!(out(&coded), ("a".into(), Some(3)));
        // What was printed is escaped once, whatever it was: one that failed
        // has both its outputs in stderr (captured).
        assert_eq!(
            out(&both(
                "",
                "&lt;a&amp;b&gt;out&lt;/a&gt;\n&lt;a&amp;b&gt;err&lt;/a&gt;\n"
            )),
            ("<a&b>out</a>\n<a&b>err</a>\n".into(), None)
        );
        assert_eq!(
            out(&both("&amp;lt;x&amp;gt; &amp;amp;amp;", "")),
            ("&lt;x&gt; &amp;amp;".into(), None)
        );
        // A long one: its start, and what Claude Code says of it (captured).
        let kept = "Output too large (164.9KB). Full output saved to: /tmp/results/b1.txt\n\n\
                    Preview (first 2KB):\n1\n2\n3\n...\n";
        let long = format!("<persisted-output>\n{kept}</persisted-output>");
        assert_eq!(out(&both(&long, "")), (kept.into(), None));
        for text in [
            "",
            "a",
            "<bash-stdout>a</bash-stdout>",
            &(both("a", "b") + "c"),
        ] {
            assert_eq!(shell_output(text), None, "{text}");
        }
    }

    /// A command is read as it was typed, with what looks like an entity too
    /// (captured).
    #[test]
    fn a_shell_command_is_not_unescaped() {
        for command in ["echo '<a&b>out</a>'; exit 3", "echo '&lt;x&gt; &amp;amp;'"] {
            let text = format!("<bash-input>{command}</bash-input>");
            let (_d, mut r) = reader_with(&shell_line("u1", "06:00:00", &text));
            let items = r.poll();
            let text = match &items[..] {
                [L::Shell { text, .. }] => text,
                other => panic!("{other:?}"),
            };
            assert_eq!(*text, format!("!{command}"));
        }
    }

    /// A message that is such a tag, typed or sent, says so in its entry, now
    /// and when it was queued (captured): it is shown as it is, also the
    /// output's after a command.
    #[test]
    fn a_typed_tag_is_a_message() {
        let typed = "<bash-input>echo typed</bash-input>";
        let output = "<bash-stdout>a</bash-stdout><bash-stderr></bash-stderr>";
        for source in ["typed", "queued"] {
            let message = |id: &str, text: &str| {
                let mut entry: Value =
                    serde_json::from_str(&shell_line(id, "07:22:48.243", text)).unwrap();
                entry["permissionMode"] = "auto".into();
                entry["origin"] = serde_json::json!({"kind": "human"});
                entry["promptSource"] = source.into();
                format!("{entry}\n")
            };
            let lines = message("u1", typed)
                + &shell_line("u2", "07:22:49", "<bash-input>ls</bash-input>")
                + &message("u3", output);
            let (_d, mut r) = reader_with(&lines);
            let items = r.poll();
            let said = |item: &LogItem| match item {
                L::UserMessage { text, .. } => Some(text.clone()),
                _ => None,
            };
            let said: Vec<_> = items.iter().map(said).collect();
            assert_eq!(said, [Some(typed.into()), None, Some(output.into())]);
        }
    }

    /// A message with such tags in its text is a message, and so is one with
    /// an output that no command stands before.
    #[test]
    fn a_message_about_the_tags_stays_a_message() {
        let output = "<bash-stdout>a</bash-stdout><bash-stderr></bash-stderr>";
        let texts = [
            "What is <bash-input>ls</bash-input>?",
            "<bash-input>ls</bash-input> prints nothing",
            output,
        ];
        let mut lines: String = (texts.iter().enumerate())
            .map(|(i, text)| shell_line(&format!("u{i}"), "06:00:00", text))
            .collect();
        lines += &shell_line("u3", "06:00:00", "<bash-input>ls</bash-input>");
        lines += &shell_line("u4", "06:00:00", "And now?");
        lines += &shell_line("u5", "06:00:00", output);
        let (_d, mut r) = reader_with(&lines);
        let items = r.poll();
        let read: Vec<&str> = (items.iter())
            .map(|item| match item {
                L::UserMessage { text, .. } | L::Shell { text, .. } => text.as_str(),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            read,
            [texts[0], texts[1], output, "!ls", "And now?", output]
        );
    }

    /// Claude Code 2.1.302's record of input taken into a running turn at
    /// a tool boundary (`queued_command`, captured): a user message in that
    /// turn, its id the record's uuid, its time the record's. The queue's
    /// bookkeeping lines and a shell-mode one are nothing; neither is a
    /// sidechain's.
    #[test]
    fn a_queued_command_is_a_user_message_in_the_running_turn() {
        let fixture = include_str!("../../../tests/fixtures/chat/claude/queued-during-tool.jsonl");
        let (_d, mut r) = reader_with(fixture);
        let users: Vec<LogItem> = r
            .poll()
            .into_iter()
            .filter(|i| matches!(i, L::UserMessage { .. }))
            .collect();
        assert_eq!(users.len(), 2, "{users:?}");
        assert_eq!(
            users[1],
            L::UserMessage {
                id: "a866134e-6c2c-4b12-ab64-37454cf09ba9".into(),
                turn_id: "b7ad3e93-f25e-43d2-b796-e146d589e2f6".into(),
                text: "Also answer with the single word SECOND.".into(),
                created_at_ms: 1797229470362,
            }
        );
        let line = |uuid: &str, extra: &str, mode: &str| {
            format!(
                r#"{{"type":"attachment","uuid":"{uuid}",{extra}"timestamp":"2026-10-15T01:02:03.456Z","attachment":{{"type":"queued_command","prompt":"later","commandMode":"{mode}"}}}}"#
            ) + "\n"
        };
        let text = user_line("u1", r#""promptId":"p1","#, r#""hi""#)
            + &line("q1", "", "bash")
            + &line("q2", r#""isSidechain":true,"#, "prompt")
            + &line("q3", "", "prompt");
        let (_d, mut r) = reader_with(&text);
        let ids: Vec<String> = r
            .poll()
            .into_iter()
            .filter_map(|i| match i {
                L::UserMessage { id, turn_id, .. } => Some(format!("{id}@{turn_id}")),
                _ => None,
            })
            .collect();
        assert_eq!(ids, ["u1@p1", "q3@p1"]);
    }

    #[test]
    fn basic_session_yields_user_messages_parts_and_turn_end() {
        let (_d, mut r) = reader_with(BASIC);
        let items = r.poll();
        assert!(
            !items.iter().any(|i| matches!(i, L::Problem { .. })),
            "{items:?}"
        );
        let L::UserMessage {
            text,
            turn_id,
            created_at_ms,
            ..
        } = &items[0]
        else {
            panic!("first item: {:?}", items[0]);
        };
        assert!(text.starts_with("run `echo hi`"));
        assert_eq!(turn_id, "fa1cc4a0-50ce-4785-aab5-0355d2a806db");
        assert!(*created_at_ms > 1_700_000_000_000);
        let first_end = items
            .iter()
            .position(|i| {
                matches!(
                    i,
                    L::TurnEnded {
                        outcome: Outcome::Done,
                        ..
                    }
                )
            })
            .unwrap();
        let first = &items[..first_end];
        assert!(first.iter().any(|i| matches!(i, L::AssistantPart {
            part: Part::Tool { name, summary, .. }, turn_id, ..
        } if name == "Bash" && summary == "echo hi" && turn_id == "fa1cc4a0-50ce-4785-aab5-0355d2a806db")));
        assert!(first.iter().any(|i| matches!(
            i,
            L::AssistantPart {
                part: Part::Text { .. },
                ..
            }
        )));
        let L::TurnEnded { turn_id, .. } = &items[first_end] else {
            unreachable!()
        };
        assert_eq!(turn_id, "fa1cc4a0-50ce-4785-aab5-0355d2a806db");
        // user messages: three prompts, none from tool results
        let users = items
            .iter()
            .filter(|i| matches!(i, L::UserMessage { .. }))
            .count();
        assert_eq!(users, 3);
        // no thinking
        assert!(!format!("{items:?}").contains("thinking"));
    }

    #[test]
    fn interrupt_entry_ends_the_turn_as_interrupted() {
        let (_d, mut r) = reader_with(BASIC);
        let items = r.poll();
        let last = items.last().unwrap();
        assert_eq!(
            last,
            &L::TurnEnded {
                turn_id: "64707c1e-bb7f-4bb8-9065-1514059dcb0d".into(),
                outcome: Outcome::Interrupted,
                // the entry's timestamp, 2026-10-15T03:27:56.783Z
                at_ms: 1792034876783,
            }
        );
        // the aborted partial text still produced a part
        assert!(matches!(
            &items[items.len() - 2],
            L::AssistantPart {
                part: Part::Text { .. },
                ..
            }
        ));
        assert!(!items.iter().any(|i| matches!(i,
            L::UserMessage { text, .. } if text.contains("Request interrupted"))));
    }

    #[test]
    fn interrupt_marker_without_message_id_ends_the_turn() {
        // "… for tool use" (deny/Esc at a permission prompt), as a string and as an
        // array, with no interruptedMessageId.
        let mut s = user_line("u1", r#""promptId":"p1","#, r#""run it""#);
        s += &user_line(
            "u2",
            r#""promptId":"p1","#,
            r#""[Request interrupted by user for tool use]""#,
        );
        s += &user_line("u3", r#""promptId":"p3","#, r#""again""#);
        s += &user_line(
            "u4",
            r#""promptId":"p3","#,
            r#"[{"type":"text","text":"[Request interrupted by user]"}]"#,
        );
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        assert_eq!(items.len(), 4, "{items:?}");
        assert_eq!(
            items[1],
            L::TurnEnded {
                turn_id: "p1".into(),
                outcome: Outcome::Interrupted,
                at_ms: 1_792_026_123_456,
            }
        );
        assert_eq!(
            items[3],
            L::TurnEnded {
                turn_id: "p3".into(),
                outcome: Outcome::Interrupted,
                at_ms: 1_792_026_123_456,
            }
        );
    }

    #[test]
    fn meta_sidechain_and_command_entries_are_skipped() {
        let mut s = String::new();
        s += &user_line("u1", r#""isMeta":true,"#, r#""<local-command-caveat>x""#);
        s += &user_line("u2", r#""isSidechain":true,"#, r#""side""#);
        s += &user_line("u3", "", r#""<command-name>/clear</command-name>""#);
        s += &user_line("u4", "", r#""<local-command-stdout>ok""#);
        s += &user_line("u5", r#""promptId":"p5","#, r#""real""#);
        s += "{\"type\":\"attachment\",\"attachment\":{}}\n{\"type\":\"system\"}\n";
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        assert_eq!(items.len(), 2, "{items:?}");
        assert_eq!(items[0], L::CommandEnded);
        assert!(matches!(&items[1], L::UserMessage { id, turn_id, text, .. }
            if id == "u5" && turn_id == "p5" && text == "real"));
    }

    /// Each command once, as Claude Code writes its end (2.1.295 and
    /// 2.1.357); a shell command's output is followed by a turn.
    #[test]
    fn a_commands_output_ends_it() {
        let system = |uuid: &str, more: &str, content: &str| {
            format!(
                "{{\"type\":\"system\",\"subtype\":\"local_command\",\"uuid\":\"{uuid}\",{more}\"content\":\"{content}\"}}\n"
            )
        };
        let model = user_line("u1", "", r#""<local-command-stdout>Set model to x""#);
        let s = [
            user_line("u0", "", r#""<command-name>/model</command-name>""#),
            model.clone(),
            model,
            user_line("u2", "", r#""<local-command-stderr>no""#),
            system("s1", "", "<command-name>/btw</command-name>"),
            system("s2", "", "<local-command-stdout></local-command-stdout>"),
            system("s3", "\"isSidechain\":true,", "<local-command-stdout>x"),
        ]
        .concat();
        let (_d, mut r) = reader_with(&s);
        assert_eq!(r.poll(), vec![L::CommandEnded; 3]);
    }

    /// What goes into Claude's queue and what leaves it (2.1.302): at the
    /// turn's end, or taken into it.
    #[test]
    fn the_queue_is_followed() {
        let operation =
            |more: &str| format!("{{\"type\":\"queue-operation\",\"operation\":\"{more}}}\n");
        let s = [
            operation(r#"enqueue","content":"/context""#),
            operation(r#"enqueue","content":"go""#),
            operation(r#"remove","content":"go","reason":"absorbed_mid_turn""#),
            operation("dequeue\""),
        ]
        .concat();
        let (_d, mut r) = reader_with(&s);
        let queued = [true, true, false, false].map(|waits| L::Queued { waits });
        assert_eq!(r.poll(), queued);
    }

    /// The records of Claude Code 2.1.357, and one that goes on.
    #[test]
    fn an_unknown_command_is_named_once() {
        let line = r#"{"type":"system","subtype":"informational","uuid":"s1","content":"Unknown command: /nosuchcommand"}"#;
        let other = line.replace("s1", "s2").replace("Unknown", "A known");
        let (_d, mut r) = reader_with(&format!("{line}\n{line}\n{other}\n"));
        let name = "nosuchcommand".to_string();
        assert_eq!(r.poll(), vec![L::UnknownCommand { name }]);
        let guessed = line.replace("/nosuchcommand", "/contxt. Did you mean /context?");
        let (_d, mut r) = reader_with(&format!("{guessed}\n"));
        let name = "contxt".to_string();
        assert_eq!(r.poll(), vec![L::UnknownCommand { name }]);
    }

    /// A skill's or a project's command starts a turn: its entry reads as it
    /// was typed, and the meta entry with what it says isn't shown.
    #[test]
    fn a_command_that_starts_a_turn_is_its_user_message() {
        let entry = |uuid: &str, args: &str| {
            let text = format!(
                r#""<command-message>hello</command-message>\n<command-name>/hello</command-name>{args}""#
            );
            user_line(uuid, r#""promptId":"p1","#, &text)
        };
        let s = entry("u1", "")
            + &user_line("u2", r#""promptId":"p1","isMeta":true,"#, r#""Say hello.""#)
            + &entry("u3", r#"\n<command-args>to  Ann\nnow</command-args>"#);
        let (_d, mut r) = reader_with(&s);
        let users: Vec<_> = (r.poll().into_iter())
            .map(|item| match item {
                L::UserMessage { turn_id, text, .. } => (turn_id, text),
                other => panic!("{other:?}"),
            })
            .collect();
        let user = |text: &str| ("p1".to_string(), text.to_string());
        assert_eq!(users, [user("/hello"), user("/hello to  Ann\nnow")]);
    }

    #[test]
    fn array_content_prompt_is_a_user_message() {
        let l = user_line(
            "u1",
            "",
            r#"[{"type":"text","text":"hello"},{"type":"text","text":"world"}]"#,
        );
        let (_d, mut r) = reader_with(&l);
        let items = r.poll();
        assert!(matches!(&items[0], L::UserMessage { turn_id, text, .. }
            if turn_id == "u1" && text == "hello\nworld"));
    }

    #[test]
    fn partial_last_line_waits_for_the_rest() {
        let l = user_line("u1", r#""promptId":"p","#, r#""hi""#);
        let (half, rest) = l.split_at(l.len() / 2);
        let (_d, mut r) = reader_with(half);
        assert!(r.poll().is_empty());
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(r.path())
            .unwrap();
        f.write_all(rest.as_bytes()).unwrap();
        drop(f);
        let items = r.poll();
        assert_eq!(items.len(), 1);
        assert!(r.poll().is_empty());
    }

    #[test]
    fn lines_are_processed_once_even_if_reread() {
        let (_d, mut r) = reader_with(BASIC);
        assert!(!r.poll().is_empty());
        r.reread_from_start();
        assert!(r.poll().is_empty());
    }

    #[test]
    fn missing_file_is_retried() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("later.jsonl");
        let mut r = TranscriptReader::new(p.clone());
        assert!(r.poll().is_empty());
        std::fs::write(&p, user_line("u1", "", r#""hi""#)).unwrap();
        assert_eq!(r.poll().len(), 1);
    }

    #[test]
    fn garbage_line_is_a_problem_not_a_stop() {
        let s = format!("not json\nalso bad\n{}", user_line("u1", "", r#""hi""#));
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        assert_eq!(items.len(), 2);
        assert!(matches!(&items[0], L::Problem { fatal: false, .. }));
        assert!(matches!(&items[1], L::UserMessage { .. }));
    }

    #[test]
    fn assistant_without_message_id_is_fatal() {
        let s =
            r#"{"type":"assistant","uuid":"a1","message":{"content":[{"type":"text","text":"x"}]}}"#
                .to_string()
                + "\n"
                + r#"{"type":"user","message":{"content":"x"}}"# + "\n";
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        assert_eq!(items.len(), 2);
        assert!(
            items
                .iter()
                .all(|i| matches!(i, L::Problem { fatal: true, .. }))
        );
    }

    #[test]
    fn multi_block_lines_get_indexed_part_ids() {
        let s = r#"{"type":"assistant","uuid":"a1","message":{"id":"m1","stop_reason":"end_turn","content":[{"type":"thinking","thinking":"x"},{"type":"text","text":"a"},{"type":"tool_use","id":"t","name":"Glob","input":{"pattern":"*.rs"}}]}}"#
            .to_string()
            + "\n";
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        assert_eq!(items.len(), 3);
        let ids: Vec<&str> = items
            .iter()
            .filter_map(|i| {
                if let L::AssistantPart { part, .. } = i {
                    Some(part.id())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(ids, ["a1:1", "a1:2"]);
        assert!(matches!(
            items[2],
            L::TurnEnded {
                outcome: Outcome::Done,
                ..
            }
        ));
    }

    #[test]
    fn refused_and_failed_tool_calls_are_tool_results() {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/chat/claude/session-rejected-tool.jsonl"),
        )
        .unwrap();
        let (_d, mut r) = reader_with(&text);
        let results: Vec<LogItem> = r
            .poll()
            .into_iter()
            .filter(|i| matches!(i, LogItem::ToolResult { .. }))
            .collect();
        let input = r#"{"command":"rm -rf build","description":"Remove the build directory"}"#;
        assert_eq!(results.len(), 3, "{results:?}");
        match &results[0] {
            LogItem::ToolResult {
                tool_name,
                input: i,
                kind,
                at_ms,
                ..
            } => {
                assert_eq!(tool_name, "Bash");
                assert_eq!(i, input, "compact, keys sorted");
                assert_eq!(*kind, ToolResultKind::Rejected);
                assert_eq!(
                    *at_ms,
                    parse_rfc3339_ms("2026-10-16T10:00:05.000Z").unwrap()
                );
            }
            other => panic!("{other:?}"),
        }
        match &results[1] {
            LogItem::ToolResult {
                input: i,
                kind,
                text,
                ..
            } => {
                assert_eq!(i, input, "the same input in another key order");
                assert_eq!(*kind, ToolResultKind::Failed);
                assert_eq!(text, "Denied from Astation", "the hook's message as it is");
            }
            other => panic!("{other:?}"),
        }
        // "No" with a typed instruction (text checked against a live Claude
        // Code 2.1.301): still a refusal at the dialog.
        match &results[2] {
            LogItem::ToolResult { kind, text, .. } => {
                assert_eq!(*kind, ToolResultKind::Rejected);
                assert!(text.ends_with("the user said:\nuse echo instead"), "{text}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn timestamp_parsing() {
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:01.5Z"), Some(1500));
        assert_eq!(
            parse_rfc3339_ms("2026-10-15T01:00:00+01:00"),
            parse_rfc3339_ms("2026-10-15T00:00:00Z")
        );
        assert_eq!(parse_rfc3339_ms("garbage"), None);
    }

    #[test]
    fn tool_summaries_are_short_and_safe() {
        use serde_json::json;
        assert_eq!(
            summarize_tool("Bash", &json!({"command":"echo hi\nrm x"})),
            "echo hi"
        );
        let long = summarize_tool("Bash", &json!({"command":"é".repeat(200)}));
        assert_eq!(long.chars().count(), 120);
        assert!(long.ends_with('…'));
        assert_eq!(summarize_tool("Read", &json!({"file_path":"/a/b"})), "/a/b");
        assert_eq!(
            summarize_tool("NotebookEdit", &json!({"notebook_path":"/n"})),
            "/n"
        );
        assert_eq!(summarize_tool("Grep", &json!({"pattern":"foo"})), "foo");
        assert_eq!(
            summarize_tool("WebFetch", &json!({"url":"http://x"})),
            "http://x"
        );
        assert_eq!(summarize_tool("WebSearch", &json!({"query":"q"})), "q");
        assert_eq!(summarize_tool("Task", &json!({"prompt":"p"})), "");
        let asked = json!({"questions":[{"question":" \nTea or coffee?\nBoth are hot."}]});
        assert_eq!(summarize_tool("AskUserQuestion", &asked), "Tea or coffee?");
        assert_eq!(
            summarize_tool("ExitPlanMode", &json!({"plan":"\n# Make tea\nBoil water."})),
            "# Make tea"
        );
        assert_eq!(summarize_tool("Bash", &json!({})), "");
        // Redacted before the cut, which would leave a part of it.
        let key = "sk-proj-abcdef1234567890ABCDEF";
        let command = format!("{} {key}", "x".repeat(105));
        let cut = summarize_tool("Bash", &json!({ "command": command }));
        assert!(!cut.contains("sk-"), "{cut}");
    }

    #[test]
    fn the_part_of_an_mcp_call_says_what_it_asks() {
        use serde_json::json;
        let s = |input: Value| summarize_tool("mcp__docs__search", &input);
        assert_eq!(s(json!({"text": "b", "query": "a"})), "a");
        assert_eq!(s(json!({"query": " ", "url": "http://x"})), "http://x");
        assert_eq!(s(json!({"question": "\n Tea?\nHot."})), "Tea?");
        let queries = json!({"limit": 5, "queries": [{"index": "en"}, {"query": "token server"}]});
        assert_eq!(s(queries), "token server");
        assert_eq!(
            s(json!({"id": 7, "tags": ["a"]})),
            r#"{"id":7,"tags":["a"]}"#
        );
        assert_eq!(s(json!({})), "");
        assert_eq!(s(json!({"id": "x".repeat(200)})).chars().count(), 120);
    }

    #[test]
    fn multibyte_line_split_mid_codepoint() {
        let l = user_line("u1", r#""promptId":"p","#, r#""café 😀 ok""#);
        let pos = l.find('😀').unwrap() + 2; // inside the emoji
        let (a, b) = l.as_bytes().split_at(pos);
        let (_d, mut r) = reader_with("");
        std::fs::write(r.path(), a).unwrap();
        assert!(r.poll().is_empty());
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(r.path())
            .unwrap();
        f.write_all(b).unwrap();
        drop(f);
        let items = r.poll();
        assert!(
            matches!(&items[0], L::UserMessage { text, .. } if text == "café 😀 ok"),
            "{items:?}"
        );
    }

    #[test]
    fn seen_set_is_bounded() {
        let mut s = String::new();
        for i in 0..5 {
            s += &user_line(&format!("u{i}"), "", r#""x""#);
        }
        let (_d, mut r) = reader_with(&s);
        r.seen_cap = 2;
        assert_eq!(r.poll().len(), 5);
        assert_eq!(r.seen.len(), 2);
        assert!(r.seen.contains("u4") && r.seen.contains("u3"));
        r.reread_from_start();
        // evicted ids are accepted again (the set stays bounded)
        let again = r.poll();
        assert!(matches!(&again[0], L::UserMessage { id, .. } if id == "u0"));
        assert!(r.seen.len() <= 2);
    }

    #[test]
    fn tool_result_prompt_id_sets_turn_for_following_parts() {
        let mut s = user_line(
            "t1",
            r#""promptId":"pX","#,
            r#"[{"type":"tool_result","tool_use_id":"x","content":"ok"}]"#,
        );
        s += r#"{"type":"assistant","uuid":"a1","message":{"id":"m1","content":[{"type":"text","text":"hi"}]}}"#;
        s += "\n";
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        assert_eq!(items.len(), 1);
        assert!(matches!(&items[0], L::AssistantPart { turn_id, .. } if turn_id == "pX"));
    }

    #[test]
    fn truncated_file_resets_offset() {
        let (_d, mut r) = reader_with(&user_line("u1", "", r#""hello there long""#));
        assert_eq!(r.poll().len(), 1);
        std::fs::write(r.path(), user_line("u2", "", r#""x""#)).unwrap();
        let items = r.poll();
        assert_eq!(items.len(), 1);
        assert!(matches!(&items[0], L::UserMessage { id, .. } if id == "u2"));
    }

    #[test]
    fn timestamp_edge_cases() {
        assert_eq!(
            parse_rfc3339_ms("2024-02-29T00:00:00Z"),
            Some(1_709_164_800_000)
        );
        assert_eq!(
            parse_rfc3339_ms("2000-03-01T00:00:00Z"),
            Some(951_868_800_000)
        );
        assert_eq!(
            parse_rfc3339_ms("2024-01-01T00:00:00-05:00"),
            parse_rfc3339_ms("2024-01-01T05:00:00Z")
        );
        assert_eq!(parse_rfc3339_ms("1970-01-01T00:00:02Z"), Some(2000));
        assert_eq!(parse_rfc3339_ms("2023-02-29T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_ms("2024-+1-01T00:00:00Z"), None);
        assert_eq!(parse_rfc3339_ms("2024-01-01T00:00:00+é:00"), None);
        assert_eq!(parse_rfc3339_ms("2024-01-01T00:00:00éééé"), None);
    }
}
