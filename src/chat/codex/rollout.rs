//! Incremental reader for Codex's rollout transcript
//! (`$CODEX_HOME/sessions/YYYY/MM/DD/rollout-<time>-<session_id>.jsonl`,
//! `designs/fixtures/codex-hooks/README.md` §2).
//!
//! Lines are `{timestamp, ordinal, type, payload}`. Only the UI-level
//! records count:
//!
//! - `event_msg task_started{turn_id}` → `LogItem::TurnStarted` (the turn is
//!   working: also a compaction's, which has no prompt);
//! - `event_msg item_completed{turn_id, item}`: `UserMessage` →
//!   `LogItem::UserMessage`, `AgentMessage` (either phase, empty text
//!   skipped) → a text part, and a `Sign::Later` when it asks something with
//!   choices (`take_signs`), `CommandExecution` → a tool part, or, from the
//!   source `user_shell`, a person's `!` command and what it printed,
//!   `McpToolCall` → a tool part, `Plan` → a `Sign::Plan`; every other item (`Reasoning`, `ContextCompaction`, …) is
//!   skipped;
//! - `event_msg task_complete{turn_id}` → `TurnEnded` done, `turn_aborted`
//!   → `TurnEnded` interrupted.
//!
//! Everything else (`response_item`s, developer messages, `world_state`,
//! `turn_context`, `compacted`, token records, …) is skipped, as is any
//! record type this reader doesn't know. A known record without the ids the
//! reader relies on is a format change: a fatal `Problem` (chat is
//! withdrawn). A task that starts while a user turn runs (an automatic
//! compaction inside the turn) neither starts nor ends anything: the turn
//! goes on. Messages arrive whole (Codex writes no deltas, and an
//! interrupted turn's partial answer is never written).

use std::collections::{HashSet, VecDeque};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::chat::adapter::{LogItem, Outcome, Part};
use crate::chat::claude::transcript::{parse_rfc3339_ms, summarize_tool};
use crate::chat::codex::async_questions::{self, AsyncQuestion};
use crate::chat::codex::questions::Sign;
use crate::chat::shell;

const SEEN_CAP: usize = 10_000;
/// Bytes read per poll (the rest waits for the next).
const MAX_READ: u64 = 8 * 1024 * 1024;
/// A line longer than this is skipped (with a notice).
const MAX_LINE: usize = 8 * 1024 * 1024;
/// The tool name a command execution is shown under (Codex's hooks call
/// its shell tool `Bash` too).
pub const COMMAND_TOOL: &str = "Bash";

pub struct RolloutReader {
    path: PathBuf,
    offset: u64,
    pending: Vec<u8>,
    seen: HashSet<String>,
    seen_order: VecDeque<String>,
    seen_cap: usize,
    /// The user turn running (its `task_started` read, no end yet).
    active: Option<String>,
    /// Tasks started inside `active` (compaction): their ends are not the
    /// turn's.
    nested: HashSet<String>,
    /// Dropping the rest of an over-long line, up to its newline.
    skipping: bool,
    max_read: u64,
    max_line: usize,
    /// What the records read since `take_signs` say of Codex's questions.
    signs: Vec<Sign>,
}

impl RolloutReader {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            offset: 0,
            pending: Vec::new(),
            seen: HashSet::new(),
            seen_order: VecDeque::new(),
            seen_cap: SEEN_CAP,
            active: None,
            nested: HashSet::new(),
            skipping: false,
            max_read: MAX_READ,
            max_line: MAX_LINE,
            signs: Vec::new(),
        }
    }

    /// The questions, plans and prompts read since the last call.
    pub fn take_signs(&mut self) -> Vec<Sign> {
        std::mem::take(&mut self.signs)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Bytes read per poll (tests: a small one splits a rollout over
    /// several polls).
    #[cfg(test)]
    pub fn set_max_read(&mut self, max_read: u64) {
        self.max_read = max_read;
    }

    /// Everything there now: polls until the reader reached the file's
    /// length as it is at the call (a poll reads at most `max_read`), or a
    /// poll makes no progress. Lines appended meanwhile may come too.
    pub fn read_to_end(&mut self) -> Vec<LogItem> {
        let len = std::fs::symlink_metadata(&self.path)
            .ok()
            .filter(|m| m.is_file())
            .map_or(0, |m| m.len());
        let mut out = self.poll();
        while self.offset < len {
            let before = self.offset;
            out.extend(self.poll());
            if self.offset <= before {
                break;
            }
        }
        out
    }

    #[cfg(test)]
    fn reread_from_start(&mut self) {
        self.offset = 0;
        self.pending.clear();
    }

    /// Read new complete lines since the last call (at most `MAX_READ`
    /// bytes) and map them to LogItems. The rollout is never read through a
    /// symlink.
    pub fn poll(&mut self) -> Vec<LogItem> {
        use std::os::unix::fs::OpenOptionsExt;
        let mut out = Vec::new();
        let Ok(mut file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.path)
        else {
            return out;
        };
        if !file.metadata().is_ok_and(|m| m.is_file()) {
            return out;
        }
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len < self.offset {
            // truncated or replaced: start over (the seen set prevents duplicates)
            self.offset = 0;
            self.pending.clear();
            self.skipping = false;
        }
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return out;
        }
        let mut buf = Vec::new();
        if (&mut file)
            .take(self.max_read)
            .read_to_end(&mut buf)
            .is_err()
        {
            return out;
        }
        self.offset += buf.len() as u64;
        self.pending.extend_from_slice(&buf);
        if self.skipping {
            match self.pending.iter().position(|b| *b == b'\n') {
                Some(nl) => {
                    self.pending.drain(..=nl);
                    self.skipping = false;
                }
                None => {
                    self.pending.clear();
                    return out;
                }
            }
        }

        let Some(last_nl) = self.pending.iter().rposition(|b| *b == b'\n') else {
            self.check_line_length(&mut out);
            return out;
        };
        let rest = self.pending.split_off(last_nl + 1);
        let complete = std::mem::replace(&mut self.pending, rest);
        let mut garbage = false;
        for line in complete[..last_nl].split(|b| *b == b'\n') {
            if line.iter().all(|b| b.is_ascii_whitespace()) {
                continue;
            }
            match serde_json::from_slice::<Value>(line) {
                Ok(v) => self.map_record(&v, &mut out),
                Err(_) => {
                    if !garbage {
                        garbage = true;
                        out.push(LogItem::Problem {
                            detail: "rollout line is not valid JSON".into(),
                            fatal: false,
                        });
                    }
                }
            }
        }
        self.check_line_length(&mut out);
        out
    }

    /// An unfinished line already longer than `max_line` is dropped, up to
    /// its newline.
    fn check_line_length(&mut self, out: &mut Vec<LogItem>) {
        if self.pending.len() > self.max_line {
            self.pending.clear();
            self.skipping = true;
            out.push(LogItem::Problem {
                detail: "skipped a rollout line longer than 8 MiB".into(),
                fatal: false,
            });
        }
    }

    fn remember(&mut self, key: String) -> bool {
        if self.seen.contains(&key) {
            return false;
        }
        self.seen.insert(key.clone());
        self.seen_order.push_back(key);
        if self.seen_order.len() > self.seen_cap
            && let Some(old) = self.seen_order.pop_front()
        {
            self.seen.remove(&old);
        }
        true
    }

    fn map_record(&mut self, v: &Value, out: &mut Vec<LogItem>) {
        let fatal = |detail: String| LogItem::Problem {
            detail,
            fatal: true,
        };
        let Some(kind) = v.get("type").and_then(Value::as_str) else {
            out.push(fatal("rollout record has no type".into()));
            return;
        };
        if kind != "event_msg" {
            return;
        }
        let Some(payload) = v.get("payload").filter(|p| p.is_object()) else {
            out.push(fatal("rollout event has no payload".into()));
            return;
        };
        let Some(event) = payload.get("type").and_then(Value::as_str) else {
            out.push(fatal("rollout event has no type".into()));
            return;
        };
        if !matches!(
            event,
            "task_started" | "task_complete" | "turn_aborted" | "item_completed"
        ) {
            return;
        }
        let Some(turn_id) = payload.get("turn_id").and_then(Value::as_str) else {
            out.push(fatal(format!("rollout {event} has no turn_id")));
            return;
        };
        match event {
            "task_started" => {
                if !self.remember(format!("start:{turn_id}")) {
                    return;
                }
                let by_user =
                    payload.pointer("/turn_attribution/turn_trigger") == Some(&Value::from("user"));
                if self.active.is_some() && !by_user {
                    self.nested.insert(turn_id.to_string());
                    return;
                }
                let mode = payload.get("collaboration_mode_kind");
                self.signs.push(Sign::Turn {
                    plan_mode: mode.and_then(Value::as_str) == Some("plan"),
                });
                self.active = Some(turn_id.to_string());
                out.push(LogItem::TurnStarted {
                    turn_id: turn_id.to_string(),
                    by_user,
                });
            }
            "task_complete" | "turn_aborted" => {
                if !self.remember(format!("end:{turn_id}")) {
                    return;
                }
                if self.nested.remove(turn_id) {
                    return;
                }
                if self.active.as_deref() == Some(turn_id) {
                    self.active = None;
                }
                let outcome = if event == "task_complete" {
                    Outcome::Done
                } else {
                    Outcome::Interrupted
                };
                out.push(LogItem::TurnEnded {
                    turn_id: turn_id.to_string(),
                    outcome,
                    at_ms: created_at_ms(v, payload),
                });
            }
            _ => self.map_item(v, payload, turn_id, out),
        }
    }

    fn map_item(&mut self, v: &Value, payload: &Value, turn_id: &str, out: &mut Vec<LogItem>) {
        let item = payload.get("item");
        let Some(kind) = item.and_then(|i| i.get("type")).and_then(Value::as_str) else {
            out.push(LogItem::Problem {
                detail: "rollout item has no type".into(),
                fatal: true,
            });
            return;
        };
        let item = item.unwrap();
        if !matches!(
            kind,
            "UserMessage" | "AgentMessage" | "CommandExecution" | "McpToolCall" | "Plan"
        ) {
            return;
        }
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            out.push(LogItem::Problem {
                detail: format!("rollout {kind} has no id"),
                fatal: true,
            });
            return;
        };
        if !self.remember(format!("item:{id}")) {
            return;
        }
        let ts = created_at_ms(v, payload);
        let turn_id = turn_id.to_string();
        match kind {
            "UserMessage" => {
                let texts = texts(item);
                if texts.is_empty() {
                    return; // e.g. an image only: nothing to show as text
                }
                let text = texts.join("\n");
                self.signs.push(Sign::Prompt { text: text.clone() });
                out.push(LogItem::UserMessage {
                    id: id.to_string(),
                    turn_id,
                    text: async_questions::shown(text),
                    created_at_ms: ts,
                });
            }
            // Its card shows it, once Codex asks what to do with it.
            "Plan" => {
                let text = item.get("text").and_then(Value::as_str).unwrap_or_default();
                self.signs.push(Sign::Plan {
                    id: id.to_string(),
                    turn: turn_id,
                    text: text.to_string(),
                    at_ms: ts,
                });
            }
            "AgentMessage" => {
                let questions = AsyncQuestion::read(item);
                if !questions.is_empty() {
                    let at_ms = ts;
                    self.signs.push(Sign::Later { questions, at_ms });
                }
                let texts: Vec<&str> = texts(item).into_iter().filter(|t| !t.is_empty()).collect();
                let multi = texts.len() > 1;
                for (i, text) in texts.into_iter().enumerate() {
                    let part_id = if multi {
                        format!("{id}:{i}")
                    } else {
                        id.to_string()
                    };
                    out.push(LogItem::AssistantPart {
                        message_id: id.to_string(),
                        part: Part::Text {
                            id: part_id,
                            markdown: text.to_string(),
                        },
                        turn_id: turn_id.clone(),
                        created_at_ms: ts,
                        error: false,
                    });
                }
            }
            _ if item.get("source").and_then(Value::as_str) == Some("user_shell") => {
                let started = payload.get("started_at_ms").and_then(Value::as_i64);
                out.push(LogItem::Shell {
                    id: id.to_string(),
                    turn_id: turn_id.clone(),
                    text: format!("!{}", command_text(item)),
                    created_at_ms: started.unwrap_or(ts),
                });
                let printed = item.get("aggregated_output").and_then(Value::as_str);
                let code = item.get("exit_code").and_then(Value::as_u64);
                out.push(LogItem::ShellOutput {
                    id: id.to_string(),
                    turn_id,
                    text: shell::output(printed.unwrap_or_default()),
                    // A command that was stopped has -1.
                    exit_code: code.and_then(|code| u8::try_from(code).ok()),
                });
            }
            _ => {
                let (name, input) = if kind == "McpToolCall" {
                    let arguments = item.get("arguments").cloned();
                    (mcp_name(item), arguments.unwrap_or_default())
                } else {
                    let command = command_text(item);
                    let input = serde_json::json!({ "command": command });
                    (COMMAND_TOOL.to_string(), input)
                };
                out.push(LogItem::AssistantPart {
                    message_id: id.to_string(),
                    part: Part::Tool {
                        id: id.to_string(),
                        summary: summarize_tool(&name, &input),
                        name,
                    },
                    turn_id,
                    created_at_ms: ts,
                    error: false,
                });
            }
        }
    }
}

/// The text entries of an item's `content` (`text` for user messages,
/// `Text` for agent messages).
fn texts(item: &Value) -> Vec<&str> {
    item.get("content")
        .and_then(Value::as_array)
        .map(|c| {
            c.iter()
                .filter(|b| {
                    b.get("type")
                        .and_then(Value::as_str)
                        .is_some_and(|t| t.eq_ignore_ascii_case("text"))
                })
                .filter_map(|b| b.get("text").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default()
}

/// The name of a called MCP tool as Codex's hooks and approvals have it (its
/// `sanitize_responses_api_tool_name` and `join_tool_name`).
fn mcp_name(item: &Value) -> String {
    let of = |field: &str| -> String {
        let name = item.get(field).and_then(Value::as_str).unwrap_or_default();
        (name.chars())
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect()
    };
    let (server, tool) = (of("server"), of("tool"));
    let (server, tool) = (server.trim_end_matches('_'), tool.trim_start_matches('_'));
    format!("mcp__{server}__{tool}")
}

/// The command a `CommandExecution` ran: the script of `<shell> -lc
/// <script>`, else the argv joined.
fn command_text(item: &Value) -> String {
    let argv: Vec<&str> = item
        .get("command")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    match argv.as_slice() {
        [_, flag, script] if matches!(*flag, "-lc" | "-c") => script.to_string(),
        _ => argv.join(" "),
    }
}

/// The item's completion time, else the record's timestamp, else 0.
fn created_at_ms(v: &Value, payload: &Value) -> i64 {
    payload
        .get("completed_at_ms")
        .and_then(Value::as_i64)
        .or_else(|| {
            v.get("timestamp")
                .and_then(Value::as_str)
                .and_then(parse_rfc3339_ms)
        })
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chat::adapter::LogItem as L;

    pub(crate) const ROLLOUT_A: &str =
        include_str!("../../../designs/fixtures/codex-hooks/rollout-session-A.jsonl");
    pub(crate) const ROLLOUT_B: &str = include_str!(
        "../../../designs/fixtures/codex-hooks/rollout-session-B-new-and-compact.jsonl"
    );

    fn reader_with(content: &str) -> (tempfile::TempDir, RolloutReader) {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("r.jsonl");
        std::fs::write(&p, content).unwrap();
        (dir, RolloutReader::new(p))
    }

    /// The fixture's line with `ordinal` `n`.
    fn line(src: &str, n: u64) -> String {
        src.lines()
            .find(|l| serde_json::from_str::<Value>(l).unwrap()["ordinal"] == n)
            .unwrap()
            .to_string()
            + "\n"
    }

    fn turns(items: &[LogItem]) -> Vec<(String, &'static str)> {
        items
            .iter()
            .filter_map(|i| match i {
                L::TurnStarted { turn_id, .. } => Some((turn_id.clone(), "start")),
                L::TurnEnded {
                    turn_id,
                    outcome: Outcome::Done,
                    ..
                } => Some((turn_id.clone(), "done")),
                L::TurnEnded {
                    turn_id,
                    outcome: Outcome::Interrupted,
                    ..
                } => Some((turn_id.clone(), "interrupted")),
                _ => None,
            })
            .collect()
    }

    /// The item that Codex 0.180 writes for a call to an MCP server (from its
    /// source, `McpToolCallItem`), named as in its hooks.
    #[test]
    fn a_call_to_an_mcp_server_is_a_tool_part() {
        let call = |id: &str, server: &str, tool: &str, arguments: Value| {
            let item = serde_json::json!({
                "type": "McpToolCall", "id": id, "server": server, "tool": tool,
                "arguments": arguments, "status": "completed",
                "result": {"content": [{"type": "text", "text": "the answer"}]},
            });
            let payload = serde_json::json!({"type": "item_completed", "turn_id": "t1", "item": item,
                                             "completed_at_ms": 5});
            format!(
                "{}\n",
                serde_json::json!({"type": "event_msg", "payload": payload})
            )
        };
        let asked = serde_json::json!({"queries": [{"query": "token server"}]});
        let lines = [
            call("c1", "agora-docs_", "_search.en", asked),
            call("c2", "docs", "list", Value::Null),
        ];
        let (_d, mut r) = reader_with(&lines.concat());
        let part = |id: &str, name: &str, summary: &str| L::AssistantPart {
            message_id: id.into(),
            part: Part::Tool {
                id: id.into(),
                name: name.into(),
                summary: summary.into(),
            },
            turn_id: "t1".into(),
            created_at_ms: 5,
            error: false,
        };
        let expected = [
            part("c1", "mcp__agora_docs__search_en", "token server"),
            part("c2", "mcp__docs__list", ""),
        ];
        assert_eq!(r.poll(), expected);
    }

    /// What Codex 0.180 records for `!` commands (captured): one that went to
    /// its end, and one that Escape stopped.
    #[test]
    fn a_shell_command_is_a_persons_message_with_its_output() {
        let event = |payload: Value| serde_json::json!({"type": "event_msg", "payload": payload});
        let item = |turn: &str, id: &str, command: &str, status: &str, out: &str, code: i64| {
            event(serde_json::json!({
                "type": "item_completed", "turn_id": turn,
                "item": {
                    "type": "CommandExecution", "id": id,
                    "command": ["/usr/bin/zsh", "-lc", command],
                    "parsed_cmd": [{"type": "unknown", "cmd": command}],
                    "source": "user_shell", "status": status,
                    "aggregated_output": out, "exit_code": code,
                },
                "started_at_ms": 1_798_697_257_635_i64, "completed_at_ms": 1_798_697_261_785_i64,
            }))
        };
        let started = |turn: &str| {
            let by = serde_json::json!({"turn_id": turn, "turn_trigger": null});
            event(
                serde_json::json!({"type": "task_started", "turn_id": turn, "turn_attribution": by}),
            )
        };
        let told = |text: &str| {
            let content = serde_json::json!([{"type": "input_text", "text": text}]);
            let message =
                serde_json::json!({"type": "message", "role": "user", "content": content});
            serde_json::json!({"type": "response_item", "payload": message})
        };
        let records = [
            started("t1"),
            item(
                "t1",
                "i1",
                "echo started; echo end",
                "completed",
                "started\nend\n",
                0,
            ),
            told(
                "<user_shell_command>\n<command>\necho started; echo end\n</command>\n<result>\nExit code: 0\nDuration: 4.1498 seconds\nOutput:\nstarted\nend\n\n</result>\n</user_shell_command>",
            ),
            event(
                serde_json::json!({"type": "task_complete", "turn_id": "t1", "last_agent_message": null}),
            ),
            started("t2"),
            told(
                "<user_shell_command>\n<command>\nsleep 23.72\n</command>\n<result>\nExit code: -1\nDuration: 0.0000 seconds\nOutput:\ncommand aborted by user\n</result>\n</user_shell_command>",
            ),
            item(
                "t2",
                "i2",
                "sleep 23.72",
                "failed",
                "command aborted by user",
                -1,
            ),
            event(
                serde_json::json!({"type": "turn_aborted", "turn_id": "t2", "reason": "interrupted"}),
            ),
        ];
        let lines: String = records.iter().map(|r| format!("{r}\n")).collect();
        let (_d, mut r) = reader_with(&lines);
        let items = r.poll();
        let shell = |id: &str, turn: &str, text: &str| L::Shell {
            id: id.into(),
            turn_id: turn.into(),
            text: text.into(),
            created_at_ms: 1_798_697_257_635,
        };
        let printed = |id: &str, turn: &str, text: &str, exit_code: Option<u8>| L::ShellOutput {
            id: id.into(),
            turn_id: turn.into(),
            text: text.into(),
            exit_code,
        };
        assert_eq!(
            items[1..3],
            [
                shell("i1", "t1", "!echo started; echo end"),
                printed("i1", "t1", "started\nend\n", Some(0)),
            ]
        );
        assert_eq!(
            items[5..7],
            [
                shell("i2", "t2", "!sleep 23.72"),
                printed("i2", "t2", "command aborted by user", None),
            ]
        );
        assert_eq!(items.len(), 8, "{items:?}");
        assert_eq!(turns(&items)[3], ("t2".into(), "interrupted"));
    }

    #[test]
    fn session_a_maps_prompts_answers_tools_and_turns() {
        let (_d, mut r) = reader_with(ROLLOUT_A);
        let items = r.poll();
        assert!(
            !items.iter().any(|i| matches!(i, L::Problem { .. })),
            "{items:?}"
        );
        let expect: Vec<(String, &str)> = [
            ("<turn-1>", "start"),
            ("<turn-1>", "done"),
            ("<turn-2>", "start"),
            ("<turn-2>", "done"),
            ("<turn-3>", "start"),
            ("<turn-3>", "done"),
            ("<turn-4>", "start"),
            ("<turn-4>", "interrupted"),
            ("<turn-5>", "start"),
            ("<turn-5>", "interrupted"),
            ("<turn-6>", "start"),
            ("<turn-6>", "done"),
        ]
        .iter()
        .map(|(t, k)| (t.to_string(), *k))
        .collect();
        assert_eq!(turns(&items), expect);

        let users: Vec<(&str, &str, &str)> = items
            .iter()
            .filter_map(|i| match i {
                L::UserMessage {
                    id, turn_id, text, ..
                } => Some((id.as_str(), turn_id.as_str(), text.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(users.len(), 6, "{users:?}");
        assert_eq!(
            users[0],
            ("<id-2>", "<turn-1>", "Reply with exactly the word: pong")
        );
        // the bracketed two-line paste keeps its newline
        assert_eq!(
            users[4].2,
            "Two lines follow.\nRun the shell command: touch two.txt . Do nothing else."
        );
        // never the <environment_context> user message
        assert!(!users.iter().any(|u| u.2.contains("environment_context")));

        let parts: Vec<(&str, &Part, &str)> = items
            .iter()
            .filter_map(|i| match i {
                L::AssistantPart {
                    message_id,
                    part,
                    turn_id,
                    ..
                } => Some((message_id.as_str(), part, turn_id.as_str())),
                _ => None,
            })
            .collect();
        let ids: Vec<&str> = parts.iter().map(|p| p.0).collect();
        // <msg-8> is an empty final answer: skipped; no reasoning (<rs-1>)
        assert_eq!(
            ids,
            [
                "<msg-6>", "<exec-1>", "<msg-10>", "<exec-3>", "<msg-11>", "<msg-17>"
            ]
        );
        assert_eq!(
            parts[0].1,
            &Part::Text {
                id: "<msg-6>".into(),
                markdown: "pong".into()
            }
        );
        assert_eq!(parts[0].2, "<turn-1>");
        assert_eq!(
            parts[1].1,
            &Part::Tool {
                id: "<exec-1>".into(),
                name: "Bash".into(),
                summary: "touch made.txt".into()
            }
        );
        assert!(matches!(parts[3].1, Part::Tool { summary, .. } if summary == "cat notes.txt"));
        // the commentary (mid-turn update) is a message too
        assert!(
            matches!(parts[2].1, Part::Text { markdown, .. } if markdown.starts_with("I\u{2019}ll read notes.txt"))
        );
        // times from the item's completion
        assert!(matches!(&items[1], L::UserMessage { created_at_ms, .. }
            if *created_at_ms == 1_792_215_172_019));
    }

    #[test]
    fn manual_compaction_is_a_turn_without_messages() {
        let (_d, mut r) = reader_with(ROLLOUT_B);
        let items = r.poll();
        assert!(
            !items.iter().any(|i| matches!(i, L::Problem { .. })),
            "{items:?}"
        );
        let expect: Vec<(String, &str)> = vec![
            ("<turn-7>".into(), "start"),
            ("<turn-7>".into(), "done"),
            ("<turn-8>".into(), "start"),
            ("<turn-8>".into(), "done"),
        ];
        assert_eq!(turns(&items), expect);
        // the summary (a response_item assistant message) is never chat
        let after: Vec<&LogItem> = items
            .iter()
            .skip_while(|i| !matches!(i, L::TurnStarted { turn_id, .. } if turn_id == "<turn-8>"))
            .collect();
        assert_eq!(after.len(), 2, "{after:?}");
        assert!(!format!("{items:?}").contains("Current Prog"));
    }

    #[test]
    fn compaction_inside_a_user_turn_keeps_the_turn() {
        // session B's compaction task, spliced into turn 7 before its answer
        let mut s = String::new();
        for n in [1, 9] {
            s += &line(ROLLOUT_B, n);
        }
        for n in [15, 17, 20, 25, 26] {
            s += &line(ROLLOUT_B, n);
        }
        for n in [10, 14] {
            s += &line(ROLLOUT_B, n);
        }
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        let expect: Vec<(String, &str)> =
            vec![("<turn-7>".into(), "start"), ("<turn-7>".into(), "done")];
        assert_eq!(turns(&items), expect, "{items:?}");
        assert!(
            matches!(items.last(), Some(L::TurnEnded { turn_id, .. }) if turn_id == "<turn-7>")
        );
        assert!(items.iter().any(|i| matches!(i, L::AssistantPart { .. })));
    }

    #[test]
    fn a_user_turn_after_a_turn_that_never_ended_starts_anew() {
        // turn 1 started, its end lost (crash); turn 2 is still a turn
        let mut s = line(ROLLOUT_A, 1);
        s += &line(ROLLOUT_A, 16);
        s += &line(ROLLOUT_A, 29);
        let (_d, mut r) = reader_with(&s);
        let expect: Vec<(String, &str)> = vec![
            ("<turn-1>".into(), "start"),
            ("<turn-2>".into(), "start"),
            ("<turn-2>".into(), "done"),
        ];
        assert_eq!(turns(&r.poll()), expect);
    }

    #[test]
    fn unknown_records_and_items_are_skipped() {
        let renamed =
            line(ROLLOUT_A, 9).replace("\"type\": \"UserMessage\"", "\"type\": \"FutureItem\"");
        let new_kind = line(ROLLOUT_A, 14).replace("\"task_complete\"", "\"task_paused\"");
        let new_record = line(ROLLOUT_A, 6).replace("\"world_state\"", "\"new_state\"");
        let (_d, mut r) = reader_with(&(renamed + &new_kind + &new_record));
        assert!(r.poll().is_empty());
    }

    #[test]
    fn missing_ids_are_a_format_change() {
        for (n, from, to) in [
            (9, "\"id\": \"<id-2>\"", "\"uid\": \"<id-2>\""),
            (10, "\"turn_id\": \"<turn-1>\"", "\"turn\": \"<turn-1>\""),
            (14, "\"turn_id\": \"<turn-1>\"", "\"turn\": \"<turn-1>\""),
            (1, "\"type\": \"event_msg\"", "\"kind\": \"event_msg\""),
            (9, "\"type\": \"UserMessage\"", "\"kind\": \"UserMessage\""),
        ] {
            let bad = line(ROLLOUT_A, n).replacen(from, to, if n == 14 { 2 } else { 1 });
            assert_ne!(bad, line(ROLLOUT_A, n), "{n} {from}");
            let (_d, mut r) = reader_with(&bad);
            let items = r.poll();
            assert!(
                matches!(&items[..], [L::Problem { fatal: true, .. }]),
                "{n} {from}: {items:?}"
            );
        }
    }

    #[test]
    fn garbage_line_is_a_problem_not_a_stop() {
        let s = format!("not json\nalso bad\n{}", line(ROLLOUT_A, 9));
        let (_d, mut r) = reader_with(&s);
        let items = r.poll();
        assert_eq!(items.len(), 2);
        assert!(matches!(&items[0], L::Problem { fatal: false, .. }));
        assert!(matches!(&items[1], L::UserMessage { .. }));
    }

    #[test]
    fn partial_lines_wait_and_rereads_are_deduplicated() {
        let l = line(ROLLOUT_A, 10);
        let (half, rest) = l.split_at(l.len() / 2);
        let (_d, mut r) = reader_with(half);
        assert!(r.poll().is_empty());
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(r.path())
            .unwrap();
        std::io::Write::write_all(&mut f, rest.as_bytes()).unwrap();
        drop(f);
        assert_eq!(r.poll().len(), 1);
        assert!(r.poll().is_empty());
        r.reread_from_start();
        assert!(r.poll().is_empty());
        // a missing file is retried
        let mut later = RolloutReader::new(_d.path().join("later.jsonl"));
        assert!(later.poll().is_empty());
        std::fs::write(later.path(), line(ROLLOUT_A, 9)).unwrap();
        assert_eq!(later.poll().len(), 1);
    }

    #[test]
    fn reads_are_bounded_and_an_over_long_line_is_skipped() {
        let good = line(ROLLOUT_A, 9);
        let long = format!(
            "{{\"type\": \"x\", \"pad\": \"{}\"}}\n",
            "a".repeat(2 * good.len())
        );
        let (_d, mut r) = reader_with(&(long.clone() + &good));
        r.max_line = good.len() + 10;
        r.max_read = 64;
        let mut items = Vec::new();
        for _ in 0..40 {
            items.extend(r.poll());
        }
        assert!(
            matches!(&items[..], [L::Problem { fatal: false, .. }, L::UserMessage { id, .. }]
            if id == "<id-2>"),
            "{items:?}"
        );
        assert!(r.pending.is_empty());
    }

    #[test]
    fn a_symlinked_rollout_is_not_followed() {
        let (d, _r) = reader_with(&line(ROLLOUT_A, 9));
        let link = d.path().join("link.jsonl");
        std::os::unix::fs::symlink(d.path().join("r.jsonl"), &link).unwrap();
        assert!(RolloutReader::new(link).poll().is_empty());
    }

    #[test]
    fn seen_set_is_bounded() {
        let (_d, mut r) = reader_with(ROLLOUT_A);
        r.seen_cap = 3;
        assert!(!r.poll().is_empty());
        assert_eq!(r.seen.len(), 3);
    }
}
