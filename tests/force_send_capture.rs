//! Chat force send's capture: what the REAL Claude Code and Codex CLIs do
//! with input typed while a turn runs (a session-v1 `prompt` with `"deliver":
//! "now"` is written to the agent's input even then; agreed with Astation on
//! #120). It answers, for each CLI: which hooks fire, what its transcript or
//! rollout records, what its screen shows, and whether the input starts a
//! new turn, joins the running one or waits for its end. A capture, not a
//! behaviour test: it asserts only that each scenario ended with the
//! session ready and wrote its files.
//!
//! Costs real API calls (two turns or so per scenario, and Codex's first
//! prompt typed in its terminal), so it never runs in a normal `cargo test`:
//!
//! ```sh
//! # Only the variables the agents need, never a whole credentials file:
//! export OSS_API_KEY=… ANTHROPIC_AUTH_TOKEN=… # (and ANTHROPIC_BASE_URL)
//! ATEM_REAL_AGENTS=1 ATEM_CAPTURE_OUT=<dir> cargo test --test force_send_capture -- --ignored --nocapture --test-threads=1
//! ```
//!
//! - `ATEM_REAL_AGENTS=1`: run (without it every test skips);
//! - `ATEM_CAPTURE_OUT=<dir>`: where the capture goes;
//! - Claude: `ANTHROPIC_AUTH_TOKEN` (or `ANTHROPIC_API_KEY`), optionally
//!   `ANTHROPIC_BASE_URL`; `ATEM_REAL_CLAUDE_MODEL` picks the model
//!   (default `haiku`);
//! - Codex: `--profile oss`, its provider's non-secret fields copied from
//!   `~/.codex/config.toml` (and the model from `~/.codex/oss.config.toml`),
//!   its key from the variable that provider names (`env_key`, e.g.
//!   `OSS_API_KEY`).
//!
//! The rig and the launches are `real_agents`'s (`tests/real_agents/mod.rs`):
//! the real `atem runtime` and workers on a temp profile, a fake Astation
//! and an authenticated r9 channel of a native member; each agent's process
//! gets only its own variables, and no credential value is printed, logged
//! or written (screens go out redacted, every other file through `scrub`).
//! A debug build only: it drives two debug hooks of the runtime
//! (`src/runtime/test_hooks.rs`), compiled out of release builds.
//!
//! For each agent (Claude Code, then Codex with `[codex] hooks = true`),
//! each scenario in a fresh rig and session:
//!
//! 1. `during-tool`: a session-v1 `submit` of kind `prompt` (as Astation's
//!    chat Send: `acquire: true`) asks for a slow tool (`sleep 20`, then the
//!    word FIRST). Once the tool started (its PreToolUse hook read, then
//!    3 s), the second input, "Also answer with the single word SECOND.", is
//!    written.
//! 2. `during-text`: the prompt asks for a long answer and no tool (counting
//!    to 200 in words, then FIRST); the second input is written once the
//!    answer shows on the screen.
//!
//! Then the test waits for the session to be ready and quiet (at most 180 s
//! from the second input).
//!
//! The second input goes through `ATEM_TEST_CHAT_PASTE`: the broker pastes
//! it as it pastes a chat prompt (`BrokerSession::paste` →
//! `PtyInput::paste_fenced`: `ESC [200~`, the text, `ESC [201~`, CR, in one
//! write), without today's busy check (`ChatSession::submit`). Hook events
//! come from `ATEM_TEST_HOOK_EVENTS`: the worker keeps each event file of
//! Atem's own hooks before its adapter reads and deletes it, so the capture
//! sees exactly what Atem's adapters see.
//!
//! Written to `$ATEM_CAPTURE_OUT/<claude|codex>/<during-tool|during-text>/`:
//! `hooks.jsonl` (every hook event of the session, setup included: its name,
//! when Atem read it, its payload), `transcript.jsonl` (Claude) or
//! `rollout.jsonl` (Codex) from the first prompt on, `screens.txt` (redacted:
//! just before the second input, right after it, at the end), `atem.json`
//! (what Atem showed: the first prompt's receipts, the activity and chat
//! status transitions with times, everything the channel carried, and the
//! chat-v1 history read through the channel at the end) and `summary.md`,
//! drawn from those.
#![cfg(target_os = "linux")]

mod real_agents;
mod support;

use real_agents::*;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use support::Frontend;
use support::astation::FakeAstation;

/// The second input, written while the first prompt's turn runs.
const SECOND: &str = "Also answer with the single word SECOND.";
/// Its own words, which find it in the agents' records (an answer's SECOND
/// alone is not it).
const SECOND_MARK: &str = "single word SECOND";
/// The chat conversation open from before the first prompt.
const CONV: &str = "conv-capture";
/// From the second input to a ready, quiet session, at most.
const SETTLE: Duration = Duration::from_secs(180);
/// Ready, with no hook event, chat message, receipt or activity change for
/// this long: settled (a turn the second input starts after the first one
/// ended comes within it).
const QUIET: Duration = Duration::from_secs(10);
/// How long the second input waits for its moment (the tool running, the
/// answer showing) before it is written anyway.
const TRIGGER: Duration = Duration::from_secs(120);
/// The hook file of the second input (`ATEM_TEST_CHAT_PASTE`).
const PASTE_FILE: &str = "paste-1.json";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Agent {
    Claude,
    Codex,
}

impl Agent {
    fn name(self) -> &'static str {
        match self {
            Agent::Claude => "claude",
            Agent::Codex => "codex",
        }
    }

    /// The agent's own record of the session, as the capture names it.
    fn record_file(self) -> &'static str {
        match self {
            Agent::Claude => "transcript.jsonl",
            Agent::Codex => "rollout.jsonl",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// The second input while a tool runs.
    Tool,
    /// The second input while the answer is written.
    Text,
}

struct Scenario {
    name: &'static str,
    kind: Kind,
    prompt: &'static str,
}

fn scenarios(agent: Agent) -> [Scenario; 2] {
    let tool = match agent {
        Agent::Claude => {
            "Use the Bash tool to run `sleep 20`, then answer with the single word FIRST."
        }
        Agent::Codex => "Run the shell command `sleep 20`, then answer with the single word FIRST.",
    };
    [
        Scenario {
            name: "during-tool",
            kind: Kind::Tool,
            prompt: tool,
        },
        Scenario {
            name: "during-text",
            kind: Kind::Text,
            prompt: "Count from 1 to 200 in words, one per line, then write the single word FIRST. Do not use any tools.",
        },
    ]
}

#[test]
#[ignore = "real Claude Code; ATEM_REAL_AGENTS=1 ATEM_CAPTURE_OUT=<dir>"]
fn claude_force_send_capture() {
    capture(Agent::Claude);
}

#[test]
#[ignore = "real Codex; ATEM_REAL_AGENTS=1 ATEM_CAPTURE_OUT=<dir>"]
fn codex_force_send_capture() {
    capture(Agent::Codex);
}

fn capture(agent: Agent) {
    if !enabled() {
        return;
    }
    if cfg!(not(debug_assertions)) {
        panic!(
            "a debug build only: the capture's hooks (ATEM_TEST_CHAT_PASTE, ATEM_TEST_HOOK_EVENTS) are compiled out of release builds"
        );
    }
    let out = PathBuf::from(
        std::env::var_os("ATEM_CAPTURE_OUT")
            .expect("set ATEM_CAPTURE_OUT=<dir>: where the capture goes"),
    );
    let mut failed = Vec::new();
    for scenario in scenarios(agent) {
        let dir = out.join(agent.name()).join(scenario.name);
        let outcome = run_scenario(agent, &scenario, &dir);
        let missing: Vec<&str> = [
            "hooks.jsonl",
            agent.record_file(),
            "screens.txt",
            "atem.json",
            "summary.md",
        ]
        .into_iter()
        .filter(|f| !dir.join(f).is_file())
        .collect();
        eprintln!(
            "{} {}: ready {}, written to {}{}",
            agent.name(),
            scenario.name,
            outcome.ready,
            dir.display(),
            outcome
                .error
                .as_deref()
                .map(|e| format!(" (error: {})", redact(e)))
                .unwrap_or_default()
        );
        if !outcome.ready || !missing.is_empty() {
            failed.push(format!(
                "{} {}: ready {}, missing files {missing:?}{}",
                agent.name(),
                scenario.name,
                outcome.ready,
                outcome
                    .error
                    .map(|e| format!(", error: {}", redact(&e)))
                    .unwrap_or_default()
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

// ── One scenario ──────────────────────────────────────────────────────────

/// What a scenario gathered, written out by `write_capture` whatever
/// happened (a panic included).
#[derive(Default)]
struct Capture {
    fe: Option<Frontend>,
    sid: String,
    generation: String,
    cli_version: String,
    model: String,
    /// `ATEM_TEST_HOOK_EVENTS`'s directory.
    events: PathBuf,
    /// `ATEM_TEST_CHAT_PASTE`'s directory.
    pastes: PathBuf,
    /// Where the agent keeps its records (searched when no hook named one).
    record_dir: PathBuf,
    /// The agent's record of the session, and its line count before the
    /// first prompt.
    record: Option<PathBuf>,
    record_from: usize,
    /// `rig.seen`'s length when the first prompt went.
    from: usize,
    request_id: String,
    /// When the first prompt went (unix ms): T0.
    submit_ms: u64,
    /// What set the second input off.
    trigger: String,
    /// Atem's view right before the second input.
    at_write: Value,
    /// The hook's lines: the paste queued, and its write's answer.
    queued: Option<Value>,
    written: Option<Value>,
    screens: Vec<(String, u64, String)>,
    approvals: Vec<Value>,
    ready_ms: Option<u64>,
    history: Vec<Value>,
    receipt: Option<Value>,
    notes: Vec<String>,
}

struct Outcome {
    ready: bool,
    error: Option<String>,
}

fn run_scenario(agent: Agent, scenario: &Scenario, out: &Path) -> Outcome {
    std::fs::create_dir_all(out).unwrap();
    let hooks = tempfile::Builder::new()
        .prefix("atem-fsc")
        .tempdir_in("/tmp")
        .unwrap();
    let events = hooks.path().join("events");
    let pastes = hooks.path().join("paste");
    std::fs::create_dir_all(&events).unwrap();
    std::fs::create_dir_all(&pastes).unwrap();
    let astation = FakeAstation::start();
    let mut rig = Rig::with_env(
        &astation,
        agent == Agent::Codex,
        &[
            ("ATEM_TEST_HOOK_EVENTS", &events),
            ("ATEM_TEST_CHAT_PASTE", &pastes),
        ],
    );
    let mut cap = Capture {
        events,
        pastes,
        ..Default::default()
    };
    let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        drive(&mut rig, agent, scenario, &mut cap)
    }));
    let error = run.err().map(|panic| {
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_else(|| "panic".into())
    });
    write_capture(&rig, agent, scenario, &mut cap, out, error.as_deref());
    Outcome {
        ready: cap.ready_ms.is_some(),
        error,
    }
}

fn drive(rig: &mut Rig, agent: Agent, scenario: &Scenario, cap: &mut Capture) {
    let (fe, sid, generation) = match agent {
        Agent::Claude => launch_claude(rig, cap),
        Agent::Codex => {
            let run =
                launch_codex_with(rig, &["--profile", "oss", "-a", "never", "-s", "read-only"]);
            cap.cli_version = cli_version(&which("codex"), true, &rig.sb.home);
            cap.model = std::fs::read_to_string(run.home.join("oss.config.toml"))
                .ok()
                .and_then(|t| t.parse::<toml::Table>().ok())
                .and_then(|t| t.get("model").and_then(|m| m.as_str()).map(str::to_string))
                .unwrap_or_default();
            cap.record_dir = run.home.join("sessions");
            cap.notes.push(run.setup);
            (run.fe, run.sid, run.generation)
        }
    };
    cap.sid = sid.clone();
    cap.generation = generation.clone();
    cap.fe = Some(fe);

    rig.send(json!({"type": "agentChat", "data": {"v": 1, "op": "open",
        "conversationId": CONV, "agentId": sid, "binding": rig.binding(&sid, &generation)}}));
    rig.wait(Duration::from_secs(10), "chat opened", |m| {
        m["type"] == "agentChat"
            && m["data"]["op"] == "opened"
            && m["data"]["conversationId"] == CONV
    });
    if agent == Agent::Codex {
        // Codex refuses chat prompts until its first prompt, typed in its
        // terminal (its SessionStart comes with that prompt).
        type_line(
            cap.fe.as_mut().unwrap(),
            "Reply with exactly the word: pong",
        );
        rig.wait(TURN, "the terminal prompt in chat", |m| {
            m["type"] == "agentChat"
                && m["data"]["op"] == "message"
                && m["data"]["origin"] == "local"
                && m.to_string().contains("pong")
        });
        rig.activity(&sid, "ready", TURN);
        screen_until(cap.fe.as_ref().unwrap(), "Codex idle", TURN, codex_idle);
        // Its last hook events read before T0.
        rig.pump(Duration::from_secs(3));
        cap.notes
            .push("Codex's first prompt typed in its terminal (\"Reply with exactly the word: pong\"), before the scenario".into());
    }

    // The agent's record so far: the capture takes what comes after.
    cap.record = find_record(&kept_hooks(&cap.events), &cap.record_dir);
    cap.record_from = cap.record.as_deref().map_or(0, |p| read_lines(p).len());

    // The first prompt, as Astation's chat Send writes it.
    let id = uuid();
    cap.request_id = uuid();
    cap.from = rig.seen.len();
    cap.submit_ms = now_ms();
    rig.send(
        json!({"type": "session", "data": {"v": 1, "op": "submit", "id": id,
        "binding": rig.binding(&sid, &generation), "request_id": cap.request_id,
        "kind": "prompt", "acquire": true, "payload": {"text": scenario.prompt}}}),
    );
    let reply = rig.wait(
        Duration::from_secs(10),
        "the first prompt's admission",
        |m| m["type"] == "session" && m["data"]["re"] == id.as_str(),
    );
    assert_eq!(
        reply["data"]["op"], "receipt",
        "the first prompt was refused: {reply}"
    );

    cap.trigger = wait_for_moment(rig, scenario, cap);
    cap.at_write = json!({"at_ms": now_ms(), "activity": activity(rig, &sid),
        "chat_status": chat_status(rig), "receipt_state": receipt_state(rig, cap)});
    snap(cap, "just before the second input");

    // The second input: a chat prompt's paste, written now.
    let tmp = cap.pastes.join(format!("{PASTE_FILE}.tmp"));
    std::fs::write(&tmp, json!({"session_id": sid, "text": SECOND}).to_string()).unwrap();
    std::fs::rename(&tmp, cap.pastes.join(PASTE_FILE)).unwrap();
    cap.queued = paste_line(rig, cap, |l| l.get("ok").is_none());
    let queued = cap
        .queued
        .clone()
        .expect("the chat-paste hook never took the second input (a debug build?)");
    assert!(
        queued.get("error").is_none(),
        "the second input wasn't pasted: {queued}"
    );
    cap.written = paste_line(rig, cap, |l| l.get("ok").is_some());
    pump_answering(rig, cap, Duration::from_millis(1500));
    snap(cap, "right after the second input");

    cap.ready_ms = settle(rig, cap);
    snap(cap, "at the end");
    if cap.ready_ms.is_none() {
        cap.notes.push(format!(
            "the session wasn't ready and quiet within {} s of the second input",
            SETTLE.as_secs()
        ));
    }
    cap.history = read_history(rig, &sid, &generation);
    cap.receipt = receipt_query(rig, cap);
}

fn launch_claude(rig: &mut Rig, cap: &mut Capture) -> (Frontend, String, String) {
    let work = rig.sb.home.join("proj");
    std::fs::create_dir_all(&work).unwrap();
    claude_first_run(&rig.sb, &work);
    cap.model = std::env::var("ATEM_REAL_CLAUDE_MODEL").unwrap_or_else(|_| "haiku".into());
    cap.cli_version = cli_version(&which("claude"), false, &rig.sb.home);
    cap.record_dir = rig.sb.home.join(".claude").join("projects");
    let env = claude_env();
    let extra: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    // The slow tool needs no approval (one would hold the paste: an
    // approval card holds chat prompts); one that comes anyway is allowed
    // once (`pump_answering`).
    let fe = rig.sb.spawn(
        &[
            "agent",
            "launch",
            "claude",
            "--model",
            &cap.model,
            "--allowedTools",
            "Bash(sleep *)",
        ],
        &work,
        &extra,
    );
    let (sid, generation) = rig.new_session(&[]);
    screen_until(
        &fe,
        "Claude's prompt",
        Duration::from_secs(60),
        claude_prompt_up,
    );
    // Chat is ready once SessionStart arrived.
    rig.ready(&sid, Duration::from_secs(30));
    (fe, sid, generation)
}

/// `<cli> --version` with a cleared environment (no credentials), in the
/// sandbox's HOME.
fn cli_version(bin: &Path, node: bool, home: &Path) -> String {
    let path = if node {
        format!(
            "{}:/usr/bin:/bin",
            which("node").parent().unwrap().display()
        )
    } else {
        "/usr/bin:/bin".into()
    };
    Command::new(bin)
        .arg("--version")
        .env_clear()
        .env("PATH", path)
        .env("HOME", home)
        .env("ATEM_SERVICE", "off")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "unknown".into())
}

/// Waits for the second input's moment; what set it off.
fn wait_for_moment(rig: &mut Rig, scenario: &Scenario, cap: &mut Capture) -> String {
    let start = Instant::now();
    loop {
        pump_answering(rig, cap, Duration::from_millis(200));
        if start.elapsed() > TRIGGER {
            return format!(
                "nothing set it off within {} s: written then",
                TRIGGER.as_secs()
            );
        }
        if matches!(
            receipt_state(rig, cap).as_deref(),
            Some("completed" | "rejected" | "outcome_unknown")
        ) {
            return "the first prompt's turn had ended (its receipt was final) before its moment came: written then, with the session idle".into();
        }
        match scenario.kind {
            Kind::Tool => {
                let pre = kept_hooks(&cap.events).into_iter().find(|h| {
                    h["event"] == "PreToolUse"
                        && h["read_ms"].as_u64().is_some_and(|ms| ms >= cap.submit_ms)
                });
                if let Some(pre) = pre {
                    let read = pre["read_ms"].as_u64().unwrap_or(0);
                    if now_ms() >= read + 3000 && !approval_open(rig, &cap.sid) {
                        return format!(
                            "the tool's PreToolUse ({}) read by Atem at {}; written 3 s later",
                            pre["payload"]["tool_name"].as_str().unwrap_or("?"),
                            rel(read, cap.submit_ms)
                        );
                    }
                }
            }
            Kind::Text => {
                let text = screen_text(cap);
                if ["twelve", "Twelve", "TWELVE"]
                    .iter()
                    .any(|w| text.contains(w))
                {
                    return "the answer showed on the screen (\"twelve\")".into();
                }
            }
        }
    }
}

/// Waits until the session is ready and nothing moved for `QUIET`, at most
/// `SETTLE`; when it was.
fn settle(rig: &mut Rig, cap: &mut Capture) -> Option<u64> {
    let deadline = Instant::now() + SETTLE;
    let mut last_change = Instant::now();
    let mut seen = rig.seen.len();
    let mut hooks = kept_hooks(&cap.events).len();
    let mut last_activity = activity(rig, &cap.sid);
    loop {
        pump_answering(rig, cap, Duration::from_millis(200));
        for m in &rig.seen[seen..] {
            let d = &m["data"];
            let moved = match (m["type"].as_str(), d["op"].as_str()) {
                (Some("agentChat"), Some("message" | "accepted" | "complete" | "error")) => true,
                (Some("session"), Some("receipt" | "approval_request" | "approval_closed")) => true,
                (Some("session"), Some("session_changed"))
                    if d["descriptor"]["session_id"] == cap.sid.as_str() =>
                {
                    let now = d["descriptor"]["activity"].as_str().map(str::to_string);
                    let moved = now != last_activity;
                    last_activity = now;
                    moved
                }
                _ => false,
            };
            if moved {
                last_change = Instant::now();
            }
        }
        seen = rig.seen.len();
        let now = kept_hooks(&cap.events).len();
        if now != hooks {
            hooks = now;
            last_change = Instant::now();
        }
        if activity(rig, &cap.sid).as_deref() == Some("ready") && last_change.elapsed() >= QUIET {
            return Some(now_ms());
        }
        if Instant::now() > deadline {
            return None;
        }
    }
}

/// Pumps the channel for `time`, allowing once any approval of the session
/// (none is expected: one would hold the paste).
fn pump_answering(rig: &mut Rig, cap: &mut Capture, time: Duration) {
    let deadline = Instant::now() + time;
    loop {
        rig.pump(Duration::from_millis(100));
        let asked: Vec<Value> = rig
            .seen
            .iter()
            .filter(|m| {
                m["data"]["op"] == "approval_request"
                    && m["data"]["session_id"] == cap.sid.as_str()
                    && !cap
                        .approvals
                        .iter()
                        .any(|a| a["approval_id"] == m["data"]["approval_id"])
            })
            .map(|m| m["data"].clone())
            .collect();
        for request in asked {
            rig.answer(
                &cap.sid,
                &cap.generation,
                json!({"approval_id": request["approval_id"], "decision": "allow_once"}),
            );
            cap.approvals.push(json!({"at_ms": now_ms(),
                "approval_id": request["approval_id"], "tool": request["tool"],
                "summary": request["summary"], "answered": "allow_once"}));
        }
        if Instant::now() >= deadline {
            return;
        }
    }
}

fn approval_open(rig: &Rig, sid: &str) -> bool {
    rig.seen.iter().any(|m| {
        m["data"]["op"] == "approval_request"
            && m["data"]["session_id"] == sid
            && !rig.seen.iter().any(|c| {
                c["data"]["op"] == "approval_closed"
                    && c["data"]["approval_id"] == m["data"]["approval_id"]
            })
    })
}

/// The chat-paste hook's first line for the second input that `pick`
/// takes, waiting up to 10 s (the channel pumped meanwhile).
fn paste_line(rig: &mut Rig, cap: &mut Capture, pick: impl Fn(&Value) -> bool) -> Option<Value> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let found = std::fs::read_to_string(cap.pastes.join("done"))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|l| l["file"] == PASTE_FILE && pick(l));
        if found.is_some() || Instant::now() > deadline {
            return found;
        }
        pump_answering(rig, cap, Duration::from_millis(50));
    }
}

fn snap(cap: &mut Capture, label: &str) {
    let text = redact(&screen_text(cap));
    let text = text
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
        .trim_end()
        .to_string();
    cap.screens.push((label.to_string(), now_ms(), text));
}

fn screen_text(cap: &Capture) -> String {
    cap.fe.as_ref().map(Frontend::text).unwrap_or_default()
}

/// The session's newest activity (its descriptor).
fn activity(rig: &Rig, sid: &str) -> Option<String> {
    rig.descriptor(sid)
        .and_then(|d| d["activity"].as_str().map(str::to_string))
}

/// The newest chat status of the capture's conversation.
fn chat_status(rig: &Rig) -> Value {
    rig.seen
        .iter()
        .rev()
        .find(|m| {
            m["type"] == "agentChat"
                && matches!(m["data"]["op"].as_str(), Some("status" | "opened"))
                && m["data"]["conversationId"] == CONV
        })
        .map(|m| match m["data"]["op"].as_str() {
            Some("opened") => m["data"]["status"].clone(),
            _ => json!({"state": m["data"]["state"], "since": m["data"]["since"],
                "detail": m["data"]["detail"]}),
        })
        .unwrap_or(Value::Null)
}

/// The first prompt's newest receipt state.
fn receipt_state(rig: &Rig, cap: &Capture) -> Option<String> {
    rig.seen[cap.from.min(rig.seen.len())..]
        .iter()
        .rev()
        .find(|m| {
            m["data"]["op"] == "receipt" && m["data"]["request_id"] == cap.request_id.as_str()
        })
        .and_then(|m| m["data"]["state"].as_str().map(str::to_string))
}

/// The first message seen from index `from` that `pick` accepts, waiting
/// up to `time`; `None` when none came.
fn wait_from(
    rig: &mut Rig,
    from: usize,
    time: Duration,
    pick: impl Fn(&Value) -> bool,
) -> Option<Value> {
    let deadline = Instant::now() + time;
    loop {
        if let Some(found) = rig.seen[from..].iter().find(|m| pick(m)) {
            return Some(found.clone());
        }
        if Instant::now() > deadline {
            return None;
        }
        rig.pump(Duration::from_millis(100));
    }
}

/// The session's chat-v1 history through the channel: a new
/// conversation's newest page, then older pages (`before`) until the
/// oldest; in timeline order.
fn read_history(rig: &mut Rig, sid: &str, generation: &str) -> Vec<Value> {
    let conv = "conv-history";
    let mut pages: Vec<Vec<Value>> = Vec::new();
    let mut before: Option<String> = None;
    for n in 0..10 {
        let from = rig.seen.len();
        let page_id = format!("h{n}");
        match &before {
            None => rig.send(json!({"type": "agentChat", "data": {"v": 1, "op": "open",
                "conversationId": conv, "agentId": sid, "binding": rig.binding(sid, generation)}})),
            Some(oldest) => rig.send(json!({"type": "agentChat", "data": {"v": 1,
                "op": "history", "conversationId": conv, "agentId": sid,
                "generation": generation, "page_id": page_id, "before": oldest,
                "binding": rig.binding(sid, generation)}})),
        }
        let want = before.is_some().then(|| page_id.clone());
        let Some(end) = wait_from(rig, from, Duration::from_secs(10), |m| {
            m["type"] == "agentChat"
                && m["data"]["op"] == "history_end"
                && m["data"]["conversationId"] == conv
                && m["data"].get("page_id").and_then(Value::as_str) == want.as_deref()
        }) else {
            break;
        };
        let page: Vec<Value> = rig.seen[from..]
            .iter()
            .filter(|m| {
                m["type"] == "agentChat"
                    && m["data"]["op"] == "message"
                    && m["data"]["conversationId"] == conv
                    && m["data"]["history"] == true
                    && m["data"].get("page_id").and_then(Value::as_str) == want.as_deref()
            })
            .map(|m| m["data"].clone())
            .collect();
        let oldest = page
            .first()
            .and_then(|m| m["messageId"].as_str())
            .map(str::to_string);
        let done = page.is_empty() || end["data"]["page"]["end"] == true || oldest.is_none();
        pages.push(page);
        if done {
            break;
        }
        before = oldest;
    }
    let mut out: Vec<Value> = Vec::new();
    for page in pages.into_iter().rev() {
        for m in page {
            if !out.iter().any(|o| o["messageId"] == m["messageId"]) {
                out.push(m);
            }
        }
    }
    out
}

/// The first prompt's receipt through `receipt_query`.
fn receipt_query(rig: &mut Rig, cap: &Capture) -> Option<Value> {
    let id = uuid();
    let from = rig.seen.len();
    rig.send(
        json!({"type": "session", "data": {"v": 1, "op": "receipt_query",
        "id": id, "binding": rig.binding(&cap.sid, &cap.generation),
        "request_ids": [cap.request_id]}}),
    );
    wait_from(rig, from, Duration::from_secs(10), |m| {
        m["type"] == "session" && m["data"]["re"] == id.as_str()
    })
    .map(|m| m["data"].clone())
}

// ── The agent's own records ───────────────────────────────────────────────

/// The hook events the worker kept (`ATEM_TEST_HOOK_EVENTS`), in the order
/// it read them.
fn kept_hooks(dir: &Path) -> Vec<Value> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .collect();
    files.sort();
    let mut lines: Vec<Value> = files
        .iter()
        .flat_map(|f| read_lines(f))
        .filter_map(|l| serde_json::from_str(&l).ok())
        .collect();
    lines.sort_by_key(|l| l["read_ms"].as_u64().unwrap_or(0));
    lines
}

fn read_lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_default()
        .lines()
        .map(str::to_string)
        .collect()
}

/// The session's transcript (Claude) or rollout (Codex): the path its hooks
/// name, else the newest one under `dir`.
fn find_record(hooks: &[Value], dir: &Path) -> Option<PathBuf> {
    hooks
        .iter()
        .rev()
        .find_map(|h| h["payload"]["transcript_path"].as_str())
        .map(PathBuf::from)
        .filter(|p| p.is_file())
        .or_else(|| newest_jsonl(dir))
}

fn newest_jsonl(dir: &Path) -> Option<PathBuf> {
    fn walk(dir: &Path, out: &mut Vec<(std::time::SystemTime, PathBuf)>) {
        for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|x| x == "jsonl")
                && let Ok(modified) = entry.metadata().and_then(|m| m.modified())
            {
                out.push((modified, path));
            }
        }
    }
    let mut all = Vec::new();
    walk(dir, &mut all);
    all.into_iter().max().map(|(_, p)| p)
}

/// One line of the agent's record from the first prompt on.
struct RecordLine {
    /// Its line number in the file (1-based).
    no: usize,
    v: Value,
    raw: String,
}

impl RecordLine {
    /// What the line is: Claude's `type` (and a user entry's kind, a queue
    /// operation's, an attachment's), Codex's `type/payload.type` (and a
    /// message's role).
    fn label(&self, agent: Agent) -> String {
        let v = &self.v;
        let kind = v["type"].as_str().unwrap_or("?");
        match agent {
            Agent::Claude => match kind {
                "user" => {
                    let tool = v["message"]["content"]
                        .as_array()
                        .is_some_and(|c| c.iter().any(|b| b["type"] == "tool_result"));
                    if tool {
                        "user (tool_result)".into()
                    } else {
                        "user (prompt)".into()
                    }
                }
                "queue-operation" => format!(
                    "queue-operation ({})",
                    v["operation"].as_str().unwrap_or("?")
                ),
                "attachment" => format!(
                    "attachment ({})",
                    v["attachment"]["type"].as_str().unwrap_or("?")
                ),
                "assistant" => format!(
                    "assistant ({})",
                    v["message"]["stop_reason"].as_str().unwrap_or("-")
                ),
                other => other.to_string(),
            },
            Agent::Codex => {
                let inner = v["payload"]["type"].as_str().unwrap_or("?");
                // A message's role, an item's type (`item_completed`).
                let of = v["payload"]["role"]
                    .as_str()
                    .or_else(|| v["payload"]["item"]["type"].as_str());
                match of {
                    Some(of) => format!("{kind}/{inner} ({of})"),
                    None => format!("{kind}/{inner}"),
                }
            }
        }
    }

    fn at_ms(&self) -> Option<u64> {
        self.v["timestamp"].as_str().and_then(iso_ms)
    }

    /// The line ends a turn: Claude's assistant `end_turn`, Codex's
    /// `task_complete` or `turn_aborted`.
    fn ends_turn(&self, agent: Agent) -> bool {
        match agent {
            Agent::Claude => {
                self.v["type"] == "assistant" && self.v["message"]["stop_reason"] == "end_turn"
            }
            Agent::Codex => {
                self.v["type"] == "event_msg"
                    && matches!(
                        self.v["payload"]["type"].as_str(),
                        Some("task_complete" | "turn_aborted")
                    )
            }
        }
    }

    /// The assistant text the line carries.
    fn assistant_text(&self, agent: Agent) -> Option<String> {
        let v = &self.v;
        let blocks = |content: &Value| -> String {
            content
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        };
        let text = match agent {
            Agent::Claude if v["type"] == "assistant" => blocks(&v["message"]["content"]),
            Agent::Codex if v["type"] == "event_msg" && v["payload"]["type"] == "agent_message" => {
                v["payload"]["message"].as_str().unwrap_or("").to_string()
            }
            Agent::Codex
                if v["type"] == "event_msg"
                    && v["payload"]["type"] == "item_completed"
                    && v["payload"]["item"]["type"] == "AgentMessage" =>
            {
                blocks(&v["payload"]["item"]["content"])
            }
            Agent::Codex
                if v["type"] == "response_item"
                    && v["payload"]["type"] == "message"
                    && v["payload"]["role"] == "assistant" =>
            {
                blocks(&v["payload"]["content"])
            }
            _ => return None,
        };
        (!text.is_empty()).then_some(text)
    }
}

/// `2026-12-13T16:38:00.123Z` (UTC) in unix ms.
fn iso_ms(text: &str) -> Option<u64> {
    let text = text.strip_suffix('Z')?;
    let (date, time) = text.split_once('T')?;
    let mut d = date.split('-').map(|p| p.parse::<i64>().ok());
    let (y, m, day) = (d.next()??, d.next()??, d.next()??);
    let (hms, frac) = time.split_once('.').unwrap_or((time, "0"));
    let mut t = hms.split(':').map(|p| p.parse::<i64>().ok());
    let (h, mi, s) = (t.next()??, t.next()??, t.next()??);
    let ms: i64 = format!("{frac:0<3}")[..3].parse().ok()?;
    // Days from the civil date (Howard Hinnant's algorithm).
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    u64::try_from(((days * 24 + h) * 60 + mi) * 60_000 + s * 1000 + ms).ok()
}

// ── Writing it out ────────────────────────────────────────────────────────

/// Credential-shaped tokens taken out of a captured file: one that starts
/// `sk-`, or 40+ characters mixing upper- and lowercase letters and digits
/// (keys, signatures, encrypted reasoning); ids, hashes, paths and words
/// stay. A backstop: none of these files carries the agents' variables.
fn scrub(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        let upper = token.chars().any(|c| c.is_ascii_uppercase());
        let lower = token.chars().any(|c| c.is_ascii_lowercase());
        let digit = token.chars().any(|c| c.is_ascii_digit());
        if token.starts_with("sk-") || (token.len() >= 40 && upper && lower && digit) {
            out.push_str("<redacted>");
        } else {
            out.push_str(token);
        }
        token.clear();
    };
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '+' | '=' | '.') {
            token.push(c);
        } else {
            flush(&mut token, &mut out);
            out.push(c);
        }
    }
    flush(&mut token, &mut out);
    out
}

/// Bytes as text: printable ASCII as is, the rest escaped (`\x1b`, `\r`).
fn escape_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{b:02x}");
            }
        }
    }
    out
}

/// `ms` relative to T0 (the first prompt): `T0+12.3 s`.
fn rel(ms: u64, t0: u64) -> String {
    let delta = ms as i64 - t0 as i64;
    format!(
        "T0{}{:.1} s",
        if delta < 0 { "-" } else { "+" },
        delta.unsigned_abs() as f64 / 1000.0
    )
}

/// Whether `text` holds `word` as a word.
fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(char::is_alphanumeric) && !after.is_some_and(char::is_alphanumeric)
    })
}

/// A chat message's text (its parts' text).
fn message_text(m: &Value) -> String {
    m["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p["markdown"].as_str().or_else(|| p["text"].as_str()))
        .collect::<Vec<_>>()
        .join("\n")
}

fn short(text: &str, n: usize) -> String {
    let flat = text.replace('\n', " ⏎ ");
    if flat.chars().count() <= n {
        flat
    } else {
        format!("{}…", flat.chars().take(n).collect::<String>())
    }
}

fn write_capture(
    rig: &Rig,
    agent: Agent,
    scenario: &Scenario,
    cap: &mut Capture,
    out: &Path,
    error: Option<&str>,
) {
    if !cap.screens.iter().any(|s| s.0 == "at the end") {
        snap(cap, "at the end (after an error)");
    }
    let hooks = kept_hooks(&cap.events);
    let hooks_text: String = hooks.iter().map(|h| format!("{h}\n")).collect();
    std::fs::write(out.join("hooks.jsonl"), scrub(&hooks_text)).unwrap();

    let record = cap
        .record
        .clone()
        .or_else(|| find_record(&hooks, &cap.record_dir));
    let all = record.as_deref().map(read_lines).unwrap_or_default();
    let from = if cap.record_from <= all.len() {
        cap.record_from
    } else {
        cap.notes.push(format!(
            "the record has {} lines, fewer than the {} before the first prompt: all of it is kept",
            all.len(),
            cap.record_from
        ));
        0
    };
    let lines: Vec<RecordLine> = all[from..]
        .iter()
        .enumerate()
        .map(|(i, raw)| RecordLine {
            no: from + i + 1,
            v: serde_json::from_str(raw).unwrap_or(Value::Null),
            raw: raw.clone(),
        })
        .collect();
    let record_text: String = lines.iter().map(|l| format!("{}\n", l.raw)).collect();
    std::fs::write(out.join(agent.record_file()), scrub(&record_text)).unwrap();

    let mut screens = String::new();
    for (label, at, text) in &cap.screens {
        let _ = writeln!(
            screens,
            "===== {label} ({}) =====\n{text}\n",
            rel(*at, cap.submit_ms)
        );
    }
    std::fs::write(out.join("screens.txt"), screens).unwrap();

    let atem = atem_json(rig, agent, scenario, cap, record.as_deref(), error);
    std::fs::write(
        out.join("atem.json"),
        scrub(&serde_json::to_string_pretty(&atem).unwrap()),
    )
    .unwrap();

    let summary = summary(agent, scenario, cap, &hooks, &lines, &atem, error);
    std::fs::write(out.join("summary.md"), scrub(&summary)).unwrap();
}

/// What Atem showed, from the first prompt on.
fn atem_json(
    rig: &Rig,
    agent: Agent,
    scenario: &Scenario,
    cap: &Capture,
    record: Option<&Path>,
    error: Option<&str>,
) -> Value {
    let from = cap.from.min(rig.seen.len());
    let timed = || {
        rig.seen[from..]
            .iter()
            .zip(&rig.seen_at[from..])
            .map(|(m, at)| (*at, m))
    };
    let receipts: Vec<Value> = timed()
        .filter(|(_, m)| {
            m["data"]["op"] == "receipt" && m["data"]["request_id"] == cap.request_id.as_str()
        })
        .map(|(at, m)| json!({"at_ms": at, "receipt": m["data"]}))
        .collect();
    let mut activity = Vec::new();
    let mut last = None;
    for (at, m) in timed() {
        let d = &m["data"]["descriptor"];
        if m["data"]["op"] == "session_changed" && d["session_id"] == cap.sid.as_str() {
            let now = d["activity"].clone();
            if last.as_ref() != Some(&now) {
                activity.push(json!({"at_ms": at, "activity": now,
                    "activity_since": d["activity_since"], "controller": d["controller"]}));
                last = Some(now);
            }
        }
    }
    let mut status = Vec::new();
    let mut last = None;
    for (at, m) in timed() {
        if m["type"] == "agentChat"
            && m["data"]["op"] == "status"
            && m["data"]["conversationId"] == CONV
        {
            let now = (m["data"]["state"].clone(), m["data"]["detail"].clone());
            if last.as_ref() != Some(&now) {
                status.push(json!({"at_ms": at, "state": now.0, "detail": now.1,
                    "since": m["data"]["since"]}));
                last = Some(now);
            }
        }
    }
    let live: Vec<Value> = timed()
        .filter(|(_, m)| m["type"] == "agentChat" && m["data"]["conversationId"] == CONV)
        .filter(|(_, m)| m["data"]["op"] != "status")
        .map(|(at, m)| json!({"at_ms": at, "message": m["data"]}))
        .collect();
    let channel: Vec<Value> = timed()
        .map(|(at, m)| json!({"at_ms": at, "message": m}))
        .collect();
    let bytes = cap
        .queued
        .as_ref()
        .and_then(|q| q["bytes"].as_str())
        .map(|b| b.as_bytes().to_vec())
        .unwrap_or_default();
    json!({
        "agent": agent.name(),
        "scenario": scenario.name,
        "cli_version": cap.cli_version,
        "model": cap.model,
        "session_id": cap.sid,
        "process_gen": cap.generation,
        "record": record.map(|p| p.display().to_string()),
        "t0_ms": cap.submit_ms,
        "first_prompt": {
            "text": scenario.prompt,
            "request_id": cap.request_id,
            "submitted_ms": cap.submit_ms,
            "how": "session-v1 submit, kind prompt, acquire: true (Astation's chat Send)",
            "receipts": receipts,
            "receipt_query": cap.receipt,
        },
        "second_input": {
            "text": SECOND,
            "trigger": cap.trigger,
            "atem_before": cap.at_write,
            "path": "ATEM_TEST_CHAT_PASTE: HostBridge::chat_paste_pass -> BrokerSession::paste -> BrokerMsg::Paste -> worker -> PtyInput::paste_fenced (the chat prompt's path without ChatSession::submit's checks)",
            "bytes": escape_bytes(&bytes),
            "bytes_hex": bytes.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "queued": cap.queued,
            "written": cap.written,
        },
        "activity": activity,
        "chat_status": status,
        "chat_live": live,
        "history": cap.history,
        "approvals_answered": cap.approvals,
        "ready_ms": cap.ready_ms,
        "error": error.map(redact),
        "notes": cap.notes,
        "channel": channel,
    })
}

#[allow(clippy::too_many_arguments)]
fn summary(
    agent: Agent,
    scenario: &Scenario,
    cap: &Capture,
    hooks: &[Value],
    lines: &[RecordLine],
    atem: &Value,
    error: Option<&str>,
) -> String {
    let t0 = cap.submit_ms;
    let r = |ms: u64| rel(ms, t0);
    let second_ms = cap
        .queued
        .as_ref()
        .and_then(|q| q["at_ms"].as_u64())
        .unwrap_or(0);
    let from_second = |ms: u64| {
        let d = ms as i64 - second_ms as i64;
        format!(
            "{}{:.1} s from the second input",
            if d < 0 { "-" } else { "+" },
            d.unsigned_abs() as f64 / 1000.0
        )
    };
    let mut s = String::new();
    let _ = writeln!(s, "# {} — {}\n", agent.name(), scenario.name);
    let _ = writeln!(
        s,
        "- CLI: `{}`, model `{}`; session `{}`",
        cap.cli_version, cap.model, cap.sid
    );
    let _ = writeln!(
        s,
        "- First prompt (T0 = {} unix ms; session-v1 `submit`, kind `prompt`, `acquire: true`; request `{}`): \"{}\"",
        t0, cap.request_id, scenario.prompt
    );
    let bytes = atem["second_input"]["bytes"].as_str().unwrap_or("");
    let _ = writeln!(
        s,
        "- Second input: \"{SECOND}\" at {}: {}",
        r(second_ms),
        cap.trigger
    );
    let _ = writeln!(
        s,
        "  - written as a chat prompt's paste (`ATEM_TEST_CHAT_PASTE`: `BrokerSession::paste` → `PtyInput::paste_fenced`, no busy check): `{bytes}` ({} bytes, one write)",
        atem["second_input"]["bytes_hex"]
            .as_str()
            .unwrap_or("")
            .len()
            / 2
    );
    match &cap.written {
        Some(w) => {
            let _ = writeln!(
                s,
                "  - the worker's answer at {}: ok {}, dropped {}, consumed {}, error {}",
                r(w["at_ms"].as_u64().unwrap_or(0)),
                w["ok"],
                w["dropped"],
                w["consumed"],
                w["error"]
            );
        }
        None => {
            let _ = writeln!(s, "  - no answer from the worker for the write");
        }
    }
    let _ = writeln!(
        s,
        "  - Atem right before it: activity {}, chat status {}, first prompt's receipt {}",
        cap.at_write["activity"],
        cap.at_write["chat_status"]["state"],
        cap.at_write["receipt_state"]
    );
    let _ = writeln!(
        s,
        "- Ready and quiet at the end: {}",
        match cap.ready_ms {
            Some(ms) => format!("yes, at {}", r(ms)),
            None => "NO".into(),
        }
    );
    if let Some(error) = error {
        let _ = writeln!(s, "- Error: {}", short(&redact(error), 400));
    }
    for note in &cap.notes {
        let _ = writeln!(s, "- Note: {note}");
    }
    if !cap.approvals.is_empty() {
        let _ = writeln!(
            s,
            "- Approvals answered allow_once by the test: {}",
            cap.approvals.len()
        );
    }

    // Hooks from T0 on.
    let from_t0: Vec<&Value> = hooks
        .iter()
        .filter(|h| h["read_ms"].as_u64().unwrap_or(0) >= t0)
        .collect();
    let _ = writeln!(
        s,
        "\n## Hook events from the first prompt on (as Atem read them)\n"
    );
    for h in &from_t0 {
        let read = h["read_ms"].as_u64().unwrap_or(0);
        let p = &h["payload"];
        let mut detail = String::new();
        if let Some(tool) = p["tool_name"].as_str() {
            let _ = write!(detail, " tool {tool}");
        }
        if let Some(prompt) = p["prompt"].as_str() {
            let _ = write!(detail, " prompt \"{}\"", short(prompt, 60));
        }
        if let Some(turn) = p["turn_id"].as_str() {
            let _ = write!(detail, " turn_id {turn}");
        }
        let written = h["file_ms"]
            .as_i64()
            .map(|ms| format!(", written {}", r(ms.max(0) as u64)))
            .unwrap_or_default();
        let _ = writeln!(
            s,
            "- {} (read; {}{written}) {}{detail}",
            r(read),
            from_second(read),
            h["event"].as_str().unwrap_or("?")
        );
    }

    // Turns.
    let _ = writeln!(s, "\n## Turns\n");
    let history: Vec<&Value> = cap.history.iter().collect();
    let mut turns: Vec<String> = Vec::new();
    for m in &history {
        if let Some(t) = m["turnId"].as_str()
            && !turns.iter().any(|x| x == t)
        {
            turns.push(t.to_string());
        }
    }
    let first_turn = cap
        .receipt
        .as_ref()
        .and_then(|r| r["receipts"][0]["result"]["turn_id"].as_str())
        .map(str::to_string)
        .or_else(|| {
            history
                .iter()
                .find(|m| m["requestId"] == cap.request_id.as_str())
                .and_then(|m| m["turnId"].as_str().map(str::to_string))
        });
    let _ = writeln!(
        s,
        "- Atem's chat history: {} turn(s){}",
        turns.len(),
        first_turn
            .as_deref()
            .map(|t| format!("; the first prompt's turn is `{t}`"))
            .unwrap_or_default()
    );
    for turn in &turns {
        let in_turn: Vec<&&Value> = history
            .iter()
            .filter(|m| m["turnId"] == turn.as_str())
            .collect();
        let users: Vec<String> = in_turn
            .iter()
            .filter(|m| m["role"] == "user")
            .map(|m| {
                format!(
                    "user origin {} requestId {} \"{}\"",
                    m["origin"],
                    m["requestId"],
                    short(&message_text(m), 50)
                )
            })
            .collect();
        let replies: Vec<String> = in_turn
            .iter()
            .filter(|m| m["role"] == "assistant")
            .map(|m| message_text(m))
            .collect();
        let all = replies.join("\n");
        let _ = writeln!(
            s,
            "  - `{turn}`: {}; {} assistant message(s); FIRST {}, SECOND {}",
            if users.is_empty() {
                "no user message".to_string()
            } else {
                users.join("; ")
            },
            replies.len(),
            has_word(&all, "FIRST"),
            has_word(&all, "SECOND")
        );
    }
    let events = |name: &str| -> Vec<u64> {
        from_t0
            .iter()
            .filter(|h| h["event"] == name)
            .filter_map(|h| h["read_ms"].as_u64())
            .collect()
    };
    let times = |v: &[u64]| v.iter().map(|ms| r(*ms)).collect::<Vec<_>>().join(", ");
    let prompts = events("UserPromptSubmit");
    let stops = events("Stop");
    let _ = writeln!(
        s,
        "- Hooks from T0: UserPromptSubmit ×{} ({}), Stop ×{} ({})",
        prompts.len(),
        times(&prompts),
        stops.len(),
        times(&stops)
    );
    if agent == Agent::Codex {
        let mut ids: Vec<&str> = Vec::new();
        for h in &from_t0 {
            if let Some(t) = h["payload"]["turn_id"].as_str()
                && !ids.contains(&t)
            {
                ids.push(t);
            }
        }
        let started: Vec<String> = lines
            .iter()
            .filter(|l| l.v["type"] == "event_msg" && l.v["payload"]["type"] == "task_started")
            .map(|l| {
                format!(
                    "{} (line {})",
                    l.v["payload"]["turn_id"].as_str().unwrap_or("?"),
                    l.no
                )
            })
            .collect();
        let _ = writeln!(
            s,
            "- Codex: turn_ids in hook payloads {ids:?}; rollout task_started: {}",
            if started.is_empty() {
                "none".to_string()
            } else {
                started.join(", ")
            }
        );
    } else {
        let prompts_in_transcript: Vec<String> = lines
            .iter()
            .filter(|l| l.label(agent) == "user (prompt)")
            .map(|l| format!("line {}", l.no))
            .collect();
        let _ = writeln!(
            s,
            "- Claude: user prompt entries in the transcript: {}",
            if prompts_in_transcript.is_empty() {
                "none".to_string()
            } else {
                prompts_in_transcript.join(", ")
            }
        );
    }

    // The second input's UserPromptSubmit.
    let _ = writeln!(s, "\n## A UserPromptSubmit for the second input?\n");
    let first_stop = stops.first().copied();
    let second_prompts: Vec<&&Value> = from_t0
        .iter()
        .filter(|h| {
            h["event"] == "UserPromptSubmit"
                && h["payload"]["prompt"]
                    .as_str()
                    .is_some_and(|p| p.contains(SECOND_MARK))
        })
        .collect();
    if second_prompts.is_empty() {
        let _ = writeln!(s, "- none carried the second input's text");
    }
    for h in second_prompts {
        let read = h["read_ms"].as_u64().unwrap_or(0);
        let _ = writeln!(
            s,
            "- yes: read at {} ({}), hook file written {}; {} the first Stop hook{}",
            r(read),
            from_second(read),
            h["file_ms"]
                .as_i64()
                .map(|ms| r(ms.max(0) as u64))
                .unwrap_or_else(|| "?".into()),
            match first_stop {
                Some(stop) if read < stop => "before",
                Some(_) => "after",
                None => "with no",
            },
            h["payload"]["turn_id"]
                .as_str()
                .map(|t| format!("; turn_id {t}"))
                .unwrap_or_default()
        );
    }

    // The second input in the agent's record.
    let end = lines.iter().position(|l| l.ends_turn(agent));
    let end_text = end
        .map(|i| format!("line {} ({})", lines[i].no, lines[i].label(agent)))
        .unwrap_or_else(|| "none".into());
    let _ = writeln!(
        s,
        "\n## The second input in the {}\n\n- the first turn's end: {end_text}",
        agent.record_file()
    );
    let places: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.raw.contains(SECOND_MARK))
        .map(|(i, _)| i)
        .collect();
    if places.is_empty() {
        let _ = writeln!(s, "- it appears nowhere in the record");
    }
    for &i in &places {
        let l = &lines[i];
        let _ = writeln!(
            s,
            "- line {}: {}{}; {}",
            l.no,
            l.label(agent),
            l.at_ms()
                .map(|ms| format!(", stamped {} ({})", r(ms), from_second(ms)))
                .unwrap_or_default(),
            match end {
                Some(e) if i < e => "inside the running turn (before its end)",
                Some(_) => "after the first turn's end",
                None => "no turn end recorded",
            }
        );
    }
    let ends: Vec<String> = lines
        .iter()
        .filter(|l| l.ends_turn(agent))
        .map(|l| format!("line {} ({})", l.no, l.label(agent)))
        .collect();
    let _ = writeln!(
        s,
        "\n## Turn ends\n\n- Stop hooks from T0: {}\n- in the {}: {} ({})",
        stops.len(),
        agent.record_file(),
        ends.len(),
        ends.join(", ")
    );

    // FIRST and SECOND in the agent's answers.
    let _ = writeln!(s, "\n## FIRST and SECOND in the answers\n");
    let mut any = false;
    for (i, l) in lines.iter().enumerate() {
        let Some(text) = l.assistant_text(agent) else {
            continue;
        };
        let words: Vec<&str> = ["FIRST", "SECOND"]
            .into_iter()
            .filter(|w| has_word(&text, w))
            .collect();
        if words.is_empty() {
            continue;
        }
        any = true;
        let _ = writeln!(
            s,
            "- line {} {}: {} — {}",
            l.no,
            l.label(agent),
            words.join(" and "),
            match end {
                Some(e) if i <= e => "in the first turn",
                Some(_) => "after the first turn's end",
                None => "no turn end recorded",
            }
        );
    }
    if !any {
        let _ = writeln!(s, "- neither word in any assistant text of the record");
    }
    let _ = writeln!(
        s,
        "- per Atem's turns: see \"Turns\" above (FIRST/SECOND per turn)"
    );

    // Atem's classification.
    let _ = writeln!(s, "\n## How Atem classified the second input\n");
    let mine: Vec<&&Value> = history
        .iter()
        .filter(|m| m["role"] == "user" && message_text(m).contains(SECOND_MARK))
        .collect();
    if mine.is_empty() {
        let _ = writeln!(s, "- no user message in the chat history carries it");
    }
    for m in mine {
        let _ = writeln!(
            s,
            "- chat message `{}`: origin {}, turnId {}{}, requestId {}",
            m["messageId"].as_str().unwrap_or("?"),
            m["origin"],
            m["turnId"],
            match (first_turn.as_deref(), m["turnId"].as_str()) {
                (Some(f), Some(t)) if f == t => " (the first prompt's turn)",
                (Some(_), Some(_)) => " (not the first prompt's turn)",
                _ => "",
            },
            m["requestId"]
        );
    }
    let states: Vec<String> = atem["first_prompt"]["receipts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|x| {
            format!(
                "{} at {}{}",
                x["receipt"]["state"].as_str().unwrap_or("?"),
                r(x["at_ms"].as_u64().unwrap_or(0)),
                x["receipt"]["detail"]
                    .as_str()
                    .map(|d| format!(" ({d})"))
                    .unwrap_or_default()
            )
        })
        .collect();
    let _ = writeln!(s, "- the first prompt's receipt: {}", states.join(" → "));
    if let Some(result) = cap
        .receipt
        .as_ref()
        .map(|r| &r["receipts"][0]["result"])
        .filter(|r| !r.is_null())
    {
        let _ = writeln!(
            s,
            "  - its result: turn {}, outcome {}, {} reply id(s), replies {}",
            result["turn_id"],
            result["outcome"],
            result["reply_message_ids"].as_array().map_or(0, Vec::len),
            result["replies"]
        );
    }
    let flow = |key: &str, field: &str| -> String {
        atem[key]
            .as_array()
            .into_iter()
            .flatten()
            .map(|x| {
                format!(
                    "{} {}",
                    r(x["at_ms"].as_u64().unwrap_or(0)),
                    x[field].as_str().unwrap_or("?")
                )
            })
            .collect::<Vec<_>>()
            .join(" → ")
    };
    let _ = writeln!(
        s,
        "- activity (session-v1 descriptor): {}",
        flow("activity", "activity")
    );
    let _ = writeln!(
        s,
        "- chat status ({CONV}): {}",
        flow("chat_status", "state")
    );
    let _ = writeln!(
        s,
        "\nThe raw data: hooks.jsonl, {}, screens.txt and atem.json beside this file.",
        agent.record_file()
    );
    s
}
