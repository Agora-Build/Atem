//! What the tests with the REAL Claude Code and Codex CLIs share
//! (`tests/approvals_real_agents.rs`, `tests/force_send_capture.rs`): the
//! rig (a temp profile, the real `atem runtime` and its workers, a fake
//! Astation on the runtime's link and an authenticated r9 channel of a
//! native member, with the fake relay collecting host-signed R9.9 hints),
//! and each agent's launch in the sandbox.
//!
//! Each agent's process gets a cleared environment plus only its own
//! variables (Claude: the `ANTHROPIC_*` ones; Codex: `CODEX_HOME`, `PATH`
//! and its provider's key), so neither sees the other's credentials, and
//! no test prints, logs or writes their values.
//!
//! Claude needs `ANTHROPIC_AUTH_TOKEN` (or `ANTHROPIC_API_KEY`) and
//! optionally `ANTHROPIC_BASE_URL`; Codex runs `--profile oss` with the
//! `oss` provider copied (non-secret fields only) from `~/.codex/config.toml`
//! and its key from the environment variable that provider names. Both run in
//! a temp HOME, XDG_RUNTIME_DIR and CODEX_HOME; nothing of the real profile
//! is read or written except those two config files, read-only.
//!
//! Screens are only ever printed redacted (`redact`).
#![allow(dead_code)]

use crate::support::astation::{FakeAstation, write_verified_pairing};
use crate::support::r9::{Router, client_ms, write_pin};
use crate::support::r9log::{MAC, TestLog, auth, enc, host_now, secret};
use crate::support::{Frontend, Sandbox};
use atem_client::SignedObject;
use atem_client::connect::{Attached, Event as ChannelEvent, Identity};
use atem_client::push::{self, ApprovalKey, Hint, HintState, Verifier};
use atem_client::session::wire;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const ACCOUNT: &str = "account-real";
pub const DEVICE: &str = "device-real";
pub const TRUST_GEN: u64 = 1;
pub const CHANNEL: &str = "real-agents-native";
/// A real model turn: generous.
pub const TURN: Duration = Duration::from_secs(180);

pub fn enabled() -> bool {
    if std::env::var("ATEM_REAL_AGENTS").as_deref() == Ok("1") {
        return true;
    }
    eprintln!("skipped: set ATEM_REAL_AGENTS=1 (real Claude Code and Codex, real API calls)");
    false
}

/// Key-like tokens (8+ characters mixing letters and digits, 24+ of any,
/// or containing `sk-`) replaced, so no credential fragment can reach the
/// test output.
pub fn redact(text: &str) -> String {
    let mut out = String::new();
    let mut token = String::new();
    let flush = |token: &mut String, out: &mut String| {
        let letters = token.chars().any(|c| c.is_ascii_alphabetic());
        let digits = token.chars().any(|c| c.is_ascii_digit());
        if token.contains("sk-") || token.len() >= 24 || (token.len() >= 8 && letters && digits) {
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

/// Every JSONL transcript under `dir`, as text.
pub fn transcripts(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(transcripts(&path));
        } else if path.extension().is_some_and(|x| x == "jsonl") {
            out.extend(std::fs::read_to_string(&path).ok());
        }
    }
    out
}

pub fn which(name: &str) -> PathBuf {
    std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join(name))
                .find(|p| p.is_file())
        })
        .unwrap_or_else(|| panic!("{name} is not on PATH"))
}

pub fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Waits up to `time` for the frontend's screen to satisfy `done`.
pub fn screen_until(frontend: &Frontend, what: &str, time: Duration, done: impl Fn(&str) -> bool) {
    let deadline = Instant::now() + time;
    loop {
        let text = frontend.text();
        if done(&text) {
            return;
        }
        if Instant::now() > deadline {
            panic!(
                "the screen never showed {what}; it shows (redacted):\n{}",
                redact(&text)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Types `text` as a user would, then Enter.
pub fn type_line(frontend: &mut Frontend, text: &str) {
    for chunk in text.as_bytes().chunks(8) {
        frontend.send(chunk);
        std::thread::sleep(Duration::from_millis(30));
    }
    std::thread::sleep(Duration::from_millis(400));
    frontend.send(b"\r");
}

// ── The rig: sandbox, runtime, fake Astation attachment ──────────────────

pub struct Rig<'a> {
    pub sb: Sandbox,
    pub runtime: Child,
    pub router: Router<'a>,
    pub channel: Attached,
    pub members: TestLog,
    pub hints: Vec<Hint>,
    /// Application messages received on the native channel, except terminal frames.
    pub seen: Vec<Value>,
    /// When each of `seen` was received (unix ms), index for index.
    pub seen_at: Vec<u64>,
}

/// Now, in unix ms.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

impl<'a> Rig<'a> {
    pub fn new(astation: &'a FakeAstation, codex_consent: bool) -> Self {
        Self::with_env(astation, codex_consent, &[])
    }

    /// [`Rig::new`] with `extra` in the runtime's environment (its workers
    /// inherit it): a debug build's test hooks.
    pub fn with_env(
        astation: &'a FakeAstation,
        codex_consent: bool,
        extra: &[(&str, &Path)],
    ) -> Self {
        let sb = Sandbox::new();
        let config = sb.config();
        if codex_consent {
            // `atem agent launch codex` asks.
            std::fs::remove_file(config.join("config.toml")).unwrap();
        }
        write_verified_pairing(&config, ACCOUNT, DEVICE, TRUST_GEN);
        let mut members = TestLog::genesis(ACCOUNT, &secret("real approval test Mac"));
        let host_seed = secret("real approval test host");
        members.add_host(DEVICE, TRUST_GEN, &host_seed);
        write_pin(&config, &members, DEVICE, TRUST_GEN, &host_seed);
        let log = std::fs::File::create(sb.dir.path().join("runtime.out")).unwrap();
        let runtime = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("runtime")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &sb.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &sb.run)
            .env("ASTATION_WS", &astation.url)
            .env("ASTATION_RELAY_URL", astation.relay_base())
            .envs(extra.iter().copied())
            .current_dir(&sb.home)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        let mut router = Router::new(astation);
        let channel = router
            .connect(CHANNEL, &members, DEVICE, &Identity::native(MAC, auth(MAC)))
            .expect("authenticated native channel");
        let welcome = channel.welcome();
        assert_eq!(welcome.revision, 9);
        assert_eq!(welcome.account_id, ACCOUNT);
        assert_eq!(welcome.atem_device_id, DEVICE);
        assert_eq!(welcome.host_trust_gen, TRUST_GEN);
        let mut rig = Self {
            sb,
            runtime,
            router,
            channel,
            members,
            hints: Vec::new(),
            seen: Vec::new(),
            seen_at: Vec::new(),
        };
        let id = uuid();
        rig.send(json!({"type": "session", "data": {"v": 1, "op": "list", "id": id}}));
        rig.wait(Duration::from_secs(10), "sessions", |m| {
            m["data"]["op"] == "sessions" && m["data"]["re"] == id
        });
        rig
    }

    pub fn send(&mut self, message: Value) {
        let frame = self.channel.send(&message, client_ms()).unwrap();
        self.router.frame(CHANNEL, &frame);
    }

    pub fn pump(&mut self, time: Duration) {
        let deadline = Instant::now() + time;
        while !self
            .router
            .quiet(CHANNEL, deadline.saturating_duration_since(Instant::now()))
        {
            let events = self
                .router
                .events(CHANNEL, &mut self.channel)
                .expect("the native channel stayed open");
            for event in events {
                let message = match event {
                    ChannelEvent::Session(m) => wire::to_value(&wire::Envelope::Session(m)),
                    ChannelEvent::Family(m) => wire::to_value(&wire::Envelope::Family(m)),
                    ChannelEvent::Error(e) | ChannelEvent::Fenced(e) => e.to_json(),
                    ChannelEvent::Outgoing(frame) => {
                        self.router.frame(CHANNEL, &frame);
                        continue;
                    }
                    _ => continue,
                };
                if message["type"] != "terminal" || message["data"]["op"] != "frame" {
                    self.seen.push(message);
                    self.seen_at.push(now_ms());
                }
            }
        }

        while let Some(message) = self.router.other.pop_front() {
            assert!(
                !matches!(
                    message["type"].as_str(),
                    Some("session" | "terminal" | "agentChat")
                ),
                "application message outside the native channel"
            );
            for op in [&message["type"], &message["op"], &message["data"]["op"]] {
                assert!(
                    !matches!(op.as_str(), Some("push_approval" | "push_resolved")),
                    "clear approval push from a pinned host"
                );
            }
            if message["type"] == "relay" && message["op"] == "push_hint" {
                let mut acks = Vec::new();
                for object in message["hints"].as_array().expect("R9.9 hints") {
                    let signed = SignedObject::parse(object.to_string().as_bytes()).unwrap();
                    let hint = Hint::verify(
                        &signed,
                        &self.members.log,
                        host_now().wall_ms,
                        Verifier::Client,
                    )
                    .expect("valid hint signed by the pinned host");
                    acks.push(hint.identity());
                    self.hints.push(hint);
                }
                self.router.send_raw(push::push_ack(&acks).to_string());
            }
        }
    }

    /// The first message seen (from the start) that `pick` accepts, waiting
    /// up to `time`.
    #[track_caller]
    pub fn wait(&mut self, time: Duration, what: &str, pick: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + time;
        loop {
            if let Some(found) = self.seen.iter().find(|m| pick(m)) {
                return found.clone();
            }
            if Instant::now() > deadline {
                let ops: Vec<String> = self
                    .seen
                    .iter()
                    .rev()
                    .take(30)
                    .map(|m| format!("{}/{}", m["type"], m["data"]["op"]))
                    .collect();
                let tail: Vec<String> = self
                    .seen
                    .iter()
                    .rev()
                    .take(8)
                    .map(|m| redact(&m.to_string()).chars().take(700).collect())
                    .collect();
                panic!(
                    "never got {what}; last ops: {ops:?}\nlast messages:\n{}",
                    tail.join("\n")
                );
            }
            self.pump(Duration::from_millis(100));
        }
    }

    pub fn has(&self, pick: impl Fn(&Value) -> bool) -> bool {
        self.seen.iter().any(pick)
    }

    /// The newest descriptor of `sid`.
    pub fn descriptor(&self, sid: &str) -> Option<Value> {
        self.seen
            .iter()
            .rev()
            .find_map(|m| match m["data"]["op"].as_str() {
                Some("session_changed") if m["data"]["descriptor"]["session_id"] == sid => {
                    Some(m["data"]["descriptor"].clone())
                }
                Some("sessions") => m["data"]["sessions"]
                    .as_array()
                    .and_then(|all| all.iter().find(|d| d["session_id"] == sid).cloned()),
                _ => None,
            })
    }

    /// The session `atem agent launch` started (the only new one).
    pub fn new_session(&mut self, known: &[String]) -> (String, String) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            self.pump(Duration::from_millis(200));
            let found = self.seen.iter().rev().find_map(|m| {
                let d = &m["data"]["descriptor"];
                (m["data"]["op"] == "session_changed"
                    && d["state"] == "running"
                    && !known.iter().any(|k| d["session_id"] == k.as_str()))
                .then(|| {
                    (
                        d["session_id"].as_str().unwrap().to_string(),
                        d["process_gen"].as_str().unwrap().to_string(),
                    )
                })
            });
            if let Some(found) = found {
                return found;
            }
            assert!(Instant::now() < deadline, "no new session appeared");
        }
    }

    pub fn binding(&self, sid: &str, generation: &str) -> Value {
        json!({"target": {"account_id": ACCOUNT, "atem_device_id": DEVICE,
                          "host_trust_gen": TRUST_GEN, "session_id": sid,
                          "process_gen": generation},
               "attachment_gen": self.channel.welcome().attachment_gen})
    }

    /// A lease on `sid` for this attachment; its epoch.
    pub fn acquire(&mut self, sid: &str, generation: &str) -> u64 {
        let id = uuid();
        self.send(
            json!({"type": "session", "data": {"v": 1, "op": "acquire", "id": id,
            "binding": self.binding(sid, generation), "takeover": true}}),
        );
        let lease = self.wait(Duration::from_secs(10), "lease", |m| {
            m["type"] == "session" && m["data"]["re"] == id.as_str()
        });
        assert_eq!(lease["data"]["op"], "lease", "{lease}");
        lease["data"]["binding"]["lease_epoch"].as_u64().unwrap()
    }

    /// Submits `text` in chat conversation `conversation` under `lease`;
    /// the request id.
    pub fn chat_submit(
        &mut self,
        conversation: &str,
        sid: &str,
        generation: &str,
        lease: u64,
        text: &str,
    ) -> String {
        let request_id = uuid();
        let mut binding = self.binding(sid, generation);
        binding["lease_epoch"] = lease.into();
        self.send(json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": conversation, "agentId": sid, "binding": binding,
            "generation": generation, "requestId": request_id, "text": text}}));
        request_id
    }

    /// An acquiring chat Send (r8 §F, `acquire: true`, no `lease_epoch`);
    /// the request id.
    pub fn chat_send_acquire(
        &mut self,
        conversation: &str,
        sid: &str,
        generation: &str,
        text: &str,
    ) -> String {
        let request_id = uuid();
        self.send(json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
            "conversationId": conversation, "agentId": sid,
            "binding": self.binding(sid, generation), "generation": generation,
            "requestId": request_id, "text": text, "acquire": true}}));
        request_id
    }

    /// Lease changes for `sid` seen since index `from`.
    pub fn lease_changes_since(&self, sid: &str, from: usize) -> Vec<Value> {
        self.seen[from..]
            .iter()
            .filter(|m| m["data"]["op"] == "lease_changed" && m["data"]["session_id"] == sid)
            .cloned()
            .collect()
    }

    /// Renews this attachment's lease at `epoch`; the reply.
    pub fn renew(&mut self, sid: &str, generation: &str, epoch: u64) -> Value {
        let id = uuid();
        let mut binding = self.binding(sid, generation);
        binding["lease_epoch"] = epoch.into();
        self.send(
            json!({"type": "session", "data": {"v": 1, "op": "renew", "id": id,
            "binding": binding}}),
        );
        self.wait(Duration::from_secs(10), "the renew's reply", |m| {
            m["type"] == "session" && m["data"]["re"] == id.as_str()
        })["data"]
            .clone()
    }

    /// `request_id`'s receipt through `receipt_query` (r8 §D: a completed
    /// prompt's carries `result`).
    pub fn receipt_of(&mut self, sid: &str, generation: &str, request_id: &str) -> Value {
        let id = uuid();
        self.send(
            json!({"type": "session", "data": {"v": 1, "op": "receipt_query",
            "id": id, "binding": self.binding(sid, generation), "request_ids": [request_id]}}),
        );
        let reply = self.wait(Duration::from_secs(10), "receipts", |m| {
            m["type"] == "session" && m["data"]["re"] == id.as_str()
        });
        assert_eq!(reply["data"]["op"], "receipts", "{reply}");
        reply["data"]["receipts"][0].clone()
    }

    /// The `complete` or `error` of chat request `request_id`.
    pub fn chat_done(&mut self, request_id: &str, time: Duration) -> Value {
        let rid = request_id.to_string();
        self.wait(time, "the chat request's end", |m| {
            m["type"] == "agentChat"
                && matches!(m["data"]["op"].as_str(), Some("complete" | "error"))
                && m["data"]["requestId"] == rid.as_str()
        })["data"]
            .clone()
    }

    /// Waits until `sid`'s activity is `activity`.
    pub fn activity(&mut self, sid: &str, activity: &str, time: Duration) {
        let deadline = Instant::now() + time;
        loop {
            self.pump(Duration::from_millis(200));
            if self
                .descriptor(sid)
                .is_some_and(|d| d["activity"] == activity)
            {
                return;
            }
            assert!(Instant::now() < deadline, "{sid} never became {activity}");
        }
    }

    /// The next `approval_request` for `sid` not in `known`.
    pub fn approval(&mut self, sid: &str, known: &[String], time: Duration) -> Value {
        let known = known.to_vec();
        self.wait(time, "approval_request", |m| {
            m["data"]["op"] == "approval_request"
                && m["data"]["session_id"] == sid
                && !known.iter().any(|k| m["data"]["approval_id"] == k.as_str())
        })["data"]
            .clone()
    }

    /// Answers `approval_id` without the lease (r8 §G: `control` only; the
    /// binding carries no `lease_epoch` and nothing is acquired); returns
    /// the submit's id and the request id.
    pub fn answer(&mut self, sid: &str, generation: &str, payload: Value) -> (String, String) {
        let id = uuid();
        let request_id = uuid();
        let binding = self.binding(sid, generation);
        self.send(
            json!({"type": "session", "data": {"v": 1, "op": "submit", "id": id,
            "binding": binding, "request_id": request_id,
            "kind": "approval", "payload": payload}}),
        );
        (id, request_id)
    }

    /// The final receipt of `request_id` (and every state it went through).
    pub fn receipt_final(&mut self, request_id: &str, time: Duration) -> (Value, Vec<String>) {
        let rid = request_id.to_string();
        let last = self.wait(time, "a final receipt", |m| {
            m["data"]["op"] == "receipt"
                && m["data"]["request_id"] == rid.as_str()
                && matches!(
                    m["data"]["state"].as_str(),
                    Some("completed" | "rejected" | "outcome_unknown")
                )
        });
        let states = self
            .seen
            .iter()
            .filter(|m| m["data"]["op"] == "receipt" && m["data"]["request_id"] == rid.as_str())
            .map(|m| m["data"]["state"].as_str().unwrap_or_default().to_string())
            .collect();
        (last["data"].clone(), states)
    }

    pub fn closed(&mut self, approval_id: &str, time: Duration) -> String {
        let aid = approval_id.to_string();
        self.wait(time, "approval_closed", |m| {
            m["data"]["op"] == "approval_closed" && m["data"]["approval_id"] == aid.as_str()
        })["data"]["reason"]
            .as_str()
            .unwrap()
            .to_string()
    }

    pub fn hint(&mut self, request: &Value, state: impl Fn(&HintState) -> bool) -> Hint {
        let key = ApprovalKey::new(
            &self.members.log,
            DEVICE,
            TRUST_GEN,
            request["session_id"].as_str().unwrap(),
            request["process_gen"].as_str().unwrap(),
            request["approval_id"].as_str().unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(at) = self
                .hints
                .iter()
                .position(|h| h.key() == &key && state(h.state()))
            {
                return self.hints.remove(at);
            }
            assert!(
                Instant::now() < deadline,
                "no matching signed hint for {key:?}"
            );
            self.pump(Duration::from_millis(100));
        }
    }

    pub fn check_open_hint(&mut self, request: &Value, hook_secs: u64) -> u64 {
        let hint = self.hint(
            request,
            |s| matches!(s, HintState::Open { device_id, .. } if device_id == MAC),
        );
        let plain = hint
            .open(&self.members.keys, &enc(MAC), MAC)
            .expect("Mac opens its own sealed hint");
        assert_eq!(plain.tool, request["tool"].as_str().unwrap());
        assert_eq!(plain.summary, request["summary"].as_str().unwrap());
        assert!(plain.summary.len() <= 200 && !plain.summary.contains('\n'));
        assert_eq!(hint.created_at(), request["created_at"].as_u64().unwrap());
        let expires = hint.expires_at();
        assert!(
            expires.abs_diff(hint.created_at() + hook_secs * 1000) < 5_000,
            "unexpected signed expiry {expires} for {hook_secs}s hook"
        );
        expires
    }

    pub fn check_resolved_hint(&mut self, request: &Value, expected: &str) {
        let hint = self.hint(request, |state| matches!(state, HintState::Resolved { .. }));
        let HintState::Resolved { reason, .. } = hint.state() else {
            unreachable!()
        };
        assert_eq!(reason, expected, "signed resolution reason");
    }

    /// Waits until `sid`'s activity is `ready` (the turn ended).
    pub fn ready(&mut self, sid: &str, time: Duration) {
        let deadline = Instant::now() + time;
        loop {
            self.pump(Duration::from_millis(200));
            if self
                .descriptor(sid)
                .is_some_and(|d| d["activity"] == "ready")
            {
                return;
            }
            assert!(Instant::now() < deadline, "{sid} never became ready");
        }
    }

    pub fn runtime_log(&self) -> String {
        let mut text =
            std::fs::read_to_string(self.sb.dir.path().join("runtime.out")).unwrap_or_default();
        text.push_str(
            &std::fs::read_to_string(self.sb.config().join("runtime.log")).unwrap_or_default(),
        );
        redact(&text)
    }
}

impl Drop for Rig<'_> {
    /// The runtime, then every process carrying the sandbox's path in its
    /// command line or environment (workers, agents and their children) —
    /// only those.
    fn drop(&mut self) {
        let _ = self.runtime.kill();
        let _ = self.runtime.wait();
        let marker = self.sb.dir.path().as_os_str().as_encoded_bytes().to_vec();
        let own = std::process::id();
        for _ in 0..3 {
            let Ok(entries) = std::fs::read_dir("/proc") else {
                return;
            };
            for entry in entries.flatten() {
                let Some(pid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|s| s.parse::<u32>().ok())
                else {
                    continue;
                };
                if pid == own {
                    continue;
                }
                let carries = ["cmdline", "environ"].iter().any(|f| {
                    std::fs::read(format!("/proc/{pid}/{f}"))
                        .is_ok_and(|b| b.windows(marker.len()).any(|w| w == marker))
                });
                if carries {
                    unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

// ── Claude Code ───────────────────────────────────────────────────────────

/// The environment a real Claude launch gets on top of the sandbox's.
pub fn claude_env() -> Vec<(String, String)> {
    let claude = which("claude");
    let mut env = vec![
        ("CLAUDE_CLI_BIN".to_string(), claude.display().to_string()),
        ("DISABLE_AUTOUPDATER".into(), "1".into()),
        ("PATH".into(), "/usr/bin:/bin".into()),
    ];
    for name in [
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC",
    ] {
        if let Ok(value) = std::env::var(name) {
            env.push((name.into(), value));
        }
    }
    env
}

/// Claude's own first-run state in the sandbox: onboarding done and `work`
/// trusted, so it starts straight into its prompt.
pub fn claude_first_run(sb: &Sandbox, work: &Path) {
    let state = json!({
        "hasCompletedOnboarding": true,
        "theme": "dark",
        "numStartups": 5,
        "projects": {work.display().to_string(): {
            "hasTrustDialogAccepted": true, "allowedTools": [],
            "hasCompletedProjectOnboarding": true}},
    });
    std::fs::write(sb.home.join(".claude.json"), state.to_string()).unwrap();
}

pub fn claude_prompt_up(text: &str) -> bool {
    text.contains("for shortcuts") || text.lines().any(|l| l.trim_start().starts_with('❯'))
}

// ── Codex ─────────────────────────────────────────────────────────────────

/// A hooks.json that was there before Atem: the merge must keep it.
pub const CODEX_HOOKS_BEFORE: &str = "{\n  \"hooks\": {\n    \"Stop\": [\n      {\"hooks\": [{\"type\": \"command\", \"command\": \"true\"}]}\n    ]\n  }\n}\n";

/// A temp CODEX_HOME with the `oss` profile: the provider's non-secret
/// fields copied from `~/.codex/config.toml` (its key comes from the
/// environment variable it names), `work` trusted, no update check. Returns
/// the name of the key's variable.
pub fn codex_home(dir: &Path, work: &Path) -> String {
    let real = dirs_home().join(".codex");
    let config: toml::Table = std::fs::read_to_string(real.join("config.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let profile: toml::Table = std::fs::read_to_string(real.join("oss.config.toml"))
        .unwrap()
        .parse()
        .unwrap();
    let provider = config["model_providers"]["oss"].as_table().unwrap();
    let mut oss = toml::Table::new();
    for key in ["name", "base_url", "env_key", "wire_api"] {
        if let Some(v) = provider.get(key) {
            oss.insert(key.into(), v.clone());
        }
    }
    let env_key = oss["env_key"].as_str().unwrap().to_string();
    // The key comes from env_key, never an OpenAI login.
    oss.insert("requires_openai_auth".into(), false.into());
    let mut top = toml::Table::new();
    top.insert("check_for_update_on_startup".into(), false.into());
    let mut providers = toml::Table::new();
    providers.insert("oss".into(), oss.into());
    top.insert("model_providers".into(), providers.into());
    let mut projects = toml::Table::new();
    let mut trusted = toml::Table::new();
    trusted.insert("trust_level".into(), "trusted".into());
    projects.insert(work.display().to_string(), trusted.into());
    top.insert("projects".into(), projects.into());
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("config.toml"), toml::to_string(&top).unwrap()).unwrap();
    let mut oss_profile = toml::Table::new();
    for key in ["model_provider", "model"] {
        oss_profile.insert(key.into(), profile[key].clone());
    }
    oss_profile.insert("model_reasoning_effort".into(), "low".into());
    let mut projects = toml::Table::new();
    let mut trusted = toml::Table::new();
    trusted.insert("trust_level".into(), "trusted".into());
    projects.insert(work.display().to_string(), trusted.into());
    oss_profile.insert("projects".into(), projects.into());
    std::fs::write(
        dir.join("oss.config.toml"),
        toml::to_string(&oss_profile).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("hooks.json"), CODEX_HOOKS_BEFORE).unwrap();
    env_key
}

/// The real home (read-only: Codex's provider settings).
pub fn dirs_home() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").expect("HOME"))
}

pub fn codex_idle(text: &str) -> bool {
    !text.contains("esc to interrupt") && !text.contains("Working") && text.contains("›")
}

/// A Codex session launched through `atem agent launch codex` in the
/// sandbox, its hooks consented to, merged and trusted, at its prompt.
pub struct CodexRun {
    pub fe: Frontend,
    pub sid: String,
    pub generation: String,
    pub home: PathBuf,
    pub work: PathBuf,
    /// What the consent and hook review did (for the report).
    pub setup: String,
}

/// Launches the real Codex (`--profile oss`, on-request approvals,
/// read-only sandbox) in a temp CODEX_HOME: answers Atem's consent
/// question, checks the hooks.json merge and trusts the hooks in Codex.
pub fn launch_codex(rig: &mut Rig) -> CodexRun {
    launch_codex_with(
        rig,
        &["--profile", "oss", "-a", "on-request", "-s", "read-only"],
    )
}

/// [`launch_codex`] with `args` for Codex (its profile must be `oss`).
pub fn launch_codex_with(rig: &mut Rig, args: &[&str]) -> CodexRun {
    let work = rig.sb.home.join("cproj");
    std::fs::create_dir_all(&work).unwrap();
    let home = rig.sb.dir.path().join("codex-home");
    let env_key = codex_home(&home, &work);
    let codex = which("codex");
    let node_dir = which("node").parent().unwrap().display().to_string();
    let mut env = vec![
        ("CODEX_HOME".to_string(), home.display().to_string()),
        ("CODEX_CLI_BIN".into(), codex.display().to_string()),
        ("PATH".into(), format!("{node_dir}:/usr/bin:/bin")),
    ];
    if let Ok(value) = std::env::var(&env_key) {
        env.push((env_key.clone(), value));
    }
    let extra: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

    // Consent and the hooks.json merge.
    let launch: Vec<&str> = ["agent", "launch", "codex"]
        .into_iter()
        .chain(args.iter().copied())
        .collect();
    let mut fe = rig.sb.spawn(&launch, &work, &extra);
    screen_until(&fe, "the consent question", Duration::from_secs(20), |t| {
        t.contains("Let Astation follow Codex sessions")
    });
    fe.send(b"y\r");
    let (sid, generation) = rig.new_session(&[]);
    let hooks = std::fs::read_to_string(home.join("hooks.json")).unwrap();
    let backup = std::fs::read_to_string(home.join("hooks.json.atem-bak")).unwrap();
    assert_eq!(backup, CODEX_HOOKS_BEFORE);
    let parsed: Value = serde_json::from_str(&hooks).unwrap();
    assert_eq!(
        parsed["hooks"]["Stop"][0]["hooks"][0]["command"], "true",
        "{hooks}"
    );
    let ours = parsed["hooks"]["PermissionRequest"][0]["hooks"][0]["command"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    assert!(ours.starts_with(": atem-approval-hook;"), "{hooks}");
    let atem_config =
        std::fs::read_to_string(rig.sb.config().join("config.toml")).unwrap_or_default();
    assert!(atem_config.contains("hooks = true"), "{atem_config}");
    assert!(
        fe.written().contains("Added Atem's hooks to"),
        "no setup notice"
    );

    // Codex's own hook review: trust them all. It may come up a moment
    // after the prompt (as the startup screen or as the /hooks page).
    screen_until(&fe, "Codex's prompt", Duration::from_secs(60), |t| {
        t.contains("for shortcuts") || t.contains("need review")
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    while !fe.text().contains("need review") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    let reviewed = fe.text().contains("need review");
    if reviewed {
        eprintln!("codex hook review (redacted):\n{}", redact(&fe.text()));
        trust_hooks(&mut fe);
    }
    screen_until(&fe, "Codex's prompt", Duration::from_secs(60), |t| {
        t.contains("for shortcuts") && !t.contains("need review") && !t.contains("esc close")
    });
    let trusted = std::fs::read_to_string(home.join("oss.config.toml")).unwrap_or_default()
        + &std::fs::read_to_string(home.join("config.toml")).unwrap_or_default();
    let trust_entries = trusted.matches("trusted_hash").count();
    let setup = format!(
        "consent: asked once, y → [codex] hooks = true; hooks.json merged (Stop hook kept, backup = original); review screen shown: {reviewed}; trusted_hash entries written: {trust_entries}"
    );
    CodexRun {
        fe,
        sid,
        generation,
        home,
        work,
        setup,
    }
}

#[track_caller]
pub fn within_secs(what: &str, secs: u64, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Codex's hook review: `t` (trust all) on the /hooks page, or "Trust all
/// and continue" on the startup screen; then the page is closed.
pub fn trust_hooks(fe: &mut Frontend) {
    let text = fe.text();
    if text.contains("t trust all") {
        fe.send(b"t");
    } else {
        let line = text
            .lines()
            .find(|l| l.contains("Trust all"))
            .unwrap_or_else(|| panic!("no 'Trust all' choice:\n{}", redact(&text)));
        let number = line
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .chars()
            .next()
            .filter(char::is_ascii_digit)
            .unwrap_or_else(|| panic!("can't pick 'Trust all':\n{}", redact(&text)));
        fe.send(number.to_string().as_bytes());
        std::thread::sleep(Duration::from_millis(300));
        // The number selects; Enter confirms.
        fe.send(b"\r");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while fe.text().contains("need review") && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!("after trusting (redacted):\n{}", redact(&fe.text()));
    if fe.text().contains("esc close") {
        fe.send(b"\x1b");
    }
}
