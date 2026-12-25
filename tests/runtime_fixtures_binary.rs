//! The shared atem-session fixtures (`designs/protocol/fixtures/*.json`,
//! format in `fixtures/schema.md`) against the real runtime: the `atem
//! runtime` binary on a temp profile, real `atem worker` processes with a
//! fake agent in their PTYs, a frontend on the runtime's local socket for
//! local input, and a fake Astation WebSocket peer that authenticates the
//! runtime's link and opens an authenticated r9 channel for the fixture's client. Everything goes
//! broker → SessionHost → FileJournal → worker → PTY.
//!
//! The fixture's identifiers are the runtime's: the profile is paired and
//! verified as the fixture's account and device in its trust generation, and
//! the runtime epoch file is primed with the fixture's epoch. What the
//! runtime picks itself (session ids, process generations, runtime
//! generations, attachment generations) is translated both ways.
//!
//! Actions, against real processes:
//! - `advance_ms`: the runtime's session clock is the fixture clock
//!   (`ATEM_TEST_CLOCK_FILE`, debug builds). `timers: false` can't be
//!   honoured: the broker's own loop runs `advance` whenever the clock moved
//!   100 ms since its last one, so the host may see the time without a
//!   message.
//! - `local_input`: a local frontend attached to the session sends `input`.
//! - `crash_worker`: SIGKILL to the session's worker process.
//! - `restart_runtime`: SIGTERM to the runtime (an orderly stop, r8: it
//!   writes its journal's clean close), `crash_runtime`: SIGKILL; the next
//!   one (with the fixture's runtime epoch) adopts the surviving workers.
//! - `reconnect`: the fake Astation closes the link; the runtime reconnects
//!   and authenticates again (a new attachment).
//! - `hold_pty_writes`/`flush_pty_writes`, `fail_next_pty_enqueue`,
//!   `fail_next_pty_write_after_partial`: markers the workers' PTY writer
//!   reads (`ATEM_TEST_PTY_FAULTS`, debug builds; `src/runtime/test_hooks.rs`).
//!
//!   The scenarios need the clock and these markers, which release builds
//!   compile out (the runtime then runs on its real clock and never fails a
//!   PTY write): under `cargo test --release` the tests that run scenarios
//!   are ignored rather than failed or passed vacuously.
//! - `turn_complete`: the fake Claude ends its running turn (its prompt ids
//!   are `turn-<n>`, which the chat adapter reports as turn ids).
//! - `open_approval`: the fake Claude (a scenario with approvals runs its
//!   session as Claude) asks for a tool call: the real `PermissionRequest`
//!   hook Atem configured runs with it (rules from the fixture's labels
//!   `Tool(content)`; the runtime's rule ids, labels — "Allow …" — and scopes
//!   are translated like other identifiers). `close_approval` with
//!   `answered_terminal`: the user allows it in the agent's own dialog (the
//!   tool runs); `approval_applied` with `ok: true`: nothing to do, the agent
//!   acts on the decision its hook got by itself.
//! - `chat_history`/`chat_message`/`chat_turn` (local origin): the fake
//!   Claude appends the messages to its transcript as Claude Code writes
//!   them (`transcript-<n>.jsonl`; no hook runs, so the chat status stays as
//!   it is); after `chat_history` the harness waits until a probe
//!   conversation's newest page holds them (the probe never reaches the
//!   client or the counters). `expect_live` and `recover` work as in the
//!   core runner; `chat_opens`/`chat_closes`/`chat_conversations` count the
//!   `opened`/`close` the link carried (and the client's own `close`).
//!
//! Not honoured (the scenario is reported, with the reason, and not run):
//! more than one client (this runner opens one native channel),
//! `close_session` (the runtime never closes a running session),
//! `disconnect`/`resume` (the legacy resume operation),
//! `fail_next_fsync`/`fail_fsync_of`/`crash_after_accepted` (no
//! journal faults in the real runtime), `set_permissions` (the test native keeps
//! its signed roles), `drop`, `replace_process`,
//! `change_trust_gen`, `approval_rules` (session
//! rules come only from a Codex session), `chat_evict` (retention evicts
//! only past 500 messages / 8 MiB), `worker_gap` (no backlog fault in the
//! worker), `chat_turn` of a remote prompt (the real adapter's status events
//! around the turn are sequenced too), and approval closes other
//! than `answered_terminal`/`interrupted` or `approval_applied` with `ok:
//! false`. An `r8-*` scenario runs once the host work it needs is
//! implemented (`src/session_protocol/revision.rs`, shared with the core
//! runner), else it is reported as not run with what it still needs.
//! The shared client authenticates the r9 welcome against the pinned list.
//! The runner checks the advertised features before sending fixture operations.
//!
//! The `r9-*` fixtures run in `r9_fixtures_run_against_the_real_runtime`
//! (the runner is `r9_runner/`: several clients over the §R9.7a channel
//! envelope on the one link, the device list pinned to the vectors' log).
//!
//! A scenario the real runtime fails would be listed in `KNOWN_DEVIATIONS`
//! with the failure it must keep showing, and why (none today).
//!
//! Messages the fixtures don't model are not queued for `expect`: terminal-v1
//! `frame`s and `written` acknowledgements (the latter are counted for
//! `pty_writes_dropped`), a `session_changed` that only changes a
//! descriptor's `last_message`, in sequence (`session.last_message`, which
//! the shared fixtures predate: exactly fixtures/schema.md's rule, the
//! registry `seq`s after it lowered to match), and anything outside the
//! session, terminal and agentChat families.
//!
//! Counters come from what the processes did: the fake agent logs every
//! byte its PTY delivered (pastes are dispatches; other bytes are matched
//! against the terminal input the fixture sent, in order), the fault markers
//! used, the `written` acks, the agent's signals (a stop reaches it while its
//! worker lives; SIGWINCH is a resize), the runtime's local `list` (lease
//! holder), what the hooks answered (decisions handed over, which are also
//! dispatches), and what the channel carried: `approval_request`/`approval_closed`
//! (pending approvals) and the receipts the
//! client was told about (`receipts_visible`). Counters are re-read for up
//! to 60 s until they match (`SETTLE_COUNTERS`). Legacy clear-push assertions
//! are reported individually; the other assertions in those scenarios run.
#![cfg(target_os = "linux")]

mod support;

/// The r9 host scenarios against the real runtime.
mod r9_runner;

/// r8 revision and features, and which `r8-*` fixtures can run: the same
/// list the core runner gates on.
#[allow(dead_code)]
#[path = "../crates/atem-client/src/session/revision.rs"]
mod revision;

use atem_client::connect::{Attached, Event as ChannelEvent, Identity};
use atem_client::session::{r9, wire};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use support::astation::{Event, FakeAstation, relay_base, write_verified_pairing};
use support::r9::{Router, client_ms, write_pin};
use support::r9log::{TestLog, auth, secret};

const NATIVE: &str = "fixture-client";

/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);
/// Time the runtime gets to act on what it was sent before the next event.
const SETTLE: Duration = Duration::from_millis(400);
/// How long a counter may take to reach its expected value. The slowest
/// chain a counter waits for is a decision reaching the agent: the worker
/// writes it at once, the hook polls every 100 ms, the worker's approval
/// poll runs every 200 ms and the fake agent's every 20 ms — about 0.4 s in
/// all. A minute leaves far more than the Intel macOS CI runner's 7× slowdown;
/// a counter that should stay unchanged is compared at once either way, and
/// only a counter that never reaches its value waits it out.
const SETTLE_COUNTERS: Duration = Duration::from_secs(60);
const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~\r";

/// Stands in for the Claude and Codex CLIs (`tests/fixtures/approvals/
/// fake-agent.py`). Logs every byte read from its terminal (raw mode) to
/// `$FAKE_DIR/input` and its signals to `$FAKE_DIR/events`. With
/// `--settings` (Claude with Atem's chat hooks) each bracketed paste is a
/// prompt `turn-<n>`: it fires the hooks and writes the transcript as Claude
/// Code does, and the turn ends when `$FAKE_DIR/complete` appears. A tool
/// call asked for in `$FAKE_DIR/ask-<n>.json` runs the real
/// `PermissionRequest` hook Atem configured and acts on its answer.
const FAKE_AGENT: &str = include_str!("fixtures/approvals/fake-agent.py");

// ── The local frontend ────────────────────────────────────────────────────

struct Frontend {
    stream: UnixStream,
    messages: mpsc::Receiver<Value>,
}

impl Frontend {
    fn connect(socket: &Path) -> Self {
        let deadline = Instant::now() + WAIT;
        let stream = loop {
            if let Ok(stream) = UnixStream::connect(socket) {
                break stream;
            }
            assert!(Instant::now() < deadline, "the runtime didn't listen");
            std::thread::sleep(Duration::from_millis(50));
        };
        let (tx, messages) = mpsc::channel();
        let reader = BufReader::new(stream.try_clone().unwrap());
        // Drained continuously, so output never blocks the runtime.
        std::thread::spawn(move || {
            for line in reader.lines() {
                let Ok(line) = line else { return };
                let Ok(value) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                if tx.send(value).is_err() {
                    return;
                }
            }
        });
        let mut frontend = Self { stream, messages };
        frontend.send(json!({"op": "hello", "protocol": 1, "build": "fixtures"}));
        frontend.until("welcome", |_| true);
        frontend
    }

    fn send(&mut self, mut message: Value) {
        message["v"] = json!(1);
        self.stream
            .write_all(format!("{message}\n").as_bytes())
            .unwrap();
    }

    /// The next message with `op` that `pick` accepts (errors fail).
    fn until(&mut self, op: &str, pick: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let message = self
                .messages
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("the runtime never sent {op}"));
            assert_ne!(message["op"], "error", "{message}");
            if message["op"] == op && pick(&message) {
                return message;
            }
        }
    }

    fn list(&mut self) -> Vec<Value> {
        while self.messages.try_recv().is_ok() {}
        self.send(json!({"op": "list"}));
        self.until("sessions", |_| true)["sessions"]
            .as_array()
            .unwrap()
            .clone()
    }
}

// ── The sandbox and the runtime ───────────────────────────────────────────

struct Session {
    fixture_id: String,
    fixture_gen: String,
    real_id: String,
    chat: bool,
    dir: PathBuf,
    /// `transcript-<n>.jsonl` files handed to the fake agent so far.
    transcribed: usize,
    /// Parts written per assistant message id (a later version of the
    /// message adds only its new parts).
    parts: HashMap<String, usize>,
}

/// A tool call the fake agent asked for (`ask-<n>.json`).
struct Ask {
    n: usize,
    dir: PathBuf,
    approval_id: String,
    /// The suggestions it offered, and the runtime's rule ids for them.
    suggestions: Vec<Value>,
    rule_ids: Vec<String>,
}

/// What Atem says a deny without a message tells the agent.
const DEFAULT_DENY: &str = "Denied from Astation";

struct Sandbox {
    dir: tempfile::TempDir,
    home: PathBuf,
    run: PathBuf,
    agent: PathBuf,
    clock: PathBuf,
    faults: PathBuf,
    runtime: Option<Child>,
    restarts: u32,
}

impl Sandbox {
    fn new() -> Self {
        // Unix socket paths are short: keep the sandbox in /tmp.
        let dir = tempfile::Builder::new()
            .prefix("atem-fx")
            .tempdir_in("/tmp")
            .unwrap();
        let home = dir.path().join("home");
        let run = dir.path().join("run");
        let faults = dir.path().join("faults");
        for d in [&home, &run, &faults] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let agent = dir.path().join("fake-agent");
        std::fs::write(&agent, FAKE_AGENT).unwrap();
        std::fs::set_permissions(&agent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let clock = dir.path().join("clock");
        std::fs::write(&clock, "0").unwrap();
        Self {
            dir,
            home,
            run,
            agent,
            clock,
            faults,
            runtime: None,
            restarts: 0,
        }
    }

    fn config(&self) -> PathBuf {
        self.home.join(".config").join("atem")
    }

    fn socket(&self) -> PathBuf {
        self.run.join("atem").join("runtime.sock")
    }

    /// Paired with `ASTATION` in `trust_gen` and verified as `account` /
    /// `device`; the next runtime epoch is `epoch`.
    fn profile(&self, account: &str, device: &str, trust_gen: u64, epoch: u64) -> TestLog {
        write_verified_pairing(&self.config(), account, device, trust_gen);
        let seed = secret(device);
        let mut log = TestLog::genesis(account, &secret("fixture manager"));
        log.add_native(NATIVE, &["control", "view"]);
        log.add_host(device, trust_gen, &seed);
        write_pin(&self.config(), &log, device, trust_gen, &seed);
        self.next_epoch(epoch);
        log
    }

    /// The runtime that starts next takes `epoch` (it adds one to the file).
    fn next_epoch(&self, epoch: u64) {
        let journal = self.config().join("runtime").join("journal");
        std::fs::create_dir_all(&journal).unwrap();
        for d in [self.config().join("runtime"), journal.clone()] {
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let file = journal.join("runtime_epoch");
        std::fs::write(&file, (epoch - 1).to_string()).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn start_runtime(&mut self, astation: &str) {
        let log = std::fs::File::create(
            self.dir
                .path()
                .join(format!("runtime-{}.log", self.restarts)),
        )
        .unwrap();
        self.restarts += 1;
        let child = Command::new(env!("CARGO_BIN_EXE_atem"))
            .arg("runtime")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &self.home)
            .env("ATEM_SERVICE", "off")
            .env("XDG_RUNTIME_DIR", &self.run)
            .env("ASTATION_WS", astation)
            // A paired host connects only through the relay (the owner's
            // decision of 2026-12-20): the fake Astation is its relay too.
            .env("ASTATION_RELAY_URL", relay_base(astation))
            .env("ATEM_TEST_CLOCK_FILE", &self.clock)
            .env("ATEM_TEST_PTY_FAULTS", &self.faults)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        self.runtime = Some(child);
    }

    /// An orderly stop (SIGTERM): the runtime writes its journal's clean
    /// close when the journal is healthy, then exits; its workers stay.
    fn stop_runtime(&mut self) {
        if let Some(mut child) = self.runtime.take() {
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            let deadline = Instant::now() + WAIT;
            while child.try_wait().ok().flatten().is_none() {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("the runtime didn't stop on SIGTERM");
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
    }

    fn kill_runtime(&mut self) {
        if let Some(mut child) = self.runtime.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn logs(&self) -> String {
        let mut text = String::new();
        for i in 0..self.restarts {
            let path = self.dir.path().join(format!("runtime-{i}.log"));
            text.push_str(&std::fs::read_to_string(path).unwrap_or_default());
        }
        text
    }

    fn worker_record(&self, sid: &str) -> Value {
        let path = self
            .config()
            .join("runtime")
            .join("workers")
            .join(format!("{sid}.json"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }
}

impl Drop for Sandbox {
    /// Ends the runtime and every process that carries this sandbox's path
    /// in its command line or environment (its workers and agents) — only
    /// those.
    fn drop(&mut self) {
        self.kill_runtime();
        let marker = self.dir.path().as_os_str().as_encoded_bytes().to_vec();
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

// ── The host under test ───────────────────────────────────────────────────

struct Host<'a> {
    sandbox: Sandbox,
    router: Router<'a>,
    log: TestLog,
    handle: String,
    channel: Option<Attached>,
    /// The newest link that authenticated.
    authenticated: u64,
    frontend: Frontend,
    client: String,
    client_setup: Value,
    host: Value,
    sessions: Vec<Session>,
    /// (fixture value, runtime value) pairs, translated in both directions.
    ids: Vec<(String, String)>,
    /// The runtime generation the next welcome maps to.
    next_runtime_gen: String,
    clock: u64,
    /// Host→client messages not expected yet (fixture identifiers).
    queue: VecDeque<Value>,
    holds: Vec<String>,
    held: Vec<Value>,
    vars: HashMap<String, Value>,
    /// Terminal input sent, in order: (real session id, local, bytes).
    chunks: Vec<(String, bool, Vec<u8>)>,
    dropped_acks: u64,
    /// A write waits at the PTY hold (`hold_pty_writes`): later writes
    /// queue behind it and never reach the hold themselves.
    at_hold: bool,
    asks: Vec<Ask>,
    /// Approval ids the link opened, and how each closed.
    approvals_opened: Vec<String>,
    approvals_closed: HashMap<String, String>,
    /// Request ids of the receipts the client was told about.
    receipts_seen: Vec<String>,
    /// agentChat `opened`/`close` the link carried, and the conversations
    /// open on it (the client's own `close` ends one too).
    chat_opens: u64,
    chat_closes: u64,
    conversations: Vec<String>,
    /// The harness's probe of the history: its page so far and its end.
    probe_page: Vec<Value>,
    probed: Option<Value>,
    /// The scenario opens a chat: the fake Claude's tool calls write no
    /// tool_use message (the fixture's conversation has none).
    quiet_asks: bool,
    /// `session.last_message` (fixtures/schema.md "Descriptor updates for
    /// `session.last_message`"): each session's descriptor as this
    /// attachment last got it, the `seq` of its last registry message (as
    /// sent), the updates dropped, and a registry message out of sequence.
    descriptors: HashMap<String, Value>,
    registry_seq: Option<u64>,
    registry_dropped: u64,
    registry_error: Option<String>,
    /// The host's chat heartbeats, treated as never sent.
    heartbeats: Heartbeats,
}

/// The host's chat status resend (`HostBridge::heartbeats`' `HEARTBEAT`):
/// on real time, 15 s after a conversation opened and 15 s after each
/// resend, whatever else it got meanwhile.
const HOST_HEARTBEAT: Duration = Duration::from_secs(15);
/// What the runner allows a heartbeat to come early by, as it times them.
const HEARTBEAT_SLACK: Duration = Duration::from_secs(2);

/// The host's chat heartbeat, which the scenarios don't model and a long
/// scenario on a loaded runner meets (fixtures/schema.md "Chat
/// heartbeats"): a `status` is treated as never sent when, and only when,
/// it equals the conversation's status as last sent (its `opened`'s or its
/// last `status`'s: state, `since` and detail; a real change always moves
/// one of them), its `sequence` is exactly one above the conversation's
/// last, and it comes no earlier than its place in the host's schedule:
/// the k-th one at least k × [`HOST_HEARTBEAT`] after the runner sent the
/// conversation's `open` (the host opened it after that), less
/// [`HEARTBEAT_SLACK`]. It is dropped, and the conversation's later
/// sequences are lowered by the heartbeats dropped, so the fixtures'
/// sequences hold; an `opened` starts the stream afresh. Anything else (an
/// early or repeated status, one out of sequence) stays queued: the
/// scenario fails unless it expects it.
#[derive(Default)]
struct Heartbeats {
    /// When the runner sent each conversation's latest `open`.
    opening: HashMap<String, Instant>,
    conversations: HashMap<String, Beats>,
}

/// One conversation, since its `opened`.
struct Beats {
    /// When the runner sent its `open` (else when it read the `opened`).
    opened_at: Instant,
    /// Its status as last sent.
    status: Value,
    /// Its last sequence, as sent.
    sequence: u64,
    /// The heartbeats dropped.
    dropped: u64,
}

impl Heartbeats {
    /// The runner sends `conversation`'s `open` at `now`.
    fn opening(&mut self, conversation: &str, now: Instant) {
        self.opening.insert(conversation.to_string(), now);
    }

    /// True for a heartbeat (`value`, an agentChat message read at `now`,
    /// dropped); any other has its sequence lowered.
    fn take(&mut self, value: &mut Value, now: Instant) -> bool {
        let data = &mut value["data"];
        let conversation = data["conversationId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let status = |d: &Value| json!([d["state"], d["since"], d.get("detail")]);
        let sequence = data["sequence"].as_u64();
        if data["op"] == "opened" {
            let opened_at = self.opening.remove(&conversation).unwrap_or(now);
            self.conversations.insert(
                conversation,
                Beats {
                    opened_at,
                    status: status(&data["status"]),
                    sequence: sequence.unwrap_or(0),
                    dropped: 0,
                },
            );
            return false;
        }
        let Some(beats) = self.conversations.get_mut(&conversation) else {
            return false;
        };
        if data["op"] == "status" {
            let now_status = status(data);
            let due = beats.opened_at + HOST_HEARTBEAT * (beats.dropped as u32 + 1);
            if now_status == beats.status
                && sequence == Some(beats.sequence + 1)
                && now + HEARTBEAT_SLACK >= due
            {
                beats.sequence += 1;
                beats.dropped += 1;
                return true;
            }
            beats.status = now_status;
        }
        if let Some(seq) = sequence {
            beats.sequence = seq;
            data["sequence"] = json!(seq.saturating_sub(beats.dropped));
        }
        false
    }
}

/// The chat heartbeat as the runner reads it: a status repeated unchanged,
/// in sequence and on the host's schedule, is dropped and the later
/// sequences lowered; an early repeat, one out of sequence, a changed
/// status and another conversation's are kept; a new `opened` starts
/// afresh.
#[test]
fn a_chat_heartbeat_is_treated_as_never_sent() {
    let chat = |conv: &str, data: Value| {
        let mut data = data;
        data["conversationId"] = json!(conv);
        json!({"type": "agentChat", "data": data})
    };
    let ready = json!({"state": "ready", "since": 5});
    let status = |seq: u64| {
        chat(
            "c1",
            json!({"op": "status", "sequence": seq, "state": "ready", "since": 5}),
        )
    };
    let t0 = Instant::now();
    let at = |secs: u64| t0 + Duration::from_secs(secs);
    let mut h = Heartbeats::default();
    h.opening("c1", t0);
    let mut opened = chat(
        "c1",
        json!({"op": "opened", "sequence": 0, "status": ready}),
    );
    assert!(!h.take(&mut opened, at(1)));
    let mut end = chat("c1", json!({"op": "history_end", "sequence": 1}));
    assert!(!h.take(&mut end, at(1)));
    // Too early for the host's schedule: kept, nothing lowered.
    let mut early = status(2);
    assert!(!h.take(&mut early, at(5)), "an early repeat");
    assert_eq!(early["data"]["sequence"], 2);
    // On schedule (15 s after the open, less the slack): dropped.
    let mut beat = status(3);
    assert!(h.take(&mut beat, at(13)), "the first heartbeat");
    let mut message = chat("c1", json!({"op": "message", "sequence": 4}));
    assert!(!h.take(&mut message, at(14)));
    assert_eq!(message["data"]["sequence"], 3, "lowered");
    // Out of sequence (one skipped), on schedule: kept.
    let mut skipped = status(6);
    assert!(!h.take(&mut skipped, at(29)), "out of sequence");
    assert_eq!(skipped["data"]["sequence"], 5);
    // The second heartbeat: 30 s after the open, not 15 s after the first.
    let mut second = status(7);
    assert!(!h.take(&mut second, at(20)), "before its place");
    let mut third = status(8);
    assert!(h.take(&mut third, at(29)), "the second heartbeat");
    // A change is kept, and is the status a heartbeat repeats from then.
    let mut working = chat(
        "c1",
        json!({"op": "status", "sequence": 9, "state": "working", "since": 9}),
    );
    assert!(!h.take(&mut working, at(40)), "a change");
    assert_eq!(working["data"]["sequence"], 7);
    let mut again = chat(
        "c1",
        json!({"op": "status", "sequence": 10, "state": "working", "since": 9}),
    );
    assert!(h.take(&mut again, at(44)), "the third heartbeat");
    // Another conversation's sequences are its own.
    let mut other = chat("c2", json!({"op": "message", "sequence": 6}));
    assert!(!h.take(&mut other, at(44)));
    assert_eq!(other["data"]["sequence"], 6);
    // A reopen starts afresh: its first repeat is early again.
    h.opening("c1", at(50));
    let mut reopened = chat(
        "c1",
        json!({"op": "opened", "sequence": 0, "status": ready}),
    );
    assert!(!h.take(&mut reopened, at(50)));
    let mut first = status(1);
    assert!(!h.take(&mut first, at(51)), "early after the reopen");
    assert_eq!(first["data"]["sequence"], 1, "a new stream");
}

fn replace_strings(v: &mut Value, pairs: &[(String, String)], forward: bool) {
    match v {
        Value::String(s) => {
            for (fixture, real) in pairs {
                let (from, to) = if forward {
                    (fixture, real)
                } else {
                    (real, fixture)
                };
                if s.contains(from.as_str()) {
                    *s = s.replace(from.as_str(), to);
                }
            }
        }
        Value::Array(a) => a
            .iter_mut()
            .for_each(|c| replace_strings(c, pairs, forward)),
        Value::Object(m) => m
            .values_mut()
            .for_each(|c| replace_strings(c, pairs, forward)),
        _ => {}
    }
}

/// `${name}` in every string (a string that is exactly one placeholder takes
/// the value itself).
fn substitute(v: &mut Value, vars: &HashMap<String, Value>) -> Result<(), String> {
    match v {
        Value::String(s) if s.contains("${") => {
            if let Some(name) = s.strip_prefix("${").and_then(|r| r.strip_suffix('}'))
                && !name.contains(['$', '{', '}'])
            {
                *v = vars
                    .get(name)
                    .cloned()
                    .ok_or(format!("${{{name}}} not captured"))?;
                return Ok(());
            }
            let mut out = String::new();
            let mut rest = s.as_str();
            while let Some(start) = rest.find("${") {
                out.push_str(&rest[..start]);
                let end = rest[start..].find('}').ok_or("unterminated ${")? + start;
                let name = &rest[start + 2..end];
                match vars.get(name) {
                    Some(Value::String(t)) => out.push_str(t),
                    Some(other) => out.push_str(&other.to_string()),
                    None => return Err(format!("${{{name}}} not captured")),
                }
                rest = &rest[end + 1..];
            }
            out.push_str(rest);
            *s = out;
            Ok(())
        }
        Value::Array(a) => a.iter_mut().try_for_each(|c| substitute(c, vars)),
        Value::Object(m) => m.values_mut().try_for_each(|c| substitute(c, vars)),
        _ => Ok(()),
    }
}

/// Dotted path into `data` (`receipts.0.state`; `#` is an array's length).
fn lookup(data: &Value, path: &str) -> Option<Value> {
    path.split('.').try_fold(data.clone(), |v, part| match v {
        Value::Object(mut m) => m.remove(part),
        Value::Array(a) if part == "#" => Some(Value::from(a.len())),
        Value::Array(mut a) => part
            .parse::<usize>()
            .ok()
            .filter(|i| *i < a.len())
            .map(|i| a.swap_remove(i)),
        _ => None,
    })
}

fn uuid() -> String {
    // Unique enough for request ids the harness sends itself.
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    let n = N.fetch_add(1, Ordering::SeqCst);
    format!(
        "eeeeeeee-eeee-4eee-8eee-{:012x}",
        n + ((std::process::id() as u64) << 24)
    )
}

/// Why a scenario can't run against the real runtime, if it can't.
fn unsupported(scenario: &Value) -> Option<String> {
    match scenario["name"].as_str() {
        Some("r8-hello-without-revision-8-is-refused-before-any-attachment") => {
            return Some("r8 link admission; r9 revision is checked in r9-hello-needs-revision-9-inside-the-channel".into());
        }
        Some("second-hello-replaces-the-attachment") => {
            return Some(
                "r8 replaces an attachment with a second hello; r9 opens a new channel".into(),
            );
        }
        _ => {}
    }
    let clients = scenario["setup"]["clients"].as_array().map_or(0, Vec::len);
    if clients != 1 {
        return Some(format!(
            "{clients} clients: this fixture runner opens one native channel"
        ));
    }
    for step in scenario["steps"].as_array().into_iter().flatten() {
        for (action, why) in [
            (
                "close_session",
                "the runtime never closes a running session",
            ),
            ("disconnect", "the fixture uses the legacy resume operation"),
            ("resume", "the fixture uses the legacy resume operation"),
            ("fail_next_fsync", "no fsync fault on the real journal"),
            ("fail_fsync_of", "no fsync fault on the real journal"),
            (
                "crash_after_accepted",
                "no crash hook between the runtime's journal writes",
            ),
            (
                "set_permissions",
                "this fixture runner keeps the native member's signed roles",
            ),
            ("drop", "the fake Astation link loses no message"),
            (
                "replace_process",
                "the runtime replaces a process only when its agent restarts",
            ),
            (
                "change_trust_gen",
                "trust generations change only by pairing",
            ),
            (
                "approval_rules",
                "session rules come from a Codex session's allow_always (the fixture agent is Claude); covered by the core harness and the real-agent Codex test",
            ),
            (
                "chat_evict",
                "the real chat session evicts only past 500 messages / 8 MiB, which would put hundreds of messages the fixture doesn't name into its pages; covered by the core harness and chat::history tests",
            ),
            (
                "worker_gap",
                "no backlog fault in the real worker (its backlog drops only past 4096 items / 8 MiB, and its reload then finds everything); covered by the core harness and broker_tests",
            ),
        ] {
            if step.get(action).is_some() {
                return Some(format!("{action}: {why}"));
            }
        }
        if step.get("chat_turn").is_some() && step.get("request_id").is_some() {
            return Some("chat_turn of a remote prompt: the real Claude adapter sends status working, then ready, in the conversation around the prompt's turn (UserPromptSubmit, Stop), sequenced events the fixture's sequence numbers don't model; receipt.result is covered by the core harness, host_bridge_tests and the real-agent Codex test".into());
        }
        let content = step
            .get("messages")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .chain(step.get("message"));
        for m in content {
            let text = m["parts"]
                .as_array()
                .is_some_and(|p| p.iter().all(|p| p["kind"] == "text"));
            if !text || (m["role"] == "user" && m["origin"] != "local") {
                return Some(format!(
                    "{}: only local user messages and text parts can be written to the transcript",
                    m["messageId"]
                ));
            }
        }
        let reason = step["reason"].as_str().unwrap_or_default();
        if step.get("close_approval").is_some()
            && !matches!(reason, "answered_terminal" | "interrupted")
        {
            return Some(format!(
                "close_approval {reason}: only the terminal's answer or an interrupt"
            ));
        }
        if step.get("approval_applied").is_some() && step["ok"] != true {
            return Some("approval_applied ok:false: the fake agent never contradicts".into());
        }
    }
    None
}

impl<'a> Host<'a> {
    fn start(scenario: &Value, astation: &'a FakeAstation) -> Result<Self, String> {
        let setup = &scenario["setup"];
        let host = setup["host"].clone();
        let client_setup = setup["clients"][0].clone();
        let mut sandbox = Sandbox::new();
        let log = sandbox.profile(
            host["account_id"].as_str().unwrap(),
            host["atem_device_id"].as_str().unwrap(),
            host["host_trust_gen"].as_u64().unwrap(),
            host["runtime_epoch"].as_u64().unwrap(),
        );
        sandbox.start_runtime(&astation.url);
        let mut frontend = Frontend::connect(&sandbox.socket());
        let work = sandbox.home.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let mut sessions = Vec::new();
        let mut ids = Vec::new();
        // Approvals (rules, the terminal's answer) are Claude's.
        let approvals = scenario["steps"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|s| s.get("open_approval").is_some());
        for (i, s) in setup["sessions"]
            .as_array()
            .into_iter()
            .flatten()
            .enumerate()
        {
            let chat = s["chat"].as_bool().unwrap_or(false) || approvals;
            let dir = sandbox.dir.path().join(format!("agent-{i}"));
            let (provider, bin) = if chat {
                ("claude", "CLAUDE_CLI_BIN")
            } else {
                ("codex", "CODEX_CLI_BIN")
            };
            frontend.send(json!({
                "op": "launch", "provider": provider, "args": [], "cwd": work,
                "env": [["PATH", "/usr/bin:/bin"], [bin, sandbox.agent],
                        ["FAKE_DIR", dir], ["HOME", sandbox.home]],
                "rows": 24, "cols": 80,
            }));
            let launched = frontend.until("launched", |_| true);
            let real_id = launched["session"]["id"].as_str().unwrap().to_string();
            let generation = launched["session"]["generation"].as_str().unwrap();
            ids.push((
                s["session_id"].as_str().unwrap().to_string(),
                real_id.clone(),
            ));
            ids.push((
                s["process_gen"].as_str().unwrap().to_string(),
                generation.into(),
            ));
            frontend.send(json!({"op": "attach", "session_id": real_id, "rows": 24, "cols": 80}));
            frontend.until("attached", |_| true);
            sessions.push(Session {
                fixture_id: s["session_id"].as_str().unwrap().into(),
                fixture_gen: s["process_gen"].as_str().unwrap().into(),
                real_id,
                chat,
                dir,
                transcribed: 0,
                parts: HashMap::new(),
            });
        }
        let mut me = Self {
            sandbox,
            router: Router::on(astation, 0),
            log,
            handle: String::new(),
            channel: None,
            authenticated: 0,
            frontend,
            client: client_setup["name"].as_str().unwrap().into(),
            client_setup,
            next_runtime_gen: host["runtime_gen"].as_str().unwrap().into(),
            host,
            sessions,
            ids,
            clock: 0,
            queue: VecDeque::new(),
            holds: Vec::new(),
            held: Vec::new(),
            vars: HashMap::new(),
            chunks: Vec::new(),
            dropped_acks: 0,
            at_hold: false,
            asks: Vec::new(),
            approvals_opened: Vec::new(),
            approvals_closed: HashMap::new(),
            receipts_seen: Vec::new(),
            chat_opens: 0,
            chat_closes: 0,
            conversations: Vec::new(),
            probe_page: Vec::new(),
            probed: None,
            quiet_asks: scenario["steps"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|s| s["json"]["type"] == "agentChat" && s["json"]["data"]["op"] == "open"),
            descriptors: HashMap::new(),
            registry_seq: None,
            registry_dropped: 0,
            registry_error: None,
            heartbeats: Heartbeats::default(),
        };
        me.wait_sessions_ready()?;
        let attachment = me.client_setup["attachment_gen"]
            .as_str()
            .unwrap()
            .to_string();
        me.attach(&attachment)?;
        if let Some(epoch) = me.client_setup["holds_lease_epoch"].as_u64() {
            me.setup_lease(epoch)?;
        }
        Ok(me)
    }

    /// Every agent started; Claude's chat is ready.
    fn wait_sessions_ready(&mut self) -> Result<(), String> {
        let deadline = Instant::now() + WAIT;
        loop {
            let listed = self.frontend.list();
            let ready = self.sessions.iter().all(|s| {
                let started = std::fs::read_to_string(s.dir.join("events"))
                    .is_ok_and(|e| e.contains("started"));
                let summary = listed.iter().find(|l| l["id"] == s.real_id.as_str());
                started
                    && summary.is_some_and(|l| {
                        l["state"] == "running" && (!s.chat || l["status"] == "ready")
                    })
            });
            if ready {
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!("sessions never became ready: {listed:?}"));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Each connected transport gets a fresh channel and authenticated welcome.
    fn attach(&mut self, attachment_gen: &str) -> Result<(), String> {
        self.channel = None;
        // A new attachment's registry sequence starts afresh.
        self.descriptors.clear();
        self.registry_seq = None;
        self.registry_dropped = 0;
        let deadline = Instant::now() + Duration::from_secs(30) + WAIT;
        while self.authenticated <= self.router.link {
            let left = deadline.saturating_duration_since(Instant::now());
            let event = self
                .router
                .astation
                .events
                .recv_timeout(left)
                .map_err(|_| "the runtime's link never authenticated")?;
            self.event_in(event);
        }
        self.router = Router::on(self.router.astation, self.authenticated);
        self.handle = uuid();
        let host_id = self.host["atem_device_id"].as_str().unwrap();
        let channel = self
            .router
            .connect_via(
                &self.handle,
                "direct",
                &self.log,
                host_id,
                &Identity::native(NATIVE, auth(NATIVE)),
            )
            .map_err(|e| format!("r9 handshake: {e:?}"))?;
        let welcome = channel.welcome();
        use atem_client::session::host_work as hw;
        let features = revision::FEATURES
            .iter()
            .chain(r9::R9_FEATURES)
            .copied()
            .chain([atem_client::session::host_senders_status::FEATURE])
            // Host work's: every pinned host hosts.
            .chain([
                hw::LAUNCH_FEATURE,
                hw::WORK_FEATURE,
                hw::REPLY_FEATURE,
                atem_client::session::messages::FEATURE,
                atem_client::session::attachments::FEATURE,
                atem_client::session::workspace::WORKSPACES_FEATURE,
                hw::AGENT_OPTIONS_FEATURE,
                hw::TURN_RESULTS_FEATURE,
                hw::DELEGATED_FEATURE,
                hw::NATIVE_MAIL_FEATURE,
                hw::INTERRUPT_ROLLBACK_FEATURE,
                hw::TASK_HINTS_FEATURE,
                hw::SENDERS_FEATURE,
            ])
            // Unlock custody's carrier: every pinned host since its cutover.
            .chain([atem_client::session::unlock::UNLOCK_FEATURE])
            // K rotation v2's carrier: every pinned host (#234).
            .chain([atem_client::session::keys::KEYS_FEATURE])
            // The host's lock state: every pinned host, to a native.
            .chain([atem_client::session::creds::CREDS_FEATURE]);
        if welcome.revision != r9::REVISION
            || !welcome.features.iter().map(String::as_str).eq(features)
        {
            return Err(format!(
                "unexpected welcome revision {} features {:?}",
                welcome.revision, welcome.features
            ));
        }
        let reply = welcome.to_json();
        for key in ["account_id", "atem_device_id", "host_trust_gen"] {
            if reply["data"][key] != self.host[key] {
                return Err(format!(
                    "welcome {key}: {} vs {}",
                    reply["data"][key], self.host[key]
                ));
            }
        }
        if reply["data"]["client_kind"] != self.client_setup["client_kind"] {
            return Err(format!(
                "unexpected welcome client kind {:?}",
                welcome.client_kind
            ));
        }
        let expected_permissions = self.client_setup["permissions"].as_array().unwrap();
        if expected_permissions.len() != welcome.permissions.len() {
            return Err(format!(
                "unexpected welcome permissions {:?}",
                welcome.permissions
            ));
        }
        for permission in expected_permissions {
            if !welcome.permissions.iter().any(|p| permission == p.as_str()) {
                return Err(format!("welcome lacks permission {permission}"));
            }
        }
        if !self
            .ids
            .iter()
            .any(|(_, real)| real == &welcome.runtime_gen)
        {
            self.ids
                .push((self.next_runtime_gen.clone(), welcome.runtime_gen.clone()));
        }
        self.ids
            .push((attachment_gen.to_string(), welcome.attachment_gen.clone()));
        self.channel = Some(channel);
        while let Some(other) = self.router.other.pop_front() {
            self.event_in(Event::Message(self.router.link, other));
        }
        Ok(())
    }

    fn setup_lease(&mut self, epoch: u64) -> Result<(), String> {
        let [session] = self.sessions.as_slice() else {
            return Err("holds_lease_epoch needs exactly one session".into());
        };
        let id = uuid();
        let acquire = json!({"type": "session", "data": {"v": 1, "op": "acquire", "id": id,
            "takeover": false, "binding": self.binding(session)}});
        self.send(&acquire);
        self.expect(
            Some("session"),
            json!({"op":"lease", "re":id, "binding.lease_epoch":epoch})
                .as_object()
                .unwrap(),
        )?;
        Ok(())
    }

    /// The binding of the fixture's client for `session` (fixture ids).
    fn binding(&self, session: &Session) -> Value {
        json!({"target": {"account_id": self.host["account_id"],
                          "atem_device_id": self.host["atem_device_id"],
                          "host_trust_gen": self.host["host_trust_gen"],
                          "session_id": session.fixture_id, "process_gen": session.fixture_gen},
               "attachment_gen": self.client_setup["attachment_gen"]})
    }

    /// A message from the runtime: translated, filtered, held or queued.
    fn incoming(&mut self, mut value: Value) {
        let family = value["type"].as_str().unwrap_or_default().to_string();
        let op = value["data"]["op"].as_str().unwrap_or_default().to_string();
        if !matches!(family.as_str(), "session" | "terminal" | "agentChat") {
            return;
        }
        let data = &value["data"];
        let conversation = data["conversationId"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if family == "agentChat" && conversation.starts_with(PROBE) {
            // The harness's own look at the history (`chat_history`).
            if op == "history_end" {
                self.probed = Some(data.clone());
            } else if op == "message" {
                self.probe_page.push(data.clone());
            }
            return;
        }
        let id = data["approval_id"].as_str().unwrap_or_default().to_string();
        match (family.as_str(), op.as_str()) {
            ("agentChat", "opened") => {
                self.chat_opens += 1;
                self.conversations.retain(|c| *c != conversation);
                self.conversations.push(conversation);
            }
            ("agentChat", "close") => {
                self.chat_closes += 1;
                self.conversations.retain(|c| *c != conversation);
            }
            ("session", "approval_request") if !self.approvals_opened.contains(&id) => {
                self.approvals_opened.push(id)
            }
            ("session", "approval_closed") => {
                let reason = data["reason"].as_str().unwrap_or_default().to_string();
                self.approvals_closed.insert(id, reason);
            }
            ("session", "receipt") => {
                let rid = data["request_id"].as_str().unwrap_or_default().to_string();
                if !self.receipts_seen.contains(&rid) {
                    self.receipts_seen.push(rid);
                }
            }
            _ => {}
        }
        if family == "terminal" && op == "frame" {
            return;
        }
        if family == "agentChat" && self.heartbeats.take(&mut value, Instant::now()) {
            return;
        }
        if family == "session"
            && matches!(op.as_str(), "sessions" | "session_changed")
            && self.last_message_only(&mut value)
        {
            return;
        }
        if family == "terminal" && op == "written" {
            if value["data"]["error"] == "control changed; not written" {
                self.dropped_acks += 1;
            }
            return;
        }
        replace_strings(&mut value, &self.ids, false);
        if let Some(i) = self.holds.iter().position(|o| *o == op) {
            self.holds.remove(i);
            self.held.push(value);
        } else {
            self.queue.push_back(value);
        }
    }

    /// `session.last_message` (session-v1 §4; fixtures/schema.md
    /// "Descriptor updates for `session.last_message`", which this follows
    /// to the letter): true for a `session_changed` the scenarios predate,
    /// treated as never sent: its descriptor equals the kept one but for
    /// `last_message`, its `last_message` differs from the kept one's
    /// (present against absent counts), and its `seq` is exactly one above
    /// the previous registry message's as sent. It still becomes the kept
    /// descriptor. Every other registry message stays (a byte-identical
    /// resend included, which must be expected), its `seq` lowered by the
    /// updates dropped; one out of sequence fails the scenario.
    fn last_message_only(&mut self, value: &mut Value) -> bool {
        let without = |d: &Value| {
            let mut d = d.clone();
            if let Some(o) = d.as_object_mut() {
                o.remove("last_message");
            }
            d
        };
        let data = &mut value["data"];
        let seq = data["seq"].as_u64();
        let in_sequence = match (self.registry_seq, seq) {
            (Some(last), Some(seq)) => seq == last + 1,
            (None, Some(_)) => true,
            (_, None) => false,
        };
        if !in_sequence && self.registry_error.is_none() {
            self.registry_error = Some(format!(
                "registry message out of sequence: seq {seq:?} after {:?}",
                self.registry_seq
            ));
        }
        self.registry_seq = seq.or(self.registry_seq);
        if data["op"] == "sessions" {
            self.descriptors = data["sessions"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|d| {
                    (
                        d["session_id"].as_str().unwrap_or_default().into(),
                        d.clone(),
                    )
                })
                .collect();
        } else {
            let d = data["descriptor"].clone();
            let sid = d["session_id"].as_str().unwrap_or_default().to_string();
            let only_last_message = self.descriptors.get(&sid).is_some_and(|kept| {
                without(kept) == without(&d) && kept.get("last_message") != d.get("last_message")
            });
            self.descriptors.insert(sid, d);
            if in_sequence && only_last_message {
                self.registry_dropped += 1;
                return true;
            }
        }
        if let Some(seq) = seq {
            data["seq"] = json!(seq.saturating_sub(self.registry_dropped));
        }
        false
    }

    /// Takes in what the runtime sent for `time`.
    fn pump(&mut self, time: Duration) {
        let deadline = Instant::now() + time;
        while let Ok(event) = self
            .router
            .astation
            .events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        {
            self.event_in(event);
        }
    }

    fn event_in(&mut self, event: Event) {
        match event {
            Event::Authenticated(n) => self.authenticated = self.authenticated.max(n),
            Event::Message(n, value) if n == self.router.link => {
                for op in [&value["type"], &value["op"], &value["data"]["op"]] {
                    assert!(
                        !matches!(op.as_str(), Some("push_approval" | "push_resolved")),
                        "a pinned host emitted a clear push"
                    );
                }
                assert!(
                    !matches!(
                        value["type"].as_str(),
                        Some("session" | "terminal" | "agentChat")
                    ),
                    "host sent application traffic outside the authenticated channel"
                );
                if value["type"] != "channel" || value["channel"] != self.handle {
                    return;
                }
                if value["event"] == "close" {
                    self.channel = None;
                    return;
                }
                let Some(channel) = self.channel.as_mut() else {
                    return;
                };
                let frame = serde_json::to_vec(&value["frame"]).unwrap();
                for event in channel
                    .on_frame(&frame, client_ms())
                    .expect("authenticated host record")
                {
                    let message = match event {
                        ChannelEvent::Session(m) => wire::to_value(&wire::Envelope::Session(m)),
                        ChannelEvent::Family(f) => wire::to_value(&wire::Envelope::Family(f)),
                        ChannelEvent::Error(e) | ChannelEvent::Fenced(e) => e.to_json(),
                        ChannelEvent::Outgoing(frame) => {
                            self.router.frame(&self.handle, &frame);
                            continue;
                        }
                        _ => continue,
                    };
                    self.incoming(message);
                }
            }
            Event::Message(..) => {}
        }
    }

    fn send(&mut self, json: &Value) {
        let mut message = json.clone();
        if message["type"] == "agentChat" && message["data"]["op"] == "open" {
            let conversation = message["data"]["conversationId"]
                .as_str()
                .unwrap_or_default();
            self.heartbeats.opening(conversation, Instant::now());
        }
        if message["type"] == "agentChat" && message["data"]["op"] == "close" {
            let conversation = &message["data"]["conversationId"];
            self.conversations.retain(|c| conversation != c.as_str());
        }
        if message["type"] == "terminal" && message["data"]["op"] == "input" {
            let sid = message["data"]["terminal_id"].as_str().unwrap_or_default();
            let real = self.real(sid);
            if let Ok(bytes) = STANDARD.decode(message["data"]["bytes"].as_str().unwrap_or("")) {
                self.chunks.push((real, false, bytes));
            }
        }
        replace_strings(&mut message, &self.ids, true);
        let frame = self
            .channel
            .as_mut()
            .expect("a welcomed channel")
            .send(&message, client_ms())
            .expect("seal fixture message");
        self.router.frame(&self.handle, &frame);
    }

    fn real(&self, fixture: &str) -> String {
        self.ids
            .iter()
            .find(|(f, _)| f == fixture)
            .map_or(fixture.to_string(), |(_, r)| r.clone())
    }

    fn session(&self, fixture: &str) -> Result<&Session, String> {
        self.sessions
            .iter()
            .find(|s| s.fixture_id == fixture)
            .ok_or(format!("unknown session {fixture}"))
    }

    fn expect(&mut self, ty: Option<&str>, matches: &Map<String, Value>) -> Result<Value, String> {
        let op = matches.get("op");
        let deadline = Instant::now() + WAIT;
        loop {
            let selected = self.queue.iter().position(|m| {
                ty.is_none_or(|t| m["type"] == t) && op.is_none_or(|o| &m["data"]["op"] == o)
            });
            if let Some(i) = selected {
                let msg = self.queue.remove(i).unwrap();
                let data = msg["data"].clone();
                for (path, expected) in matches {
                    let got = lookup(&data, path);
                    if got.as_ref() != Some(expected) {
                        return Err(format!("{path}: expected {expected}, got {got:?} in {msg}"));
                    }
                }
                return Ok(data);
            }
            if Instant::now() > deadline {
                return Err(format!(
                    "no {} message{}; queued: {:?}",
                    ty.unwrap_or("matching"),
                    op.map_or(String::new(), |o| format!(" with op {o}")),
                    self.queue
                ));
            }
            self.pump(Duration::from_millis(50));
        }
    }

    /// The writes that reached the PTY hold so far: the worker's hook
    /// leaves one `held_write` line each (`test_hooks::hold_writes`).
    fn held_writes(&self) -> usize {
        std::fs::read_to_string(self.sandbox.faults.join("used"))
            .unwrap_or_default()
            .lines()
            .filter(|line| *line == "held_write")
            .count()
    }

    /// For a terminal `input` sent while PTY writes are held and none
    /// waits at the hold yet: the count of held writes before it.
    fn input_for_the_hold(&self, json: &Value) -> Option<usize> {
        (json["type"] == "terminal"
            && json["data"]["op"] == "input"
            && !self.at_hold
            && self.sandbox.faults.join("hold").exists())
        .then(|| self.held_writes())
    }

    /// Waits until the input just sent reached the PTY hold, so the steps
    /// after it (the clock, a local input) find it admitted, however slow
    /// the host is. An answer from the host instead (a refusal) ends the
    /// wait too.
    fn until_at_hold(&mut self, before: usize) {
        let queued = self.queue.len();
        let deadline = Instant::now() + SETTLE_COUNTERS;
        while self.held_writes() == before
            && self.queue.len() == queued
            && Instant::now() < deadline
        {
            self.pump(Duration::from_millis(20));
        }
        self.at_hold = self.held_writes() > before;
    }

    fn advance(&mut self, ms: u64) {
        self.clock += ms;
        let temp = self.sandbox.clock.with_extension("tmp");
        std::fs::write(&temp, self.clock.to_string()).unwrap();
        std::fs::rename(&temp, &self.sandbox.clock).unwrap();
    }

    fn marker(&self, name: &str, on: bool) {
        let path = self.sandbox.faults.join(name);
        if on {
            std::fs::write(path, "").unwrap();
        } else {
            let _ = std::fs::remove_file(path);
        }
    }

    fn event(
        &mut self,
        action: &str,
        arg: &Value,
        step: &Map<String, Value>,
    ) -> Result<(), String> {
        self.pump(SETTLE);
        match action {
            "local_input" => {
                let session = self
                    .session(arg.as_str().unwrap_or_default())?
                    .real_id
                    .clone();
                let text = step["bytes"].as_str().ok_or("bytes")?;
                let bytes = STANDARD.decode(text).map_err(|e| e.to_string())?;
                self.chunks.push((session.clone(), true, bytes));
                self.frontend
                    .send(json!({"op": "input", "session_id": session, "bytes": text}));
            }
            "crash_worker" => {
                let session = self
                    .session(arg.as_str().unwrap_or_default())?
                    .real_id
                    .clone();
                let pid = self.sandbox.worker_record(&session)["worker_pid"]
                    .as_u64()
                    .ok_or("no worker pid")?;
                unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
            }
            "restart_runtime" | "crash_runtime" => {
                if action == "restart_runtime" {
                    self.sandbox.stop_runtime();
                    // The orderly stop recorded it in the journal (r8 §H).
                    if !self
                        .sandbox
                        .logs()
                        .contains("session journal closed cleanly")
                    {
                        return Err("the orderly stop didn't close the journal cleanly".into());
                    }
                } else {
                    self.sandbox.kill_runtime();
                }
                self.sandbox
                    .next_epoch(arg["runtime_epoch"].as_u64().ok_or("runtime_epoch")?);
                self.next_runtime_gen = arg["runtime_gen"].as_str().ok_or("runtime_gen")?.into();
                let url = self.router.astation.url.clone();
                self.sandbox.start_runtime(&url);
                self.frontend = Frontend::connect(&self.sandbox.socket());
                // `list` answers once the surviving workers are adopted.
                self.frontend.list();
                for s in &self.sessions {
                    self.frontend.send(
                        json!({"op": "attach", "session_id": s.real_id, "rows": 24, "cols": 80}),
                    );
                    self.frontend.until("attached", |_| true);
                }
            }
            "reconnect" => {
                let attachment = step["attachment_gen"].as_str().ok_or("attachment_gen")?;
                // After a restart the old link is gone already.
                self.router.astation.close(self.router.link);
                self.attach(attachment)?;
            }
            "hold_pty_writes" => {
                self.at_hold = false;
                self.marker("hold", true);
            }
            "flush_pty_writes" => {
                self.at_hold = false;
                self.marker("hold", false);
            }
            "fail_next_pty_enqueue" => self.marker("fail_next_enqueue", true),
            "fail_next_pty_write_after_partial" => self.marker("fail_next_partial", true),
            "turn_complete" => {
                let dir = self.session(arg.as_str().unwrap_or_default())?.dir.clone();
                let turn = step["turn_id"].as_str().ok_or("turn_id")?;
                std::fs::write(dir.join("complete"), turn).unwrap();
            }
            "open_approval" => self.open_approval(arg, step)?,
            "chat_history" => {
                let session = arg.as_str().unwrap_or_default().to_string();
                let messages = step["messages"].as_array().ok_or("messages")?.clone();
                self.transcribe(&session, &messages)?;
                self.probe(&session, &messages)?;
            }
            "chat_message" => {
                let session = arg.as_str().unwrap_or_default().to_string();
                self.transcribe(&session, &[step["message"].clone()])?;
            }
            "chat_turn" => {
                let session = arg.as_str().unwrap_or_default().to_string();
                let turn = step["turn_id"].as_str().ok_or("turn_id")?;
                let n = step["assistant_messages"]
                    .as_u64()
                    .ok_or("assistant_messages")?;
                let bytes = step["text_bytes"].as_u64().ok_or("text_bytes")? as usize;
                let fill = if step["escape"] == "control" {
                    '\u{1}'
                } else {
                    'x'
                };
                let text: String = std::iter::repeat_n(fill, bytes).collect();
                let at = 1_760_600_000_000u64;
                let mut messages = vec![json!({"messageId": format!("{turn}-u"), "role": "user",
                    "turnId": turn, "createdAt": at, "origin": step["origin"],
                    "parts": [{"id": "p1", "kind": "text", "markdown": format!("prompt {turn}")}]})];
                for k in 1..=n {
                    messages.push(json!({"messageId": format!("{turn}-a-{k:04}"),
                        "role": "assistant", "turnId": turn, "createdAt": at,
                        "parts": [{"id": "p1", "kind": "text", "markdown": text}]}));
                }
                self.transcribe(&session, &messages)?;
            }
            "close_approval" => {
                let ask = self.ask(arg.as_str().unwrap_or_default())?;
                let terminal = step["reason"] == "answered_terminal";
                let what = match step["reason"].as_str() {
                    Some("answered_terminal") => "terminal-yes",
                    Some("interrupted") => "kill",
                    other => return Err(format!("close_approval {other:?} is not supported")),
                };
                let (dir, n) = (ask.dir.clone(), ask.n);
                std::fs::write(dir.join(format!("{what}-{n}")), "").unwrap();
                if terminal {
                    // The person answered in the agent's own dialog, then says
                    // so (the prefix `a`): no tool result ends a wait by itself.
                    let real_id = self
                        .sessions
                        .iter()
                        .find(|s| s.dir == dir)
                        .map(|s| s.real_id.clone())
                        .ok_or("the approval's session")?;
                    self.pump(SETTLE);
                    self.frontend
                        .send(json!({"op": "approvals_answered", "session_id": real_id}));
                }
            }
            // The agent acts on the decision its hook got by itself.
            "approval_applied" if step["ok"] == true => {
                self.ask(arg.as_str().unwrap_or_default())?;
            }
            other => return Err(format!("{other} is not supported against the real runtime")),
        }
        self.pump(SETTLE);
        Ok(())
    }

    /// The fake agent asks for a tool call that needs permission; its hook
    /// reports it and the runtime's `approval_request` arrives (its rule ids,
    /// labels and scopes are then translated to the fixture's).
    fn open_approval(&mut self, arg: &Value, step: &Map<String, Value>) -> Result<(), String> {
        let session = self.session(arg.as_str().unwrap_or_default())?;
        if !session.chat {
            return Err("approvals need the Claude session".into());
        }
        let dir = session.dir.clone();
        let tool = step["tool"].as_str().ok_or("tool")?;
        let summary = step["summary"].as_str().ok_or("summary")?;
        let rules = step
            .get("always_rules")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let mut suggestions = Vec::new();
        for rule in &rules {
            let label = rule["label"].as_str().ok_or("label")?;
            let (rule_tool, content) = label
                .strip_suffix(')')
                .and_then(|l| l.split_once('('))
                .ok_or(format!("label {label:?} is not Tool(content)"))?;
            suggestions.push(json!({"type": "addRules", "behavior": "allow",
                "rules": [{"toolName": rule_tool, "ruleContent": content}],
                "destination": "localSettings"}));
        }
        let n = self.asks.len() + 1;
        let request = json!({"tool_name": tool, "tool_input": {"command": summary},
                             "permission_suggestions": suggestions, "quiet": self.quiet_asks});
        let temp = dir.join(format!("tmp-ask-{n}"));
        std::fs::write(&temp, request.to_string()).unwrap();
        std::fs::rename(&temp, dir.join(format!("ask-{n}.json"))).unwrap();
        let deadline = Instant::now() + WAIT;
        let known: Vec<String> = self.asks.iter().map(|a| a.approval_id.clone()).collect();
        let at = loop {
            let found = self.queue.iter().position(|m| {
                m["data"]["op"] == "approval_request"
                    && m["data"]["approval_id"]
                        .as_str()
                        .is_some_and(|id| !known.iter().any(|k| k == id))
            });
            if let Some(at) = found {
                break at;
            }
            if Instant::now() > deadline {
                return Err(format!("no approval_request; queued: {:?}", self.queue));
            }
            self.pump(Duration::from_millis(50));
        };
        let real = self.queue[at]["data"].clone();
        let real_rules = real["always_rules"].as_array().cloned().unwrap_or_default();
        if real_rules.len() != rules.len() {
            return Err(format!("rules offered: {real}"));
        }
        let mut rule_ids = Vec::new();
        for (fixture, real) in rules.iter().zip(&real_rules) {
            rule_ids.push(real["rule_id"].as_str().unwrap_or_default().to_string());
            for key in ["rule_id", "label", "scope"] {
                let pair = (
                    fixture[key].as_str().unwrap_or_default().to_string(),
                    real[key].as_str().unwrap_or_default().to_string(),
                );
                if pair.0 != pair.1 && !self.ids.contains(&pair) {
                    self.ids.push(pair);
                }
            }
        }
        replace_strings(&mut self.queue[at], &self.ids, false);
        self.asks.push(Ask {
            n,
            dir,
            approval_id: real["approval_id"].as_str().unwrap_or_default().to_string(),
            suggestions,
            rule_ids,
        });
        Ok(())
    }

    /// Chat content the fixture names, written to the Claude session's
    /// transcript by the fake agent (no hook runs, so the chat status stays
    /// as it is), as Claude Code writes it: a user message is a user entry
    /// (`uuid` = message id, `promptId` = turn id); an assistant message is
    /// an entry with `message.id` = message id and one text block per part
    /// (a later version adds an entry with its new parts).
    fn transcribe(&mut self, fixture: &str, messages: &[Value]) -> Result<(), String> {
        let session = self
            .sessions
            .iter_mut()
            .find(|s| s.fixture_id == fixture)
            .ok_or(format!("unknown session {fixture}"))?;
        if !session.chat {
            return Err("chat content needs the Claude session".into());
        }
        let mut lines = String::new();
        for m in messages {
            let id = m["messageId"].as_str().ok_or("messageId")?;
            let turn = m["turnId"].as_str().ok_or("turnId")?;
            let stamp = rfc3339(m["createdAt"].as_u64().ok_or("createdAt")?);
            let mut texts = Vec::new();
            for part in m["parts"].as_array().ok_or("parts")? {
                if part["kind"] != "text" {
                    return Err(format!("{id}: only text parts can be written"));
                }
                texts.push(part["markdown"].as_str().ok_or("markdown")?.to_string());
            }
            let entry = match m["role"].as_str() {
                Some("user") if m["origin"] == "local" => {
                    json!({"type": "user", "uuid": id, "promptId": turn, "timestamp": stamp,
                           "message": {"role": "user", "content": texts.join("\n")}})
                }
                Some("assistant") => {
                    let written = session.parts.entry(id.to_string()).or_insert(0);
                    if *written >= texts.len() {
                        continue;
                    }
                    let blocks: Vec<Value> = texts[*written..]
                        .iter()
                        .map(|t| json!({"type": "text", "text": t}))
                        .collect();
                    let uuid = format!("{id}.{written}");
                    *written = texts.len();
                    json!({"type": "assistant", "uuid": uuid, "promptId": turn, "timestamp": stamp,
                           "message": {"id": id, "role": "assistant", "content": blocks}})
                }
                _ => return Err(format!("{id}: only local user and assistant messages")),
            };
            lines.push_str(&entry.to_string());
            lines.push('\n');
        }
        session.transcribed += 1;
        let (n, dir) = (session.transcribed, session.dir.clone());
        let temp = dir.join(format!("tmp-transcript-{n}"));
        std::fs::write(&temp, lines).unwrap();
        std::fs::rename(&temp, dir.join(format!("transcript-{n}.jsonl"))).unwrap();
        let deadline = Instant::now() + WAIT;
        let done = format!("transcribed {n}\n");
        while !std::fs::read_to_string(dir.join("events")).is_ok_and(|e| e.contains(&done)) {
            if Instant::now() > deadline {
                return Err(format!("the fake agent never wrote transcript {n}"));
            }
            self.pump(Duration::from_millis(50));
        }
        Ok(())
    }

    /// Waits until the runtime's history holds `messages` (the newest
    /// page of a probe conversation, closed after; nothing of it reaches
    /// the client or the counters): the worker reads the transcript on its
    /// own schedule.
    fn probe(&mut self, fixture: &str, messages: &[Value]) -> Result<(), String> {
        let Some(last) = messages.last() else {
            return Ok(());
        };
        let session = self.session(fixture)?;
        let binding = self.binding(session);
        let deadline = Instant::now() + WAIT;
        loop {
            let conversation = format!("{PROBE}{}", uuid());
            self.probe_page.clear();
            self.probed = None;
            self.send(&json!({"type": "agentChat", "data": {"v": 1, "op": "open",
                "conversationId": conversation, "agentId": fixture, "binding": binding}}));
            while self.probed.is_none() {
                if Instant::now() > deadline {
                    return Err("the probe's page never came".into());
                }
                self.pump(Duration::from_millis(50));
            }
            self.send(&json!({"type": "agentChat", "data": {"v": 1, "op": "close",
                "conversationId": conversation, "agentId": fixture}}));
            let parts = last["parts"].as_array().map_or(0, Vec::len);
            let held = self.probe_page.iter().any(|m| {
                m["messageId"] == last["messageId"]
                    && m["parts"].as_array().is_some_and(|p| p.len() >= parts)
            });
            if held {
                self.pump(SETTLE);
                return Ok(());
            }
            if Instant::now() > deadline {
                return Err(format!("the history never held {}", last["messageId"]));
            }
            self.pump(Duration::from_millis(200));
        }
    }

    /// The next agentChat message (whole, fixture identifiers).
    fn next_chat(&mut self) -> Result<Value, String> {
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(i) = self.queue.iter().position(|m| m["type"] == "agentChat") {
                return Ok(self.queue.remove(i).unwrap());
            }
            if Instant::now() > deadline {
                return Err("the page ended early".into());
            }
            self.pump(Duration::from_millis(50));
        }
    }

    /// r8 `recover` (as the core runner does it): sends `request`, takes
    /// its pages following each `history_end`'s `next` until `end`, checks
    /// each page's sequences and bounds; the messages must be
    /// `message_ids` exactly. r8 §B: a page is built in one step, its
    /// envelopes at consecutive sequences with no live event between them;
    /// a live event before a page's first envelope (a `status`, a live
    /// `message`) is legal, sequenced before that envelope. It is set
    /// aside and queued again once the pages are read, for the scenario to
    /// expect (or `finish` to report); fixtures/schema.md `recover`. Any
    /// other message there, or a live event sequenced after the page's
    /// first envelope, fails.
    fn recover(&mut self, step: &Map<String, Value>) -> Result<(), String> {
        let mut aside = Vec::new();
        let result = self.recover_pages(step, &mut aside);
        for msg in aside.into_iter().rev() {
            self.queue.push_front(msg);
        }
        result
    }

    /// [`Host::recover`], the live events read before a page's first
    /// envelope put in `aside`.
    fn recover_pages(
        &mut self,
        step: &Map<String, Value>,
        aside: &mut Vec<Value>,
    ) -> Result<(), String> {
        let request = step["request"].clone();
        let data = request["data"].clone();
        let want = step["message_ids"].clone();
        let num = |k: &str| step[k].as_u64().ok_or(k.to_string());
        let (min_pages, max_count) = (num("min_pages")?, num("max_count")?);
        let (max_content, max_wire) = (num("max_content_bytes")?, num("max_wire_bytes")?);
        let base = data["page_id"].as_str().unwrap_or("open").to_string();
        self.send(&request);
        let mut generation = data.get("generation").cloned();
        if data["op"] == "open" {
            let opened = self.expect(
                Some("agentChat"),
                json!({"op": "opened"}).as_object().unwrap(),
            )?;
            if opened["sequence"] != 0 {
                return Err(format!("opened at {}", opened["sequence"]));
            }
            generation = opened.get("generation").cloned();
        }
        let mut pages: Vec<Vec<Value>> = Vec::new();
        let mut backwards;
        loop {
            let mut ids = Vec::new();
            let (mut content, mut wire) = (0u64, 0u64);
            let mut sequence: Option<u64> = None;
            // This page's live events read before its first envelope.
            let before = aside.len();
            let end = loop {
                let msg = self.next_chat()?;
                let d = &msg["data"];
                let paged = matches!(d["op"].as_str(), Some("message") if d["history"] == true)
                    || d["op"] == "history_end";
                let live = matches!(d["op"].as_str(), Some("message") if d["history"] != true)
                    || d["op"] == "status";
                if sequence.is_none() && live {
                    aside.push(msg);
                    continue;
                }
                wire += serde_json::to_vec(&msg).map_or(0, |v| v.len()) as u64;
                let seq = d["sequence"].as_u64().ok_or(format!("unsequenced {msg}"))?;
                if sequence.is_some_and(|s| seq != s + 1) {
                    return Err(format!("sequence {seq} after {sequence:?}"));
                }
                if sequence.is_none()
                    && paged
                    && let Some(late) = aside[before..]
                        .iter()
                        .find(|m| m["data"]["sequence"].as_u64().is_none_or(|s| s >= seq))
                {
                    return Err(format!(
                        "a live event read before the page, not sequenced before its first envelope ({seq}): {late}"
                    ));
                }
                sequence = Some(seq);
                match d["op"].as_str() {
                    Some("message") if d["history"] == true => {
                        ids.push(d["messageId"].clone());
                        content += content_bytes(d);
                    }
                    Some("history_end") => break d.clone(),
                    _ => return Err(format!("not part of a page: {msg}")),
                }
            };
            let page = &end["page"];
            if page["count"] != ids.len() {
                return Err(format!(
                    "page.count {} for {} messages",
                    page["count"],
                    ids.len()
                ));
            }
            if ids.len() as u64 > max_count || content > max_content || wire > max_wire {
                return Err(format!(
                    "page {} over its bounds: {} messages, {content} content bytes, {wire} wire bytes",
                    pages.len() + 1,
                    ids.len()
                ));
            }
            backwards = matches!(page["selector"].as_str(), Some("newest" | "before"));
            pages.push(ids);
            if page["end"] == true {
                for (path, expected) in step["end"].as_object().ok_or("end")? {
                    let got = lookup(&end, path);
                    if got.as_ref() != Some(expected) {
                        return Err(format!(
                            "last history_end {path}: expected {expected}, got {got:?}"
                        ));
                    }
                }
                break;
            }
            let next = page["next"].as_str().ok_or("no next before the end")?;
            let mut more = json!({"v": 1, "op": "history",
                "conversationId": data["conversationId"], "agentId": data["agentId"],
                "generation": generation.clone().unwrap_or(Value::Null),
                "page_id": format!("{base}-{}", pages.len() + 1),
                "binding": data["binding"], "next": next});
            if more["generation"].is_null() {
                more.as_object_mut().unwrap().remove("generation");
            }
            self.send(&json!({"type": "agentChat", "data": more}));
        }
        if (pages.len() as u64) < min_pages {
            return Err(format!(
                "{} pages, expected at least {min_pages}",
                pages.len()
            ));
        }
        if backwards {
            pages.reverse();
        }
        let got = Value::from(pages.into_iter().flatten().collect::<Vec<_>>());
        if got != want {
            return Err(format!("recovered {got}, expected {want}"));
        }
        Ok(())
    }

    fn ask(&self, approval_id: &str) -> Result<&Ask, String> {
        self.asks
            .iter()
            .find(|a| a.approval_id == approval_id)
            .ok_or(format!("unknown approval {approval_id}"))
    }

    /// What each hook answered, in order: `(ask, behavior, decision)`.
    fn answers(&self) -> Vec<(&Ask, String, Value)> {
        let mut out = Vec::new();
        let mut lines = Vec::new();
        for s in &self.sessions {
            let events = std::fs::read_to_string(s.dir.join("events")).unwrap_or_default();
            lines.extend(events.lines().map(|l| (s.dir.clone(), l.to_string())));
        }
        for (dir, line) in lines {
            let mut parts = line.splitn(3, ' ');
            if parts.next() != Some("answer") {
                continue;
            }
            let n: usize = parts.next().and_then(|n| n.parse().ok()).unwrap_or(0);
            let behavior = parts.next().unwrap_or_default();
            let behavior = behavior.split(' ').next().unwrap_or_default().to_string();
            let Some(ask) = self.asks.iter().find(|a| a.n == n && a.dir == dir) else {
                continue;
            };
            let raw =
                std::fs::read_to_string(dir.join(format!("answer-{n}.json"))).unwrap_or_default();
            let decision = serde_json::from_str::<Value>(&raw)
                .map(|v| v["hookSpecificOutput"]["decision"].clone())
                .unwrap_or(Value::Null);
            out.push((ask, behavior, decision));
        }
        out
    }

    /// Decisions the hooks got, as the fixture writes them.
    fn approval_decisions(&self) -> Value {
        let mut decisions = Vec::new();
        for (ask, behavior, decision) in self.answers() {
            let mut d = json!({"approval_id": ask.approval_id});
            match behavior.as_str() {
                "allow" => match decision["updatedPermissions"].as_array() {
                    Some(rules) => {
                        let i = ask
                            .suggestions
                            .iter()
                            .position(|s| Some(s) == rules.first());
                        d["decision"] = json!("allow_always");
                        d["rule_id"] = json!(i.map_or("?", |i| ask.rule_ids[i].as_str()));
                    }
                    None => d["decision"] = json!("allow_once"),
                },
                "deny" => {
                    d["decision"] = json!("deny");
                    let message = decision["message"].as_str().unwrap_or_default();
                    if message != DEFAULT_DENY {
                        d["message"] = json!(message);
                    }
                }
                _ => continue,
            }
            decisions.push(d);
        }
        let mut decisions = Value::from(decisions);
        replace_strings(&mut decisions, &self.ids, false);
        decisions
    }

    /// `counter` until it equals `expected` (`SETTLE_COUNTERS` at most): the
    /// processes act asynchronously.
    fn counter_settled(&mut self, key: &str, expected: &Value) -> Result<Value, String> {
        let deadline = Instant::now() + SETTLE_COUNTERS;
        loop {
            let got = self.counter(key)?;
            if &got == expected || Instant::now() > deadline {
                return Ok(got);
            }
            self.pump(Duration::from_millis(100));
        }
    }

    fn counter(&mut self, key: &str) -> Result<Value, String> {
        let used = std::fs::read_to_string(self.sandbox.faults.join("used")).unwrap_or_default();
        let mut dispatches = 0u64;
        let mut paste_bytes = 0usize;
        let (mut local, mut remote) = (0u64, 0u64);
        let mut stops = 0u64;
        let mut resizes = 0u64;
        for s in &self.sessions {
            let input = std::fs::read(s.dir.join("input")).unwrap_or_default();
            let mut terminal = Vec::new();
            let mut rest = &input[..];
            while let Some(start) = find(rest, PASTE_START) {
                terminal.extend_from_slice(&rest[..start]);
                dispatches += 1;
                let after = &rest[start..];
                let end = find(after, PASTE_END).map_or(after.len(), |e| e + PASTE_END.len());
                paste_bytes += end;
                rest = &after[end..];
            }
            terminal.extend_from_slice(rest);
            let mut at = 0;
            for (sid, is_local, bytes) in &self.chunks {
                if *sid == s.real_id && terminal[at..].starts_with(bytes) {
                    at += bytes.len();
                    if *is_local {
                        local += 1;
                    } else {
                        remote += 1;
                    }
                }
            }
            if at != terminal.len() {
                return Err(format!(
                    "{}: the agent got input nobody sent: {:?}",
                    s.fixture_id,
                    String::from_utf8_lossy(&terminal[at..])
                ));
            }
            let events = std::fs::read_to_string(s.dir.join("events")).unwrap_or_default();
            stops += events.matches("worker_alive=True").count() as u64;
            resizes += events.matches("winch").count() as u64;
        }
        let enqueue_faults = used.matches("fail_next_enqueue").count() as u64;
        // A decision handed to the agent counts as a dispatch.
        let answers = self.answers();
        dispatches += answers.iter().filter(|(_, b, _)| b != "none").count() as u64;
        Ok(match key {
            "dispatches" => json!(dispatches),
            "dispatch_attempts" => json!(dispatches + enqueue_faults),
            "approval_decisions" => self.approval_decisions(),
            "approvals_pending" => json!(
                self.approvals_opened
                    .iter()
                    .filter(|id| !self.approvals_closed.contains_key(*id))
                    .count()
            ),
            // Hooks answered "no decision" the host chose (not the
            // terminal's answer, an interrupt, a timeout or a release).
            "approvals_released" => json!(
                answers
                    .iter()
                    .filter(|(ask, b, _)| {
                        b == "none"
                            && !matches!(
                                self.approvals_closed
                                    .get(&ask.approval_id)
                                    .map(String::as_str),
                                Some(
                                    "answered_terminal" | "interrupted" | "timed_out" | "released"
                                )
                            )
                    })
                    .count()
            ),
            "receipts_visible" => json!({self.client.clone(): self.receipts_seen.len()}),
            "attachments" => json!(u64::from(self.channel.is_some())),
            "chat_opens" => json!(self.chat_opens),
            "chat_closes" => json!(self.chat_closes),
            "chat_conversations" => json!(self.conversations.len()),
            "pty_bytes_written" if used.contains("fail_next_partial") => json!("unknown"),
            "pty_bytes_written" => json!(paste_bytes),
            "pty_writes" => json!(local + remote),
            "pty_writes_local" => json!(local),
            "pty_writes_remote" => json!(remote),
            "pty_writes_dropped" => json!(self.dropped_acks),
            "stops" => json!(stops),
            "resizes" => json!(resizes),
            "lease_holder" => {
                let listed = self.frontend.list();
                let held = listed.iter().any(|s| s["remote_controlled"] == true);
                if held {
                    json!(self.client)
                } else {
                    Value::Null
                }
            }
            other => return Err(format!("{other} is not observable on the real runtime")),
        })
    }

    fn step(&mut self, raw: &Value, scenario: &str, index: usize) -> Result<(), String> {
        let mut step = raw.clone();
        substitute(&mut step, &self.vars)?;
        let Value::Object(step) = step else {
            return Err("a step must be an object".into());
        };
        const COMPANIONS: &[&str] = &[
            "json",
            "type",
            "match",
            "capture",
            "for_ms",
            "timers",
            "bytes",
            "attachment_gen",
            "turn_id",
            "tool",
            "summary",
            "always_rules",
            "reason",
            "ok",
            "messages",
            "message",
            "request_id",
            "origin",
            "assistant_messages",
            "text_bytes",
            "escape",
            "message_ids",
            "sequence_from",
            "request",
            "min_pages",
            "max_count",
            "max_content_bytes",
            "max_wire_bytes",
            "end",
        ];
        let actions: Vec<&String> = step
            .keys()
            .filter(|k| !COMPANIONS.contains(&k.as_str()))
            .collect();
        let [action] = actions.as_slice() else {
            return Err(format!("expected one action, found {actions:?}"));
        };
        let action = action.as_str();
        let arg = &step[action];
        let client_ok = |v: &Value| -> Result<(), String> {
            if v.as_str() == Some(self.client.as_str()) {
                Ok(())
            } else {
                Err(format!("unknown client {v}"))
            }
        };
        match action {
            "send" => {
                client_ok(arg)?;
                let held = self.input_for_the_hold(&step["json"]);
                self.send(&step["json"]);
                self.pump(Duration::from_millis(50));
                if let Some(before) = held {
                    self.until_at_hold(before);
                }
            }
            "expect" | "expect_all" => {
                let (ty, matches) = if action == "expect" {
                    client_ok(arg)?;
                    (
                        step.get("type").and_then(Value::as_str),
                        step.get("match").cloned().unwrap_or(json!({})),
                    )
                } else {
                    (None, arg.clone())
                };
                let matches = matches
                    .as_object()
                    .ok_or("match must be an object")?
                    .clone();
                let ty = ty.map(str::to_string);
                let data = self.expect(ty.as_deref(), &matches)?;
                if let Some(capture) = step.get("capture").and_then(Value::as_object) {
                    for (name, path) in capture {
                        let path = path.as_str().ok_or("capture path")?;
                        let v = lookup(&data, path).ok_or(format!("capture {path}: missing"))?;
                        self.vars.insert(name.clone(), v);
                    }
                }
            }
            "expect_none" => {
                client_ok(arg)?;
                self.advance(step["for_ms"].as_u64().ok_or("for_ms")?);
                self.pump(SETTLE);
                if let Some(m) = self.queue.front() {
                    return Err(format!("{} received {m}", self.client));
                }
            }
            "advance_ms" => {
                self.advance(arg.as_u64().ok_or("advance_ms")?);
                self.pump(SETTLE);
            }
            "hold" => {
                let to = arg.get("to").ok_or("hold.to")?;
                client_ok(to)?;
                let op = arg["op"].as_str().ok_or("hold.op")?;
                self.holds.push(op.into());
            }
            "deliver" => {
                if self.held.is_empty() {
                    return Err("nothing held".into());
                }
                let held = std::mem::take(&mut self.held);
                self.queue.extend(held);
            }
            "expect_live" => {
                client_ok(arg)?;
                let ids = step["message_ids"].as_array().ok_or("message_ids")?;
                let from = step["sequence_from"].as_u64().ok_or("sequence_from")?;
                for (k, id) in ids.iter().enumerate() {
                    let data = self.expect(
                        Some("agentChat"),
                        json!({"op": "message"}).as_object().unwrap(),
                    )?;
                    if data.get("history").is_some() {
                        return Err(format!("{id}: a history message, expected a live one"));
                    }
                    if &data["messageId"] != id || data["sequence"] != from + k as u64 {
                        return Err(format!(
                            "expected live {id} at {}, got {} at {}",
                            from + k as u64,
                            data["messageId"],
                            data["sequence"]
                        ));
                    }
                }
            }
            "recover" => {
                client_ok(arg)?;
                self.recover(&step)?;
            }
            "assert" => {
                self.pump(SETTLE);
                for (key, expected) in arg.as_object().ok_or("assert must be an object")? {
                    if key == "pushes"
                        && matches!(
                            scenario,
                            "approval-pending-is-sent-again-after-list"
                                | "r8-approval-opens-without-a-lease-holder"
                                | "r8-approval-stays-pending-when-the-lease-ends"
                                | "r8-approval-late-answer-after-push-resolved-is-stale-target"
                        )
                    {
                        eprintln!(
                            "NOT EXPRESSIBLE  {scenario} step {index} pushes: no clear push over r9"
                        );
                        continue;
                    }
                    let got = self.counter_settled(key, expected)?;
                    if &got != expected {
                        let all: Vec<String> = [
                            "pty_writes_local",
                            "pty_writes_remote",
                            "pty_writes_dropped",
                            "dispatch_attempts",
                            "dispatches",
                        ]
                        .iter()
                        .map(|k| format!("{k}={}", self.counter(k).unwrap_or_default()))
                        .collect();
                        return Err(format!(
                            "{key}: expected {expected}, got {got} ({})",
                            all.join(", ")
                        ));
                    }
                }
            }
            _ => self.event(action, arg, &step)?,
        }
        Ok(())
    }

    fn finish(&mut self) -> Result<(), String> {
        self.pump(SETTLE);
        if let Some(error) = &self.registry_error {
            return Err(error.clone());
        }
        if let Some(m) = self.held.first() {
            return Err(format!("held message never delivered: {m}"));
        }
        if let Some(m) = self.queue.front() {
            return Err(format!(
                "{} has {} unexpected message(s), first: {m}",
                self.client,
                self.queue.len()
            ));
        }
        Ok(())
    }
}

/// Conversations the harness opens to look at the history (`probe`).
const PROBE: &str = "probe-";

/// Content bytes of a chat message as the fixtures count them.
fn content_bytes(message: &Value) -> u64 {
    let len = |v: &Value| v.as_str().map_or(0, str::len) as u64;
    message["parts"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| match p["kind"].as_str() {
            Some("text") => len(&p["markdown"]),
            Some("tool") => len(&p["name"]) + len(&p["summary"]),
            Some("approval") => len(&p["tool"]) + len(&p["summary"]),
            _ => 0,
        })
        .sum()
}

/// Unix milliseconds as an RFC 3339 UTC timestamp (transcript `timestamp`).
fn rfc3339(ms: u64) -> String {
    let (secs, millis) = (ms / 1000, ms % 1000);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn run(scenario: &Value) -> Result<(), String> {
    let name = scenario["name"].as_str().unwrap();
    let astation = FakeAstation::start();
    let mut host = Host::start(scenario, &astation)?;
    let result = (|| {
        for (i, step) in scenario["steps"].as_array().unwrap().iter().enumerate() {
            host.step(step, name, i)
                .map_err(|e| format!("step {i} {step}: {e}"))?;
        }
        host.finish()
    })();
    result.map_err(|e| {
        let agents: String = host
            .sessions
            .iter()
            .map(|s| {
                let events = std::fs::read_to_string(s.dir.join("events")).unwrap_or_default();
                format!("--- agent {} events ---\n{events}", s.fixture_id)
            })
            .collect();
        format!("{e}\n--- runtime log ---\n{}{agents}", host.sandbox.logs())
    })
}

fn scenarios() -> Vec<Value> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("designs/protocol/fixtures");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .filter(|p| p.file_name().is_some_and(|n| n != "digest-vectors.json"))
        .collect();
    files.sort();
    files
        .iter()
        .map(|p| serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap())
        .filter(|v: &Value| v.get("side").is_none_or(|s| s == "host"))
        // The r9 ones run in `r9_fixtures_run_against_the_real_runtime`.
        .filter(|v: &Value| !revision::is_r9_fixture(v["name"].as_str().unwrap()))
        .collect()
}

/// Every `r9-*` fixture file, sorted by name.
fn r9_files() -> Vec<Value> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("designs/protocol/fixtures");
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension().is_some_and(|e| e == "json")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("r9-"))
        })
        .collect();
    files.sort();
    files
        .iter()
        .map(|p| serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap())
        .collect()
}

/// Every `r9-*` fixture: each host scenario against the real runtime
/// (`r9_runner`), each other file with the reason it has no host side.
/// Prints the tally (run, passed, not expressible with reasons, and the
/// items of run scenarios that can't be expressed); `ATEM_FIXTURE=<name>`
/// (or a comma-separated list) runs those only. Run with `-- --nocapture` for the tally.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug-only fixture hooks (src/runtime/test_hooks.rs)"
)]
fn r9_fixtures_run_against_the_real_runtime() {
    let files = r9_files();
    // 96 with the six `r9-control-ack-*` (host-work-v1 §11.4),
    // `r9-vectors-delegated-wire` (session-v1 R9.14's shapes),
    // `r9-vectors-host-envelope` (host-work-v1 §11.5) and
    // `r9-vectors-station-calls` (§11.4's six Station calls and three
    // refusals, byte for byte); 102 with the six `r9-delegated-*` host
    // scenarios (R9.14 items 1-7); 103 with `r9-vectors-mailbox-calls`
    // (§11.5's mailbox calls and the reference mailbox's scenarios); 104 with
    // `r9-vectors-required-verifier` (the shared signing-version classifier);
    // 105 with `r9-vectors-verifier-report` (a member's signed verifier
    // report, R9.2); 106 with `r9-control-ack-replacement-feed` (a
    // Station's replacement feed, Astation #114); 107 with
    // `r9-vectors-signer-report` (a native manager's signed report of its
    // signing journal, Astation #114 item 4); 108 with
    // `r9-vectors-station-binding` (a native manager's Station binding
    // proof, delegated host-work III.5 (b)); 109 with
    // `r9-control-ack-late-start` (a revocation's start unknown at intake
    // and lowered by a learned original time, host-work-v1 §11.4); 110 with
    // `r9-vectors-resigned-copy` (a current manager's re-signed copy of a
    // former manager's stop, Astation #114); 111 with
    // `r9-vectors-native-envelope` (a native member's sealed object for a
    // host's native mailbox, designs/offline-tasks.md §1); 112 with
    // `r9-vectors-held-tail` (a pairing's list held behind a pending
    // recovery, #234 item 2); 104 without the eight `r9-host-policy-*`
    // (the host policy, session-v1 §R9.8a, is removed); 102 without the two
    // chain conflicts over a host sender entry (the device list has none,
    // designs/projects.md §1).
    assert_eq!(files.len(), 102, "the r9 fixture files");
    let only = std::env::var("ATEM_FIXTURE").ok();
    let mut not_expressible = Vec::new();
    let mut runnable = Vec::new();
    for f in &files {
        let name = f["name"].as_str().unwrap().to_string();
        if only
            .as_deref()
            .is_some_and(|o| !o.split(',').any(|o| o == name))
        {
            continue;
        }
        match r9_runner::not_expressible(f) {
            Some(why) => not_expressible.push((name, why)),
            None => runnable.push(f.clone()),
        }
    }
    // A few runtimes at a time: each runs workers and fake agents.
    let parallel: usize = std::env::var("ATEM_R9_PARALLEL")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(6);
    let mut results = Vec::new();
    for chunk in runnable.chunks(parallel) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|s| {
                    let name = s["name"].as_str().unwrap().to_string();
                    (name, scope.spawn(|| r9_runner::run(s)))
                })
                .collect();
            for (name, h) in handles {
                let result = h.join().unwrap_or_else(|_| Err("panicked".into()));
                results.push((name, result));
            }
        });
    }
    let mut failed = Vec::new();
    let (mut passed, mut checked, mut items) = (0, 0, 0);
    for (name, result) in &results {
        match result {
            Ok(outcome) => {
                passed += 1;
                checked += outcome.checked;
                items += outcome.pending.len();
                eprintln!(
                    "PASS     {name}: {} checked, {} not expressible",
                    outcome.checked,
                    outcome.pending.len()
                );
                for (what, why) in &outcome.pending {
                    eprintln!("           not expressible: {what}: {why}");
                }
            }
            Err(e) => {
                eprintln!("FAIL     {name}");
                failed.push(format!("{name}: {e}"));
            }
        }
    }
    for (name, why) in &not_expressible {
        eprintln!("NOT RUN  {name}: {why}");
    }
    eprintln!(
        "r9 fixtures: {} files; {} run against the real runtime, {passed} passed ({checked} items checked, {items} items not expressible); {} not expressible (no host side)",
        results.len() + not_expressible.len(),
        results.len(),
        not_expressible.len()
    );
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

/// Why a scenario waits for host work (an `r8-*` one whose work isn't
/// implemented).
fn waiting(scenario: &Value) -> Option<String> {
    let name = scenario["name"].as_str().unwrap();
    if name.starts_with("r8-") {
        revision::r8_fixture_runnable(name).err()
    } else {
        None
    }
}

/// The host scenarios that can't be honoured against real processes (the
/// reason is printed); every other scenario runs.
const NOT_RUN: &[&str] = &[
    "r8-hello-without-revision-8-is-refused-before-any-attachment",
    "second-hello-replaces-the-attachment",
    "approval-needs-control-and-the-lease",
    "approval-rule-revoke-needs-control-not-the-lease",
    "closed-session-refuses-work-before-the-lease-check",
    "receipt-query-is-scoped-to-the-exact-target",
    "removed-ops-have-no-effect",
    "takeover-moves-control-and-the-old-holder-becomes-a-viewer",
    // r8 scenarios with two or three attachments (core harness only).
    "r8-approval-answer-by-a-non-holder-leaves-the-lease",
    "r8-approval-answer-keeps-the-holders-deadline",
    "r8-approval-answer-to-a-closed-request-is-stale-target",
    "r8-approval-answer-with-acquire-is-refused",
    "r8-approval-answers-crossing-first-wins",
    "r8-approval-survives-takeover",
    "r8-clean-close-runs-queued-work-once-its-principal-is-confirmed",
    "r8-control-fence-holds-when-a-rejection-write-fails",
    "r8-crash-after-durable-acceptance-grants-no-lease",
    "r8-crash-rejects-queued-work-whose-history-is-unknown",
    "r8-delayed-send-reply-does-not-regrant-lost-control",
    "r8-disconnect-right-after-acceptance",
    "r8-double-write-failure-takeover-never-runs",
    "r8-duplicate-send-never-reacquires-or-replays",
    "r8-expired-lease-is-checked-at-admission",
    "r8-failed-fence-write-rejects-queued-work-at-once",
    "r8-failed-fence-write-then-control-restored-never-runs",
    "r8-failed-persistence-changes-no-lease",
    "r8-local-input-wins-over-a-send",
    "r8-ownership-is-checked-at-admission-not-as-displayed",
    "r8-process-replaced-before-dispatch",
    "r8-recovered-work-needs-its-principal-confirmed",
    "r8-revoked-control-fences-work-across-reconnect-and-restart",
    "r8-revoked-control-refuses-the-send-and-its-queued-prompt",
    "r8-send-acquire-wire-rules",
    "r8-send-acquires-an-unowned-session",
    "r8-send-refused-while-another-holds-then-takeover",
    "r8-send-under-the-own-lease-checks-the-epoch",
    "r8-stale-takeover-confirmation-is-refused",
    "r8-two-simultaneous-sends-acquire-once",
    // r8 history scenarios the fake Claude's transcript can't express (each
    // reason is printed: eviction, a backlog fault, a remote turn's status
    // events).
    "r8-backlog-hole-is-reported-not-reopened",
    "r8-receipt-result-bounds-reply-message-ids",
    "r8-stale-or-foreign-next-token-is-stale-target",
    "r8-truncated-history-reopens-once-then-stays-live",
];

/// Scenarios the real runtime fails, each with the failure it must still
/// show (a fix makes the test fail until the entry is removed). None today.
const KNOWN_DEVIATIONS: &[(&str, &str)] = &[];

fn run_named(scenarios: &[Value], only: Option<&str>) -> Vec<(String, Result<(), String>)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> = scenarios
            .iter()
            .filter(|s| only.is_none_or(|o| s["name"] == o))
            .map(|s| {
                let name = s["name"].as_str().unwrap().to_string();
                let handle = scope.spawn(move || match waiting(s) {
                    Some(why) => Err(format!("not run: {why}")),
                    None => match unsupported(s) {
                        Some(why) => Err(format!("not run: {why}")),
                        None => run(s),
                    },
                });
                (name, handle)
            })
            .collect();
        handles
            .into_iter()
            .map(|(name, h)| (name, h.join().unwrap_or_else(|_| Err("panicked".into()))))
            .collect()
    })
}

#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the fixture clock and PTY faults of a debug build (src/runtime/test_hooks.rs)"
)]
fn shared_host_fixtures_run_against_the_real_runtime() {
    let scenarios = scenarios();
    assert!(scenarios.len() >= 13, "host fixtures missing");
    let only = std::env::var("ATEM_FIXTURE").ok();
    let results = run_named(&scenarios, only.as_deref());
    let draft: Vec<&str> = scenarios
        .iter()
        .filter(|s| waiting(s).is_some())
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    let mut failed = Vec::new();
    for (name, result) in &results {
        let known = KNOWN_DEVIATIONS.iter().find(|(n, _)| n == name);
        let not_run = NOT_RUN.contains(&name.as_str()) || draft.contains(&name.as_str());
        match (result, known) {
            (Err(e), _) if e.starts_with("not run:") && not_run => {
                eprintln!("NOT RUN  {name} ({})", &e["not run: ".len()..])
            }
            (Err(e), Some((_, failure))) if e.contains(failure) => {
                eprintln!("KNOWN    {name} ({failure})")
            }
            (Ok(()), None) if !not_run => eprintln!("PASS     {name}"),
            (Ok(()), _) => {
                eprintln!("FAIL     {name}");
                failed.push(format!(
                    "{name}: passes now; take it off NOT_RUN/KNOWN_DEVIATIONS"
                ));
            }
            (Err(e), _) => {
                eprintln!("FAIL     {name}");
                failed.push(format!("{name}: {e}"));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n\n"));
}

/// The harness fails a scenario whose expectation or counter is changed, so
/// a pass means the runtime produced what the fixture says.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the fixture clock and PTY faults of a debug build (src/runtime/test_hooks.rs)"
)]
fn a_changed_expectation_fails_against_the_real_runtime() {
    let scenarios = scenarios();
    let named = |name: &str| {
        scenarios
            .iter()
            .find(|s| s["name"] == name)
            .unwrap()
            .clone()
    };
    let mut lease = named("lease-expires-without-renewal");
    let step = lease["steps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["match"]["reason"] == "expired")
        .unwrap();
    step["match"]["lease_epoch"] = json!(3);
    let mut dispatch = named("dispatch-failure-before-any-effect-is-rejected");
    let last = dispatch["steps"]
        .as_array_mut()
        .unwrap()
        .last_mut()
        .unwrap();
    last["assert"]["dispatch_attempts"] = json!(2);
    // The decision the real hook got is checked, message included.
    let mut deny = named("approval-deny-carries-the-message-to-the-agent");
    let step = deny["steps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["assert"].get("approval_decisions").is_some())
        .unwrap();
    step["assert"]["approval_decisions"][0]["message"] = json!("something else");
    // History written through the fake Claude's transcript: a page and a
    // recovery are checked against what the runtime sent.
    let mut before = named("r8-open-with-before-is-refused");
    let step = before["steps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s["match"]["op"] == "history_end")
        .unwrap();
    step["match"]["page.count"] = json!(5);
    let mut long = named("r8-long-turn-is-recovered-in-bounded-pages");
    let step = long["steps"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|s| s.get("recover").is_some())
        .unwrap();
    step["message_ids"].as_array_mut().unwrap().pop();
    let results = run_named(&[lease, dispatch, deny, before, long], None);
    for (name, result) in results {
        let error = result.expect_err(&name);
        assert!(error.contains("expected"), "{name}: {error}");
    }
}

/// `scenario` with client `from` folded into client `into`: one attachment
/// plays both (their sends and expectations, with `from`'s attachment
/// generation replaced by `into`'s), minus what only a second attachment
/// would hear (`lease_changed` for `from`).
fn one_attachment(scenario: &Value, into: &str, from: &str) -> Value {
    let mut s = scenario.clone();
    let clients = s["setup"]["clients"].as_array().unwrap().clone();
    let gen_of = |name: &str| {
        clients.iter().find(|c| c["name"] == name).unwrap()["attachment_gen"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (keep, drop) = (gen_of(into), gen_of(from));
    s["setup"]["clients"] = json!(
        clients
            .into_iter()
            .filter(|c| c["name"] == into)
            .collect::<Vec<_>>()
    );
    let steps: Vec<Value> = s["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|step| !(step["expect"] == from && step["match"]["op"] == "lease_changed"))
        .map(|step| {
            let text = step
                .to_string()
                .replace(&drop, &keep)
                .replace(
                    &format!("\"send\":\"{from}\""),
                    &format!("\"send\":\"{into}\""),
                )
                .replace(
                    &format!("\"expect\":\"{from}\""),
                    &format!("\"expect\":\"{into}\""),
                );
            serde_json::from_str(&text).unwrap()
        })
        .collect();
    s["steps"] = json!(steps);
    s
}

/// removed-ops-have-no-effect needs two clients; one attachment can still
/// express it: the lease holder itself sends every removed op, with and
/// without the lease, and local input still works.
#[test]
fn removed_ops_have_no_effect_on_one_attachment() {
    let scenario = scenarios()
        .into_iter()
        .find(|s| s["name"] == "removed-ops-have-no-effect")
        .unwrap();
    let single = one_attachment(&scenario, "up", "other");
    if let Err(e) = run(&single) {
        panic!("{e}");
    }
}

/// The r9 runner fails a scenario whose expectation is changed (a welcome's
/// head, a receipt's detail, the lease holder, a recovery's state, a relay
/// message, a file the runtime wrote, `expect_none`), so a pass means the
/// real runtime produced what the fixture says.
#[test]
#[cfg_attr(
    not(debug_assertions),
    ignore = "needs the debug-only fixture hooks (src/runtime/test_hooks.rs)"
)]
fn r9_changed_expectations_fail_against_the_real_runtime() {
    let files = r9_files();
    let named = |name: &str| files.iter().find(|s| s["name"] == name).unwrap().clone();
    let step_with = |s: &mut Value, pick: &dyn Fn(&Value) -> bool| -> usize {
        let i = s["steps"]
            .as_array()
            .unwrap()
            .iter()
            .position(pick)
            .unwrap();
        s["mutated_step"] = json!(i);
        i
    };
    let mut cases = Vec::new();
    let mut s = named("r9-multi-device-mac-and-phone-online");
    let i = step_with(&mut s, &|st| st["match"]["op"] == "welcome");
    s["steps"][i]["match"]["head.hash"] = json!("${hash:E5}");
    cases.push(s);
    let mut s = named("r9-chain-membership-write-fault-fences-in-memory-and-halts");
    let i = step_with(&mut s, &|st| st["assert"].get("receipts").is_some());
    let rid = "bbbbbbbb-0000-4000-8000-000000000001";
    s["steps"][i]["assert"]["receipts"][rid]["detail"] = json!("something else");
    cases.push(s);
    let mut s = named("r9-multi-device-takeover");
    let i = step_with(&mut s, &|st| st["assert"].get("lease_holder").is_some());
    s["steps"][i]["assert"]["lease_holder"] = json!("mac");
    cases.push(s);
    let mut s = named("r9-recovery-pending-then-in-effect-after-24h");
    let i = step_with(&mut s, &|st| st["assert"]["pending"]["R7"] == "active");
    s["steps"][i]["assert"]["pending"]["R7"] = json!("pending");
    cases.push(s);
    let mut s = named("r9-approval-seen");
    let i = step_with(&mut s, &|st| st["expect_relay"]["hints.#"] == 2);
    s["steps"][i]["expect_relay"]["hints.#"] = json!(3);
    cases.push(s);
    let mut s = named("r9-chain-conflict-by-a-current-manager-freezes");
    let i = step_with(&mut s, &|st| st["assert"].get("frozen_genesis").is_some());
    s["steps"][i]["assert"]["frozen_genesis"] = json!(["${hash:E2}"]);
    cases.push(s);
    // The service gets the approval card it must not get.
    let mut s = named("r9-service-scope-and-expiry");
    let i = step_with(&mut s, &|st| st.get("expect_none").is_some());
    s["steps"][i] = json!({"expect": "svc", "match": {"op": "approval_request"}});
    cases.push(s);
    std::thread::scope(|scope| {
        let handles: Vec<_> = cases
            .iter()
            .map(|s| {
                (
                    s["name"].as_str().unwrap(),
                    scope.spawn(|| r9_runner::run(s)),
                )
            })
            .collect();
        for (name, h) in handles {
            let result = h.join().unwrap_or_else(|_| Err("panicked".into()));
            let error = result.expect_err(name);
            let i = cases.iter().find(|c| c["name"] == name).unwrap()["mutated_step"].clone();
            // The mutated step itself fails (not a flaky or unrelated one).
            assert!(error.starts_with(&format!("step {i} ")), "{name}: {error}");
        }
    });
}
