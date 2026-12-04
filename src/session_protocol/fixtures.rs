//! Data-driven runner for the shared atem-session v1 fixtures
//! (`designs/protocol/fixtures/*.json`, format in `fixtures/schema.md`).
//!
//! Every scenario file in the directory is read at test time, so a new fixture
//! needs no Rust change. Wire messages in both directions go through the strict
//! `wire::decode`. `side:"client"` scenarios run against `LeaseClient` and
//! `RegistryClient` with the fixture playing the host; host scenarios run
//! against a `HostUnderTest` (`SessionHost` inside `fake_runtime::FakeRuntime`)
//! with the fixture playing the clients. `run_all` without a host reports host
//! scenarios as skipped, by name; the fixture test runs them all and asserts
//! that nothing was skipped.
//!
//! The harness attaches each host scenario's clients as the runtime attaches
//! an admitted r9 channel (`connect`, then `welcome_r9`): the session host
//! admits no r8 `hello` (session-v1 "No r8 admission"), so the scenarios of
//! that admission itself are reported as not run (`ADMISSION_NOT_RUN`), with
//! the reasons the real-runtime runner gives (tests/runtime_fixtures_binary.rs).
//!
//! Unknown actions, unknown assertion keys and unknown `setup` fields fail the
//! scenario instead of being ignored.

use super::client::{AdmissionClient, ChatClient, LeaseClient, LeaseRequest, RegistryClient};
use super::revision::{self, CHAT_COVERAGE, CHAT_LOOKUP};
use super::wire::{
    self, AlwaysRule, ApprovalCloseReason, ClientKind, DecodeError, Envelope, Op, Permission,
};
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};

// ── Scenario model ────────────────────────────────────────────────────────

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostSetup {
    pub account_id: String,
    pub atem_device_id: String,
    pub host_trust_gen: u64,
    pub runtime_gen: String,
    pub runtime_epoch: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSetup {
    pub session_id: String,
    pub process_gen: String,
    #[serde(default)]
    pub chat: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientSetup {
    pub name: String,
    pub attachment_gen: String,
    pub permissions: Vec<Permission>,
    pub client_kind: ClientKind,
    #[serde(default)]
    pub holds_lease_epoch: Option<u64>,
    /// `false`: the harness connects the client and never welcomes it
    /// (nothing it sends is a request; no `hello` welcomes it).
    #[serde(default)]
    pub welcome: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    pub host: HostSetup,
    #[serde(default)]
    pub sessions: Vec<SessionSetup>,
    pub clients: Vec<ClientSetup>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    #[default]
    Host,
    Client,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    pub name: String,
    #[serde(default)]
    pub side: Side,
    /// The contract revision a scenario is written for (`"r8"`). An `r8-*`
    /// scenario runs once the host work it needs is implemented
    /// (`revision::r8_fixture_runnable`), else it is reported as not run.
    #[serde(default)]
    pub requires: Option<String>,
    pub setup: Setup,
    pub steps: Vec<Value>,
    /// Documentation for readers; not interpreted.
    #[serde(default)]
    #[allow(dead_code)]
    pub note: Option<String>,
}

/// An attempt of host-work (session-v1 R9.14) as the r9 fixtures name it:
/// its session, request id and task, the task's sender and the prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostWorkAttempt {
    pub session_id: String,
    pub request_id: String,
    pub task_id: String,
    pub sender: String,
    pub text: String,
}

/// Transport, failure and durability events a host scenario injects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostEvent {
    Disconnect {
        client: String,
    },
    Resume {
        client: String,
        attachment_gen: String,
    },
    Reconnect {
        client: String,
        attachment_gen: String,
    },
    LocalInput {
        session_id: String,
        bytes: Vec<u8>,
    },
    CrashWorker {
        session_id: String,
    },
    /// r8: an orderly stop and start (the clean close is written when the
    /// journal is healthy).
    RestartRuntime {
        runtime_gen: String,
        runtime_epoch: u64,
    },
    /// r8: the runtime is killed (no clean close) and restarts.
    CrashRuntime {
        runtime_gen: String,
        runtime_epoch: u64,
    },
    /// r8: the next `accepted` record becomes durable, then the runtime
    /// crashes before acting on it and restarts with these values.
    CrashAfterAccepted {
        runtime_gen: String,
        runtime_epoch: u64,
    },
    /// The `n`-th next journal append fails and the journal halts; with
    /// `undo_fails` its record stays on disk (`fail_next_fsync` is `n` 1).
    FailFsyncOf {
        n: u64,
        undo_fails: bool,
    },
    /// r8 §H: the client's principal re-authenticates with these
    /// permissions on a new attachment.
    SetPermissions {
        client: String,
        permissions: Vec<Permission>,
        attachment_gen: String,
    },
    /// r8: the agent process is replaced with a new `process_gen`.
    ReplaceProcess {
        session_id: String,
        process_gen: String,
    },
    ChangeTrustGen(u64),
    FailNextPtyEnqueue,
    FailNextPtyWriteAfterPartial,
    /// The runtime closes the session (it no longer accepts work).
    CloseSession {
        session_id: String,
    },
    /// The provider reports the end of the session's executing prompt turn
    /// (`interrupted`: it ended interrupted; r9's `outcome: "interrupted"`,
    /// which r8 fixtures don't have).
    TurnComplete {
        session_id: String,
        turn_id: String,
        interrupted: bool,
    },
    /// r9, session-v1 R9.14: host-work submits an attempt's prompt on its
    /// internal attachment, acquiring the lease (`host_work_submit`).
    HostWorkSubmit(HostWorkAttempt),
    /// r9: host-work's start check answers go or withdraw from now on
    /// (`host_work_verdict`; go at each runtime start).
    HostWorkVerdict {
        go: bool,
    },
    /// r9: host-work withdraws an attempt (`host_work_withdraw`).
    HostWorkWithdraw(HostWorkAttempt),
    /// r9: the interrupt with host authority, with the chat's half of the
    /// turn check, or its revoke-only call (`host_work_interrupt`).
    HostWorkInterrupt {
        session_id: String,
        request_id: String,
        revoke_only: bool,
    },
    /// r9: the adopted worker's chat arrives after a restart
    /// (`adopted_chat`), as its `chat_snapshot` shows the turns.
    AdoptedChat {
        session_id: String,
        chat: bool,
        current_turn: Option<String>,
        last_completed: Option<String>,
        /// How `last_completed` ended (`true`: interrupted), when known.
        interrupted: Option<bool>,
    },
    /// Remote PTY writes queue at the writer until `FlushPtyWrites`.
    HoldPtyWrites,
    /// The writer writes the queued chunks now (each checked at the write
    /// boundary).
    FlushPtyWrites,
    /// The agent asks a permission prompt the runtime offers for remote
    /// answers (r7); refused silently when the host won't open it.
    OpenApproval {
        session_id: String,
        tool: String,
        summary: String,
        always_rules: Vec<AlwaysRule>,
        /// r8: the card's `turnId`.
        turn_id: Option<String>,
    },
    /// The runtime saw the approval end without the remote answer.
    CloseApproval {
        approval_id: String,
        reason: ApprovalCloseReason,
    },
    /// The agent's report on a handed-over answer.
    ApprovalApplied {
        approval_id: String,
        ok: bool,
    },
    /// The runtime reports the session's active Atem session rules (r7.2).
    ApprovalRules {
        session_id: String,
        rules: Vec<AlwaysRule>,
    },
    /// r8: the session's retained chat history (chat-v1 message bodies,
    /// oldest first).
    ChatHistory {
        session_id: String,
        messages: Vec<Value>,
    },
    /// r8: the agent produced a message (new, or a whole replacement).
    ChatMessage {
        session_id: String,
        message: Value,
    },
    /// r8: retention evicted the oldest `count` messages.
    ChatEvict {
        session_id: String,
        count: usize,
    },
    /// r8: one turn arrives live (`fixtures/schema.md`, `chat_turn`).
    ChatTurn {
        session_id: String,
        turn_id: String,
        request_id: Option<String>,
        origin: String,
        assistant_messages: usize,
        text_bytes: usize,
        /// `escape: "control"`: the text is U+0001.
        control: bool,
    },
    /// r8: the worker's backlog dropped `dropped`, then delivered
    /// `delivered_after` with a gap; a reload finds only `recoverable`.
    WorkerGap {
        session_id: String,
        dropped: Vec<String>,
        recoverable: Vec<String>,
        delivered_after: Vec<Value>,
    },
}

/// The host authority under test (`fake_runtime::FakeRuntime`).
pub trait HostUnderTest {
    /// A client's message arrives at `now_ms` (monotonic). It already went
    /// through the strict decoder; a decode failure is passed on so the host
    /// can answer it.
    fn receive(&mut self, client: &str, msg: Result<Envelope, DecodeError>, now_ms: u64);
    /// The clock moved to `now_ms`; timers due by then fire.
    fn advance(&mut self, now_ms: u64);
    fn event(&mut self, event: &HostEvent, now_ms: u64) -> Result<(), String>;
    /// Host→client messages produced since the last call, in send order.
    fn drain_outgoing(&mut self) -> Vec<(String, Envelope)>;
    /// The value of an `assert` key (`dispatch_attempts`, `pty_writes`,
    /// `lease_holder` (client name or null), `receipts_visible` (object by
    /// client), …); an unknown key is an `Err`.
    fn counter(&self, key: &str) -> Result<Value, String>;
}

pub type HostFactory<'a> = &'a dyn Fn(&Setup) -> Result<Box<dyn HostUnderTest>, String>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    Skipped,
    /// Not run by this runner (the reason names where it runs).
    NotRun(String),
}

#[derive(Debug, Default)]
pub struct Report {
    pub passed: Vec<String>,
    pub skipped: Vec<String>,
    /// (name, reason)
    pub not_run: Vec<(String, String)>,
    pub failed: Vec<(String, String)>,
}

/// The host scenarios of r8's link admission (a `hello` welcomed, refused or
/// replacing an attachment), which the session host no longer has
/// (session-v1 "No r8 admission"): reported as not run, with the reasons
/// the real-runtime runner gives (tests/runtime_fixtures_binary.rs).
pub const ADMISSION_NOT_RUN: &[(&str, &str)] = &[
    (
        "r8-hello-without-revision-8-is-refused-before-any-attachment",
        "r8 link admission; r9 revision is checked in r9-hello-needs-revision-9-inside-the-channel",
    ),
    (
        "second-hello-replaces-the-attachment",
        "r8 replaces an attachment with a second hello; r9 opens a new channel",
    ),
];

pub fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("designs/protocol/fixtures")
}

/// Every scenario file in `dir` (all `*.json` except the digest vectors),
/// sorted by name.
pub fn scenario_paths(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .expect("read fixtures dir")
        .map(|e| e.expect("fixtures dir entry").path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .filter(|p| p.file_name().is_some_and(|n| n != "digest-vectors.json"))
        .collect();
    files.sort();
    files
}

/// Runs every scenario in `dir`; host scenarios are skipped when `host` is
/// `None`.
pub fn run_all(dir: &Path, host: Option<HostFactory>) -> Report {
    let mut report = Report::default();
    for path in scenario_paths(dir) {
        let file = path.file_name().unwrap().to_string_lossy().into_owned();
        let parsed = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|b| serde_json::from_slice::<Value>(&b).map_err(|e| e.to_string()));
        let (name, result) = match parsed {
            Ok(v) => {
                let name = v["name"].as_str().unwrap_or(&file).to_string();
                let stem = file.trim_end_matches(".json");
                let result = if name != stem {
                    Err(format!("scenario name {name:?} differs from its file name"))
                } else {
                    run_scenario(&v, host)
                };
                (name, result)
            }
            Err(e) => (file, Err(e)),
        };
        match result {
            Ok(Outcome::Passed) => report.passed.push(name),
            Ok(Outcome::Skipped) => report.skipped.push(name),
            Ok(Outcome::NotRun(why)) => report.not_run.push((name, why)),
            Err(e) => report.failed.push((name, e)),
        }
    }
    report
}

/// Runs one scenario (the parsed JSON of a fixture file).
pub fn run_scenario(file: &Value, host: Option<HostFactory>) -> Result<Outcome, String> {
    // r9 fixtures (vectors and scenarios of appendix r9) have their own
    // shapes and runners (atem-client's tests, tests/r9_runner); this r8
    // runner reports them as not run.
    let name = file["name"].as_str().unwrap_or_default();
    let r9 = file["requires"].as_str() == Some("r9");
    if revision::is_r9_fixture(name) || r9 {
        return if revision::is_r9_fixture(name) && r9 {
            Ok(Outcome::NotRun(revision::R9_NOT_RUN.into()))
        } else {
            Err(format!(
                "{name}: an r9 fixture needs an r9- name and \"requires\": \"r9\""
            ))
        };
    }
    let scenario: Scenario =
        serde_json::from_value(file.clone()).map_err(|e| format!("scenario: {e}"))?;
    let r8 = scenario.name.starts_with("r8-");
    match scenario.requires.as_deref() {
        None if !r8 => {}
        Some("r8") if r8 => {
            if let Err(why) = revision::r8_fixture_runnable(&scenario.name) {
                return Ok(Outcome::NotRun(why));
            }
        }
        other => {
            return Err(format!(
                "{}: requires {other:?} does not fit its name",
                scenario.name
            ));
        }
    }
    if let Some((_, why)) = ADMISSION_NOT_RUN.iter().find(|(n, _)| *n == scenario.name) {
        return Ok(Outcome::NotRun(why.to_string()));
    }
    let mut runner = match scenario.side {
        Side::Host => match host {
            None => return Ok(Outcome::Skipped),
            Some(factory) => {
                let host = factory(&scenario.setup)
                    .map_err(|e| format!("{}: setup: {e}", scenario.name))?;
                Runner::new(&scenario, Some(host))
            }
        },
        Side::Client => {
            if scenario
                .setup
                .clients
                .iter()
                .any(|c| c.holds_lease_epoch.is_some())
            {
                return Err(format!(
                    "{}: holds_lease_epoch is a host-side setup",
                    scenario.name
                ));
            }
            Runner::new(&scenario, None)
        }
    };
    for (i, step) in scenario.steps.iter().enumerate() {
        runner
            .step(step)
            .map_err(|e| format!("{}: step {i} {step}: {e}", scenario.name))?;
    }
    runner
        .all_consumed()
        .map_err(|e| format!("{}: at the end: {e}", scenario.name))?;
    Ok(Outcome::Passed)
}

/// Replaces `${name}` in every string with the captured value: a string that
/// is exactly one placeholder takes the value itself (any JSON type).
pub fn substitute(v: &mut Value, vars: &HashMap<String, Value>) -> Result<(), String> {
    match v {
        Value::String(s) if s.contains("${") => {
            let whole = s
                .strip_prefix("${")
                .and_then(|r| r.strip_suffix('}'))
                .filter(|n| !n.contains(['$', '{', '}']));
            if let Some(name) = whole {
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

// ── Runner ────────────────────────────────────────────────────────────────

/// The client machines one fixture client drives (client scenarios).
struct ClientMachines {
    registry: RegistryClient,
    leases: BTreeMap<String, LeaseClient>,
    /// `list` requests the registry machine asked for (not fixture sends).
    lists_requested: u64,
    authorization_deadline: Option<u64>,
    attachment_gen: String,
    /// r8 revision admission. A client scenario starts welcomed (with this
    /// host's features) unless it sends `hello`, which starts a handshake.
    admission: AdmissionClient,
    /// Messages the client machines sent on their own (`client_try`s they
    /// allowed, chat resyncs) since the last `sent` check.
    sent: Vec<Value>,
    /// r8 chat conversations (`client_open_chat`).
    chat: ChatClient,
}

struct Runner {
    now: u64,
    vars: HashMap<String, Value>,
    side: Side,
    client_names: Vec<String>,
    sessions: Vec<String>,
    host: Option<Box<dyn HostUnderTest>>,
    /// Host→client messages (wire JSON) not yet expected, per client.
    queues: HashMap<String, VecDeque<Value>>,
    holds: Vec<(String, String)>,
    held: Vec<(String, Value)>,
    /// r8 `drop`: the next matching host message is lost in transit.
    drops: Vec<(String, String)>,
    clients: HashMap<String, ClientMachines>,
}

fn env_of(msg: &wire::SessionMessage) -> Envelope {
    Envelope::Session(msg.clone())
}

/// Decodes `msg` strictly, as the receiving side would.
fn decode_value(msg: &Value) -> Result<Envelope, DecodeError> {
    wire::decode(&serde_json::to_vec(msg).expect("JSON serializes"))
}

fn take<'a>(step: &'a Map<String, Value>, key: &str) -> Result<&'a Value, String> {
    step.get(key).ok_or(format!("missing {key:?}"))
}

fn as_str<'a>(v: &'a Value, what: &str) -> Result<&'a str, String> {
    v.as_str().ok_or(format!("{what} must be a string"))
}

fn as_u64(v: &Value, what: &str) -> Result<u64, String> {
    v.as_u64()
        .ok_or(format!("{what} must be a non-negative integer"))
}

/// Dotted path into a message's `data` (`receipts.0.state`); `#` is an
/// array's length (`receipts.#`).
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

fn same(expected: &Value, got: Option<&Value>, what: &str) -> Result<(), String> {
    match got {
        Some(g) if g == expected => Ok(()),
        _ => Err(format!(
            "{what}: expected {expected}, got {}",
            got.map_or("nothing".into(), |g| g.to_string())
        )),
    }
}

/// A chat-v1 message's content bytes as `ChatSession` counts them (part
/// text; a tool's name and summary; a card's tool and summary).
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

impl Runner {
    fn new(s: &Scenario, host: Option<Box<dyn HostUnderTest>>) -> Self {
        let client_names: Vec<String> = s.setup.clients.iter().map(|c| c.name.clone()).collect();
        let clients = if s.side == Side::Client {
            s.setup
                .clients
                .iter()
                .map(|c| {
                    let m = ClientMachines {
                        registry: RegistryClient::default(),
                        leases: BTreeMap::new(),
                        lists_requested: 0,
                        authorization_deadline: None,
                        attachment_gen: c.attachment_gen.clone(),
                        admission: AdmissionClient::admitted(revision::FEATURES),
                        sent: Vec::new(),
                        chat: ChatClient::default(),
                    };
                    (c.name.clone(), m)
                })
                .collect()
        } else {
            HashMap::new()
        };
        Self {
            now: 0,
            vars: HashMap::new(),
            side: s.side,
            queues: client_names
                .iter()
                .map(|n| (n.clone(), VecDeque::new()))
                .collect(),
            client_names,
            sessions: s
                .setup
                .sessions
                .iter()
                .map(|x| x.session_id.clone())
                .collect(),
            host,
            holds: Vec::new(),
            held: Vec::new(),
            drops: Vec::new(),
            clients,
        }
    }

    fn client<'a>(&self, v: &'a Value) -> Result<&'a str, String> {
        let name = as_str(v, "client")?;
        if self.client_names.iter().any(|n| n == name) {
            Ok(name)
        } else {
            Err(format!("unknown client {name:?}"))
        }
    }

    fn host(&mut self) -> Result<&mut Box<dyn HostUnderTest>, String> {
        self.host
            .as_mut()
            .ok_or("this action needs side \"host\"".to_string())
    }

    fn step(&mut self, raw: &Value) -> Result<(), String> {
        let mut step = raw.clone();
        substitute(&mut step, &self.vars)?;
        let Value::Object(step) = step else {
            return Err("a step must be an object".into());
        };
        // The action key, and the companion keys it allows.
        const ACTIONS: &[(&str, &[&str])] = &[
            ("send", &["json"]),
            ("expect", &["type", "match", "capture"]),
            ("expect_all", &[]),
            ("expect_none", &["for_ms"]),
            ("advance_ms", &["timers"]),
            ("hold", &[]),
            ("deliver", &[]),
            ("deliver_to_client", &["json"]),
            ("client_try", &["json", "refused"]),
            ("disconnect", &[]),
            ("resume", &["attachment_gen"]),
            ("reconnect", &["attachment_gen"]),
            ("local_input", &["bytes"]),
            ("crash_worker", &[]),
            ("restart_runtime", &[]),
            ("crash_runtime", &[]),
            ("crash_after_accepted", &[]),
            ("fail_next_fsync", &["undo_fails"]),
            ("fail_fsync_of", &[]),
            ("set_permissions", &["permissions", "attachment_gen"]),
            ("replace_process", &["process_gen"]),
            ("drop", &[]),
            ("change_trust_gen", &[]),
            ("fail_next_pty_enqueue", &[]),
            ("fail_next_pty_write_after_partial", &[]),
            ("close_session", &[]),
            ("turn_complete", &["turn_id"]),
            ("hold_pty_writes", &[]),
            ("flush_pty_writes", &[]),
            (
                "open_approval",
                &["tool", "summary", "always_rules", "turn_id"],
            ),
            ("chat_history", &["messages"]),
            ("chat_message", &["message"]),
            ("chat_evict", &["count"]),
            (
                "chat_turn",
                &[
                    "turn_id",
                    "request_id",
                    "origin",
                    "assistant_messages",
                    "text_bytes",
                    "escape",
                ],
            ),
            ("worker_gap", &["dropped", "recoverable", "delivered_after"]),
            ("expect_live", &["message_ids", "sequence_from"]),
            (
                "recover",
                &[
                    "request",
                    "message_ids",
                    "min_pages",
                    "max_count",
                    "max_content_bytes",
                    "max_wire_bytes",
                    "end",
                ],
            ),
            ("client_open_chat", &["conversation", "session_id"]),
            ("close_approval", &["reason"]),
            ("approval_applied", &["ok"]),
            ("approval_rules", &["rules"]),
            ("assert", &[]),
            ("assert_client", &[]),
        ];
        let found: Vec<_> = ACTIONS
            .iter()
            .filter(|(a, _)| step.contains_key(*a))
            .collect();
        let [(action, companions)] = found.as_slice() else {
            return Err(format!(
                "expected exactly one action, found {}",
                found.len()
            ));
        };
        if let Some(k) = step
            .keys()
            .find(|k| *k != action && !companions.contains(&k.as_str()))
        {
            return Err(format!("unexpected key {k:?} for {action}"));
        }
        let arg = &step[*action];
        match (*action, self.side) {
            ("advance_ms", _) => {
                self.now += as_u64(arg, "advance_ms")?;
                match step.get("timers") {
                    None | Some(Value::Bool(true)) => self.pump_advance(),
                    // Only the clock moves: the host sees the time with the
                    // next message or write check, never through a tick.
                    Some(Value::Bool(false)) => Ok(()),
                    Some(_) => Err("timers must be a boolean".into()),
                }
            }
            ("send", Side::Host) => {
                let client = self.client(arg)?.to_string();
                let msg = decode_value(take(&step, "json")?);
                let now = self.now;
                self.host()?.receive(&client, msg, now);
                self.pump()
            }
            ("send", Side::Client) => {
                let client = self.client(arg)?.to_string();
                self.client_send(&client, take(&step, "json")?)
            }
            ("deliver_to_client", Side::Client) => {
                let client = self.client(arg)?.to_string();
                self.client_deliver(&client, take(&step, "json")?)
            }
            ("assert_client", Side::Client) => self.assert_client(arg),
            ("client_try", Side::Client) => {
                let client = self.client(arg)?.to_string();
                let refused = as_str(take(&step, "refused")?, "refused")?;
                self.client_try(&client, take(&step, "json")?, refused)
            }
            ("expect", Side::Host) => {
                let client = self.client(arg)?.to_string();
                let empty = Value::Object(Map::new());
                let matches = step.get("match").unwrap_or(&empty);
                let ty = step.get("type").map(|t| as_str(t, "type")).transpose()?;
                let data = self.expect(&client, ty, matches)?;
                if let Some(capture) = step.get("capture") {
                    let capture = capture.as_object().ok_or("capture must be an object")?;
                    for (name, path) in capture {
                        let path = as_str(path, "capture path")?;
                        let v = lookup(&data, path)
                            .ok_or(format!("capture {path:?}: not in message"))?;
                        self.vars.insert(name.clone(), v.clone());
                    }
                }
                Ok(())
            }
            ("expect_all", Side::Host) => {
                for client in self.client_names.clone() {
                    self.expect(&client, None, arg)
                        .map_err(|e| format!("{client}: {e}"))?;
                }
                Ok(())
            }
            ("expect_none", Side::Host) => {
                let client = self.client(arg)?.to_string();
                self.now += as_u64(take(&step, "for_ms")?, "for_ms")?;
                self.pump_advance()?;
                match self.queues[&client].front() {
                    None => Ok(()),
                    Some(m) => Err(format!("{client} received {m}")),
                }
            }
            ("hold" | "drop", Side::Host) => {
                let to = self.client(take(
                    arg.as_object()
                        .ok_or(format!("{action} must be an object"))?,
                    "to",
                )?)?;
                let op = as_str(take(arg.as_object().unwrap(), "op")?, "op")?;
                if arg.as_object().unwrap().len() != 2 {
                    return Err(format!("{action} takes exactly to and op"));
                }
                let armed = (to.to_string(), op.to_string());
                if *action == "hold" {
                    self.holds.push(armed);
                } else {
                    self.drops.push(armed);
                }
                Ok(())
            }
            ("deliver", Side::Host) => {
                if arg != "held" {
                    return Err("deliver must be \"held\"".into());
                }
                if self.held.is_empty() {
                    return Err("nothing held".into());
                }
                for (client, msg) in std::mem::take(&mut self.held) {
                    self.queues.get_mut(&client).unwrap().push_back(msg);
                }
                Ok(())
            }
            ("assert", Side::Host) => self.assert_host(arg),
            ("expect_live", Side::Host) => {
                let client = self.client(arg)?.to_string();
                let ids: Vec<String> = serde_json::from_value(take(&step, "message_ids")?.clone())
                    .map_err(|e| format!("message_ids: {e}"))?;
                let from = as_u64(take(&step, "sequence_from")?, "sequence_from")?;
                for (k, id) in ids.iter().enumerate() {
                    let op = serde_json::json!({"op": "message"});
                    let data = self.expect(&client, Some("agentChat"), &op)?;
                    if data.get("history").is_some() {
                        return Err(format!("{id}: a history message, expected a live one"));
                    }
                    same(
                        &Value::from(id.as_str()),
                        data.get("messageId"),
                        "messageId",
                    )?;
                    same(
                        &Value::from(from + k as u64),
                        data.get("sequence"),
                        "sequence",
                    )?;
                }
                Ok(())
            }
            ("recover", Side::Host) => {
                let client = self.client(arg)?.to_string();
                self.recover(&client, &step)
            }
            ("client_open_chat", Side::Client) => {
                let client = self.client(arg)?.to_string();
                let conversation = as_str(take(&step, "conversation")?, "conversation")?;
                let session = as_str(take(&step, "session_id")?, "session_id")?;
                let m = self.clients.get_mut(&client).unwrap();
                if !m.admission.enabled(revision::CHAT_HISTORY_END) {
                    return Err("the client can't open a chat without chat.history_end".into());
                }
                m.chat.open(conversation, session);
                Ok(())
            }
            (_, Side::Host)
                if !matches!(
                    *action,
                    "deliver_to_client" | "assert_client" | "client_try" | "client_open_chat"
                ) =>
            {
                let event = self.event(action, arg, &step)?;
                let now = self.now;
                self.host()?.event(&event, now)?;
                self.pump()
            }
            (action, side) => Err(format!("{action} is not supported for side {side:?}")),
        }
    }

    fn event(
        &self,
        action: &str,
        arg: &Value,
        step: &Map<String, Value>,
    ) -> Result<HostEvent, String> {
        let yes = |v: &Value| {
            if v == &Value::Bool(true) {
                Ok(())
            } else {
                Err(format!("{action} must be true"))
            }
        };
        let uuid = |v: &Value, what: &str| -> Result<String, String> {
            let s = as_str(v, what)?;
            if wire::is_uuid_v4(s) {
                Ok(s.to_string())
            } else {
                Err(format!("{what}: not a UUID v4"))
            }
        };
        Ok(match action {
            "disconnect" => HostEvent::Disconnect {
                client: self.client(arg)?.into(),
            },
            "resume" => HostEvent::Resume {
                client: self.client(arg)?.into(),
                attachment_gen: uuid(take(step, "attachment_gen")?, "attachment_gen")?,
            },
            "reconnect" => HostEvent::Reconnect {
                client: self.client(arg)?.into(),
                attachment_gen: uuid(take(step, "attachment_gen")?, "attachment_gen")?,
            },
            "local_input" => {
                use base64::{Engine, engine::general_purpose::STANDARD};
                let bytes = STANDARD
                    .decode(as_str(take(step, "bytes")?, "bytes")?)
                    .map_err(|e| format!("bytes: {e}"))?;
                HostEvent::LocalInput {
                    session_id: as_str(arg, "local_input")?.into(),
                    bytes,
                }
            }
            "crash_worker" => HostEvent::CrashWorker {
                session_id: as_str(arg, "crash_worker")?.into(),
            },
            "restart_runtime" | "crash_runtime" | "crash_after_accepted" => {
                let o = arg
                    .as_object()
                    .ok_or(format!("{action} must be an object"))?;
                if o.len() != 2 {
                    return Err(format!("{action} takes runtime_gen and runtime_epoch"));
                }
                let runtime_gen = uuid(take(o, "runtime_gen")?, "runtime_gen")?;
                let runtime_epoch = as_u64(take(o, "runtime_epoch")?, "runtime_epoch")?;
                match action {
                    "restart_runtime" => HostEvent::RestartRuntime {
                        runtime_gen,
                        runtime_epoch,
                    },
                    "crash_runtime" => HostEvent::CrashRuntime {
                        runtime_gen,
                        runtime_epoch,
                    },
                    _ => HostEvent::CrashAfterAccepted {
                        runtime_gen,
                        runtime_epoch,
                    },
                }
            }
            "fail_next_fsync" => {
                yes(arg)?;
                let undo_fails = match step.get("undo_fails") {
                    None => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => return Err("undo_fails must be a boolean".into()),
                };
                HostEvent::FailFsyncOf { n: 1, undo_fails }
            }
            "fail_fsync_of" => {
                let n = as_u64(arg, "fail_fsync_of")?;
                if n == 0 {
                    return Err("fail_fsync_of counts from 1".into());
                }
                HostEvent::FailFsyncOf {
                    n,
                    undo_fails: false,
                }
            }
            "set_permissions" => HostEvent::SetPermissions {
                client: self.client(arg)?.into(),
                permissions: serde_json::from_value(take(step, "permissions")?.clone())
                    .map_err(|e| format!("permissions: {e}"))?,
                attachment_gen: uuid(take(step, "attachment_gen")?, "attachment_gen")?,
            },
            "replace_process" => HostEvent::ReplaceProcess {
                session_id: as_str(arg, "replace_process")?.into(),
                process_gen: uuid(take(step, "process_gen")?, "process_gen")?,
            },
            "change_trust_gen" => HostEvent::ChangeTrustGen(as_u64(arg, "change_trust_gen")?),
            "fail_next_pty_enqueue" => yes(arg).map(|_| HostEvent::FailNextPtyEnqueue)?,
            "fail_next_pty_write_after_partial" => {
                yes(arg).map(|_| HostEvent::FailNextPtyWriteAfterPartial)?
            }
            "close_session" => HostEvent::CloseSession {
                session_id: as_str(arg, "close_session")?.into(),
            },
            "turn_complete" => HostEvent::TurnComplete {
                session_id: as_str(arg, "turn_complete")?.into(),
                turn_id: as_str(take(step, "turn_id")?, "turn_id")?.into(),
                // `outcome` is r9's (the delegated fixtures), not r8's.
                interrupted: false,
            },
            "hold_pty_writes" => yes(arg).map(|_| HostEvent::HoldPtyWrites)?,
            "flush_pty_writes" => yes(arg).map(|_| HostEvent::FlushPtyWrites)?,
            "open_approval" => HostEvent::OpenApproval {
                session_id: as_str(arg, "open_approval")?.into(),
                tool: as_str(take(step, "tool")?, "tool")?.into(),
                summary: as_str(take(step, "summary")?, "summary")?.into(),
                always_rules: match step.get("always_rules") {
                    None => Vec::new(),
                    Some(v) => serde_json::from_value(v.clone())
                        .map_err(|e| format!("always_rules: {e}"))?,
                },
                turn_id: step
                    .get("turn_id")
                    .map(|t| as_str(t, "turn_id").map(str::to_string))
                    .transpose()?,
            },
            "chat_history" => HostEvent::ChatHistory {
                session_id: as_str(arg, "chat_history")?.into(),
                messages: take(step, "messages")?
                    .as_array()
                    .ok_or("messages must be a list")?
                    .clone(),
            },
            "chat_message" => HostEvent::ChatMessage {
                session_id: as_str(arg, "chat_message")?.into(),
                message: take(step, "message")?.clone(),
            },
            "chat_evict" => HostEvent::ChatEvict {
                session_id: as_str(arg, "chat_evict")?.into(),
                count: as_u64(take(step, "count")?, "count")? as usize,
            },
            "chat_turn" => HostEvent::ChatTurn {
                session_id: as_str(arg, "chat_turn")?.into(),
                turn_id: as_str(take(step, "turn_id")?, "turn_id")?.into(),
                request_id: step
                    .get("request_id")
                    .map(|r| as_str(r, "request_id").map(str::to_string))
                    .transpose()?,
                origin: as_str(take(step, "origin")?, "origin")?.into(),
                assistant_messages: as_u64(take(step, "assistant_messages")?, "assistant_messages")?
                    as usize,
                text_bytes: as_u64(take(step, "text_bytes")?, "text_bytes")? as usize,
                control: match step.get("escape") {
                    None => false,
                    Some(Value::String(e)) if e == "control" => true,
                    Some(other) => return Err(format!("escape {other}")),
                },
            },
            "worker_gap" => {
                let ids = |key: &str| -> Result<Vec<String>, String> {
                    serde_json::from_value(take(step, key)?.clone())
                        .map_err(|e| format!("{key}: {e}"))
                };
                HostEvent::WorkerGap {
                    session_id: as_str(arg, "worker_gap")?.into(),
                    dropped: ids("dropped")?,
                    recoverable: ids("recoverable")?,
                    delivered_after: take(step, "delivered_after")?
                        .as_array()
                        .ok_or("delivered_after must be a list")?
                        .clone(),
                }
            }
            "close_approval" => HostEvent::CloseApproval {
                approval_id: as_str(arg, "close_approval")?.into(),
                reason: serde_json::from_value(take(step, "reason")?.clone())
                    .map_err(|e| format!("reason: {e}"))?,
            },
            "approval_applied" => HostEvent::ApprovalApplied {
                approval_id: as_str(arg, "approval_applied")?.into(),
                ok: take(step, "ok")?.as_bool().ok_or("ok must be a boolean")?,
            },
            "approval_rules" => HostEvent::ApprovalRules {
                session_id: as_str(arg, "approval_rules")?.into(),
                rules: serde_json::from_value(take(step, "rules")?.clone())
                    .map_err(|e| format!("rules: {e}"))?,
            },
            other => return Err(format!("{other} is not a host event")),
        })
    }

    // ── host side ──

    /// Every host message must have been expected: nothing may be left in a
    /// client's queue or held at the end of a scenario.
    fn all_consumed(&self) -> Result<(), String> {
        if let Some((client, msg)) = self.held.first() {
            return Err(format!("held message for {client} never delivered: {msg}"));
        }
        let mut names: Vec<&String> = self.queues.keys().collect();
        names.sort();
        for client in names {
            if let Some(m) = self.queues[client].front() {
                return Err(format!(
                    "{client} has {} unexpected message(s), first: {m}",
                    self.queues[client].len()
                ));
            }
        }
        Ok(())
    }

    fn pump_advance(&mut self) -> Result<(), String> {
        let now = self.now;
        if let Some(h) = self.host.as_mut() {
            h.advance(now);
            self.pump()?;
        }
        Ok(())
    }

    /// Moves the host's messages into the client queues, through the strict
    /// decoder, holding the first message of each armed `hold`.
    fn pump(&mut self) -> Result<(), String> {
        let out = self.host()?.drain_outgoing();
        for (client, env) in out {
            let bytes = wire::encode(&env);
            let env = wire::decode(&bytes)
                .map_err(|e| format!("host sent an invalid message to {client}: {e:?}"))?;
            let msg = wire::to_value(&env);
            let queue = self
                .queues
                .get_mut(&client)
                .ok_or(format!("host sent to unknown client {client:?}"))?;
            let op = msg["data"]["op"].as_str().unwrap_or_default();
            if let Some(i) = self.drops.iter().position(|(c, o)| *c == client && o == op) {
                // Lost in transit: never delivered, never expected.
                self.drops.remove(i);
                continue;
            }
            if let Some(i) = self.holds.iter().position(|(c, o)| *c == client && o == op) {
                self.holds.remove(i);
                self.held.push((client, msg));
            } else {
                queue.push_back(msg);
            }
        }
        Ok(())
    }

    /// Takes `client`'s next message of the selected `type` (when given) and
    /// `op` (`match.op`, when given) — messages of other types/ops stay queued
    /// for later expectations — and checks every `path: value` against its
    /// `data`; returns the `data`. A selected message that doesn't match fails.
    fn expect(&mut self, client: &str, ty: Option<&str>, matches: &Value) -> Result<Value, String> {
        let matches = matches.as_object().ok_or("match must be an object")?;
        let op = matches.get("op");
        let queue = self.queues.get_mut(client).unwrap();
        let selected = queue.iter().position(|m| {
            ty.is_none_or(|t| m["type"] == t) && op.is_none_or(|o| &m["data"]["op"] == o)
        });
        let msg = selected.and_then(|i| queue.remove(i)).ok_or(format!(
            "{client} received no {} message{}; queued: {queue:?}",
            ty.unwrap_or("matching"),
            op.map_or(String::new(), |o| format!(" with op {o}"))
        ))?;
        let data = msg.get("data").cloned().unwrap_or(Value::Null);
        for (path, expected) in matches {
            same(expected, lookup(&data, path).as_ref(), path)
                .map_err(|e| format!("{e} in {msg}"))?;
        }
        Ok(data)
    }

    fn assert_host(&mut self, arg: &Value) -> Result<(), String> {
        let o = arg.as_object().ok_or("assert must be an object")?;
        let host = self.host()?;
        for (key, expected) in o {
            let got = host.counter(key)?;
            match expected {
                Value::Object(per) => {
                    for (sub, exp) in per {
                        same(exp, got.get(sub), &format!("{key}.{sub}"))?;
                    }
                }
                _ => same(expected, Some(&got), key)?,
            }
        }
        Ok(())
    }

    /// r8 `recover`: sends `request` and takes its pages, following each
    /// `history_end`'s `next` until `end`, checking every page's bounds and
    /// sequences; the messages taken must be `message_ids` exactly.
    fn recover(&mut self, client: &str, step: &Map<String, Value>) -> Result<(), String> {
        let request = take(step, "request")?.clone();
        let data = request.get("data").ok_or("request without data")?.clone();
        let want: Vec<String> = serde_json::from_value(take(step, "message_ids")?.clone())
            .map_err(|e| format!("message_ids: {e}"))?;
        let min_pages = as_u64(take(step, "min_pages")?, "min_pages")?;
        let max_count = as_u64(take(step, "max_count")?, "max_count")?;
        let max_content = as_u64(take(step, "max_content_bytes")?, "max_content_bytes")?;
        let max_wire = as_u64(take(step, "max_wire_bytes")?, "max_wire_bytes")?;
        let end_match = take(step, "end")?.clone();
        let open = data["op"] == "open";
        let base = data["page_id"].as_str().unwrap_or("open").to_string();
        let now = self.now;
        let msg = decode_value(&request);
        self.host()?.receive(client, msg, now);
        self.pump()?;
        let mut generation = data.get("generation").cloned();
        if open {
            let opened = self.expect(
                client,
                Some("agentChat"),
                &serde_json::json!({"op": "opened"}),
            )?;
            same(&Value::from(0), opened.get("sequence"), "opened sequence")?;
            generation = opened.get("generation").cloned();
        }
        let mut pages: Vec<Vec<String>> = Vec::new();
        let mut backwards;
        loop {
            let mut ids = Vec::new();
            let (mut content, mut wire) = (0u64, 0u64);
            let mut sequence: Option<u64> = None;
            let end = loop {
                let queue = self.queues.get_mut(client).unwrap();
                let i = queue
                    .iter()
                    .position(|m| m["type"] == "agentChat")
                    .ok_or("the page ended early")?;
                let msg = queue.remove(i).unwrap();
                wire += serde_json::to_vec(&msg).map_or(0, |v| v.len()) as u64;
                let d = &msg["data"];
                let seq = d["sequence"].as_u64().ok_or(format!("unsequenced {msg}"))?;
                if sequence.is_some_and(|s| seq != s + 1) {
                    return Err(format!("sequence {seq} after {sequence:?}"));
                }
                sequence = Some(seq);
                match d["op"].as_str() {
                    Some("message") if d["history"] == true => {
                        ids.push(d["messageId"].as_str().unwrap_or_default().to_string());
                        content += content_bytes(d);
                    }
                    Some("history_end") => break d.clone(),
                    _ => return Err(format!("not part of a page: {msg}")),
                }
            };
            let page = &end["page"];
            same(&Value::from(ids.len()), page.get("count"), "page.count")?;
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
                for (path, expected) in end_match.as_object().ok_or("end must be an object")? {
                    same(expected, lookup(&end, path).as_ref(), path)
                        .map_err(|e| format!("last history_end: {e}"))?;
                }
                break;
            }
            let next = page["next"].as_str().ok_or("no next before the end")?;
            let mut more = serde_json::json!({"v": 1, "op": "history",
                "conversationId": data["conversationId"], "agentId": data["agentId"],
                "generation": generation.clone().unwrap_or(Value::Null),
                "page_id": format!("{base}-{}", pages.len() + 1),
                "binding": data["binding"], "next": next});
            if more["generation"].is_null() {
                more.as_object_mut().unwrap().remove("generation");
            }
            let msg = decode_value(&serde_json::json!({"type": "agentChat", "data": more}));
            let now = self.now;
            self.host()?.receive(client, msg, now);
            self.pump()?;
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
        let got: Vec<String> = pages.into_iter().flatten().collect();
        if got != want {
            return Err(format!("recovered {got:?}, expected {want:?}"));
        }
        Ok(())
    }

    // ── client side ──

    fn client_send(&mut self, client: &str, json: &Value) -> Result<(), String> {
        let env =
            decode_value(json).map_err(|e| format!("client request does not decode: {e:?}"))?;
        let Envelope::Session(msg) = env else {
            return Err("client machines only send session messages".into());
        };
        let now = self.now;
        let m = self.clients.get_mut(client).unwrap();
        if let Op::Hello { revision, .. } = &msg.op
            && *revision != Some(revision::REVISION)
        {
            return Err("an r8 client's hello carries revision 8".into());
        }
        // A `hello` starts a new handshake inside `check_send`.
        m.admission
            .check_send(&env_of(&msg))
            .map_err(|e| format!("client refused to send: {e}"))?;
        if matches!(msg.op, Op::Hello { .. }) {
            return Ok(());
        }
        let (kind, binding) = match &msg.op {
            Op::List {} => {
                m.registry.note_list_sent();
                return Ok(());
            }
            Op::Acquire { binding, .. } => (LeaseRequest::Acquire, binding),
            Op::Renew { binding } => (LeaseRequest::Renew, binding),
            Op::Release { binding } => (LeaseRequest::Release, binding),
            // r8 §F: an acquiring Send's admitting receipt carries the lease.
            Op::Submit {
                binding,
                acquire: Some(true),
                ..
            } => (LeaseRequest::Send, binding),
            other => return Err(format!("client machines don't send {other:?}")),
        };
        if binding.attachment_gen != m.attachment_gen {
            return Err(format!("{client} sent with another attachment_gen"));
        }
        let auth = m.authorization_deadline;
        let lease = m
            .leases
            .entry(binding.target.session_id.clone())
            .or_insert_with(|| {
                let mut l =
                    LeaseClient::new(binding.target.clone(), binding.attachment_gen.clone());
                l.set_authorization_deadline(auth);
                l
            });
        if lease.target() != &binding.target {
            return Err("request targets another process of a known session".into());
        }
        lease
            .sent(&msg.id, kind, now)
            .map_err(|e| format!("client refused to send: {e:?}"))
    }

    fn client_deliver(&mut self, client: &str, json: &Value) -> Result<(), String> {
        let env = decode_value(json).map_err(|e| format!("host message does not decode: {e:?}"))?;
        let msg = match env {
            Envelope::Session(msg) => msg,
            Envelope::Family(f) if f.family == "agentChat" => {
                let m = self.clients.get_mut(client).unwrap();
                if m.admission.applies()
                    && let Some(answer) = m.chat.on_message(f.data.as_ref().unwrap_or(&Value::Null))
                {
                    m.sent.push(answer);
                }
                return Ok(());
            }
            _ => return Err("client machines model session and chat messages only".into()),
        };
        let now = self.now;
        let m = self.clients.get_mut(client).unwrap();
        if let Op::Welcome {
            revision, features, ..
        } = &msg.op
            && !m.admission.on_welcome(*revision, features.as_deref())
        {
            // An older host (or one already refused): nothing is applied.
            return Ok(());
        }
        if !m.admission.applies() {
            // Refused or not welcomed: the client applies nothing.
            return Ok(());
        }
        match &msg.op {
            Op::Lease { .. } | Op::LeaseReleased {} | Op::Error { .. } | Op::Receipt(_) => {
                // Routed by `re`; a reply nobody is waiting for is dropped (rule 1).
                let re = msg.re.as_deref().unwrap_or_default();
                if let Some(l) = m.leases.values_mut().find(|l| l.is_outstanding(re)) {
                    l.on_reply(&msg, now);
                }
            }
            Op::LeaseChanged {
                session_id,
                process_gen,
                lease_epoch,
                ..
            } => {
                if let Some(l) = m.leases.get_mut(session_id) {
                    l.on_lease_changed(session_id, process_gen, *lease_epoch);
                }
            }
            Op::Sessions { .. }
            | Op::SessionChanged { .. }
            | Op::ApprovalRequest(_)
            | Op::ApprovalClosed { .. } => {
                // A controller epoch in the registry is one seen (r8 §F rule
                // (b)): an older lease on a late reply is not applied.
                let descriptors = match &msg.op {
                    Op::Sessions { sessions, .. } => sessions.iter().collect(),
                    Op::SessionChanged { descriptor, .. } => vec![descriptor],
                    _ => Vec::new(),
                };
                for d in descriptors {
                    if let (Some(c), Some(l)) = (&d.controller, m.leases.get_mut(&d.session_id)) {
                        l.on_lease_changed(&d.session_id, &d.process_gen, c.lease_epoch);
                    }
                }
                m.registry.on_message(&msg.op);
                if m.registry.take_list_request() {
                    m.lists_requested += 1;
                    m.registry.note_list_sent();
                }
            }
            Op::Welcome {
                authorization_ms_left,
                attachment_gen,
                ..
            } => {
                // A new attachment: its registry `seq` starts over, and it
                // holds no lease; replies to requests sent on the old one are
                // never applied (r8 §F rule (a)).
                m.registry.new_attachment();
                if *attachment_gen != m.attachment_gen {
                    m.attachment_gen = attachment_gen.clone();
                    m.leases.clear();
                }
                let deadline = now.saturating_add(*authorization_ms_left);
                m.authorization_deadline = Some(deadline);
                m.leases
                    .values_mut()
                    .for_each(|l| l.set_authorization_deadline(Some(deadline)));
            }
            other => return Err(format!("client machines don't model {other:?}")),
        }
        Ok(())
    }

    fn assert_client(&mut self, arg: &Value) -> Result<(), String> {
        let o = arg.as_object().ok_or("assert_client must be an object")?;
        let now = self.now;
        // Client scenarios have one fixture client.
        let [name] = self.client_names.as_slice() else {
            return Err("assert_client needs exactly one client".into());
        };
        let m = &self.clients[name];
        let lease = match m.leases.len() {
            0 => None,
            1 => m.leases.values().next(),
            _ => match self.sessions.as_slice() {
                [only] => m.leases.get(only),
                _ => return Err("several leases: the assertion is ambiguous".into()),
            },
        };
        for (key, expected) in o {
            let got = match key.as_str() {
                "controls" => Value::Bool(lease.is_some_and(|l| l.controls(now))),
                "input_enabled" => Value::Bool(lease.is_some_and(|l| l.input_enabled(now))),
                "deadline_ms" => lease
                    .and_then(|l| l.deadline_ms(now))
                    .map_or(Value::Null, Value::from),
                "registry" => {
                    let mut want: Vec<String> = serde_json::from_value(expected.clone())
                        .map_err(|_| "registry must be a list of session ids")?;
                    want.sort();
                    let got = m.registry.session_ids();
                    if got != want {
                        return Err(format!("registry: expected {want:?}, got {got:?}"));
                    }
                    continue;
                }
                "registry_state" => {
                    let want = expected
                        .as_object()
                        .ok_or("registry_state must be an object")?;
                    for (id, state) in want {
                        let got = m
                            .registry
                            .session(id)
                            .map(|d| serde_json::to_value(d.state).unwrap());
                        same(state, got.as_ref(), &format!("registry_state.{id}"))?;
                    }
                    continue;
                }
                "approvals" => Value::from(
                    m.registry
                        .pending_approvals()
                        .map(|a| Value::from(a.approval_id.clone()))
                        .collect::<Vec<_>>(),
                ),
                "runtime_epoch" => m.registry.runtime_epoch().map_or(Value::Null, Value::from),
                "seq" => m.registry.seq().map_or(Value::Null, Value::from),
                "sent_list" => Value::Bool(m.lists_requested > 0),
                "admitted" => Value::Bool(m.admission.is_admitted()),
                "revision" => m.admission.revision().map_or(Value::Null, Value::from),
                "features_enabled" => Value::from(m.admission.features_enabled().to_vec()),
                "lookup_enabled" => Value::Bool(m.admission.enabled(CHAT_LOOKUP)),
                "coverage_enabled" => Value::Bool(m.admission.enabled(CHAT_COVERAGE)),
                // Chat needs an admitted attachment (per-session chat-v1
                // comes from the descriptor's capabilities).
                "chat_enabled" => Value::Bool(m.admission.is_admitted()),
                "sent" => Value::from(m.sent.clone()),
                "chat_loaded" => Value::Bool(m.chat.only().is_some_and(|c| c.loaded)),
                "chat_truncated" => Value::Bool(m.chat.only().is_some_and(|c| c.truncated)),
                "chat_reopens" => Value::from(m.chat.only().map_or(0, |c| c.reopens)),
                "chat_messages" => Value::from(
                    m.chat
                        .only()
                        .map(|c| c.messages.clone())
                        .unwrap_or_default(),
                ),
                other => return Err(format!("unknown assert_client key {other:?}")),
            };
            same(expected, Some(&got), key)?;
        }
        if o.contains_key("sent") {
            self.clients.get_mut(name).unwrap().sent.clear();
        }
        Ok(())
    }

    /// The client is asked to send `json` and must refuse it locally with
    /// exactly `refused` (nothing is sent).
    fn client_try(&mut self, client: &str, json: &Value, refused: &str) -> Result<(), String> {
        let env =
            decode_value(json).map_err(|e| format!("client request does not decode: {e:?}"))?;
        let m = self.clients.get_mut(client).unwrap();
        match m.admission.check_send(&env) {
            Err(reason) if reason == refused => Ok(()),
            Err(reason) => Err(format!("refused with {reason:?}, expected {refused:?}")),
            Ok(()) => {
                m.sent.push(wire::to_value(&env));
                Err(format!("the client sent it; expected refusal {refused:?}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The scenarios this runner runs now: every r7.x one, and the `r8-*`
    /// ones whose host work is implemented (`revision::R8_FIXTURE_NEEDS`),
    /// but those of r8's link admission (`ADMISSION_NOT_RUN`).
    fn scenario_files() -> Vec<(String, Value)> {
        scenario_paths(&fixtures_dir())
            .into_iter()
            .map(|p| {
                let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
                (p.file_name().unwrap().to_string_lossy().into_owned(), v)
            })
            .filter(|(_, v)| {
                let name = v["name"].as_str().unwrap();
                !revision::is_r9_fixture(name)
                    && !admission(name)
                    && (!name.starts_with("r8-") || revision::r8_fixture_runnable(name).is_ok())
            })
            .collect()
    }

    /// The reason `name` isn't run, when it is a scenario of r8's link
    /// admission.
    fn admission_reason(name: &str) -> Option<&'static str> {
        ADMISSION_NOT_RUN
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, why)| *why)
    }

    fn admission(name: &str) -> bool {
        admission_reason(name).is_some()
    }

    /// Every `r8-*` fixture is listed with the work it needs; the ones whose
    /// work is implemented run (and pass, see below), the rest are reported
    /// as not run with what they still need.
    #[test]
    fn r8_fixtures_run_once_their_work_is_implemented() {
        let mut waiting = Vec::new();
        let mut names = Vec::new();
        for p in scenario_paths(&fixtures_dir()) {
            let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            if revision::is_r9_fixture(v["name"].as_str().unwrap()) {
                continue;
            }
            let s: Scenario = serde_json::from_value(v.clone()).expect("fixture parses");
            if !s.name.starts_with("r8-") {
                assert_eq!(s.requires, None, "{}", s.name);
                continue;
            }
            assert_eq!(s.requires.as_deref(), Some("r8"), "{}", s.name);
            names.push(s.name.clone());
            match revision::r8_fixture_runnable(&s.name) {
                Ok(()) if admission(&s.name) => {
                    let why = admission_reason(&s.name).unwrap().to_string();
                    assert_eq!(
                        run_scenario(&v, Some(&fake_runtime)),
                        Ok(Outcome::NotRun(why.clone()))
                    );
                    waiting.push((s.name, why));
                }
                Ok(()) => {
                    assert_eq!(
                        run_scenario(&v, Some(&fake_runtime)),
                        Ok(Outcome::Passed),
                        "{}",
                        s.name
                    )
                }
                Err(why) => {
                    assert!(why.starts_with("needs "), "{}: {why}", s.name);
                    assert_eq!(
                        run_scenario(&v, Some(&fake_runtime)),
                        Ok(Outcome::NotRun(why.clone()))
                    );
                    waiting.push((s.name, why));
                }
            }
        }
        let mut listed: Vec<&str> = revision::R8_FIXTURE_NEEDS.iter().map(|(n, _)| *n).collect();
        listed.sort();
        assert_eq!(
            listed, names,
            "R8_FIXTURE_NEEDS lists exactly the r8 fixtures"
        );
        let report = run_all(&fixtures_dir(), Some(&fake_runtime));
        let r8_not_run: Vec<_> = report
            .not_run
            .iter()
            .filter(|(n, _)| n.starts_with("r8-"))
            .cloned()
            .collect();
        assert_eq!(r8_not_run, waiting);
        for name in [
            "r8-client-refuses-a-host-without-revision-8",
            "r8-client-enables-only-advertised-features",
        ] {
            assert!(report.passed.iter().any(|p| p == name), "{name} passes");
        }
    }

    /// r9's fixtures (vectors and scenarios) parse, carry `"requires":
    /// "r9"` and a known kind, and both r8 runners (with and without the
    /// fake runtime) report them as not run: r9's own runners run them.
    #[test]
    fn r9_fixtures_parse_and_are_not_run() {
        let mut names = Vec::new();
        for p in scenario_paths(&fixtures_dir()) {
            let v: Value = serde_json::from_slice(&std::fs::read(&p).unwrap())
                .unwrap_or_else(|e| panic!("{}: {e}", p.display()));
            let name = v["name"].as_str().unwrap().to_string();
            if !revision::is_r9_fixture(&name) {
                assert_ne!(v["requires"], "r9", "{name}");
                continue;
            }
            assert_eq!(
                p.file_stem().unwrap().to_string_lossy(),
                name.as_str(),
                "file name"
            );
            assert_eq!(v["requires"], "r9", "{name}");
            assert!(
                ["vectors", "scenario"].contains(&v["kind"].as_str().unwrap_or_default()),
                "{name}: kind"
            );
            if v["kind"] == "scenario" {
                assert!(
                    v["steps"].as_array().is_some_and(|s| !s.is_empty()),
                    "{name}"
                );
                assert!(
                    ["host", "client", "relay"].contains(&v["side"].as_str().unwrap_or_default()),
                    "{name}: side"
                );
            }
            for host in [Some(&fake_runtime as HostFactory), None] {
                assert_eq!(
                    run_scenario(&v, host),
                    Ok(Outcome::NotRun(revision::R9_NOT_RUN.into())),
                    "{name}"
                );
            }
            names.push(name);
        }
        assert!(names.len() >= 30, "r9 fixtures missing: {names:?}");
        let report = run_all(&fixtures_dir(), Some(&fake_runtime));
        let not_run: Vec<&String> = report
            .not_run
            .iter()
            .filter(|(n, _)| revision::is_r9_fixture(n))
            .map(|(n, _)| n)
            .collect();
        assert_eq!(not_run.len(), names.len());
    }

    /// The scenarios of r8's link admission are not run, with or without a
    /// host, each with the real-runtime runner's reason; no host scenario
    /// this runner runs sends a `hello` (the session host refuses every one).
    #[test]
    fn admission_scenarios_are_not_run() {
        for (name, why) in ADMISSION_NOT_RUN {
            let f = fixture(name);
            for host in [Some(&fake_runtime as HostFactory), None] {
                assert_eq!(
                    run_scenario(&f, host),
                    Ok(Outcome::NotRun(why.to_string())),
                    "{name}"
                );
            }
        }
        for (_, v) in scenario_files() {
            if v.get("side").is_some_and(|s| s != "host") {
                continue;
            }
            let steps = v["steps"].as_array().unwrap();
            assert!(
                !steps
                    .iter()
                    .any(|s| s.get("send").is_some() && s["json"]["data"]["op"] == "hello"),
                "{}: sends a hello",
                v["name"]
            );
        }
    }

    /// `recover` and `expect_live` fail when what they check changes: the
    /// ids, the bounds, the page count, the last page or the sequences.
    #[test]
    fn recover_and_expect_live_fail_on_a_changed_expectation() {
        let name = "r8-long-turn-is-recovered-in-bounded-pages";
        let f = fixture(name);
        let at = |f: &Value, action: &str| {
            f["steps"]
                .as_array()
                .unwrap()
                .iter()
                .position(|s| s.get(action).is_some())
                .unwrap()
        };
        let (live, recover) = (at(&f, "expect_live"), at(&f, "recover"));
        let changes: Vec<(usize, &str, Value)> = vec![
            (live, "sequence_from", json!(3)),
            (recover, "min_pages", json!(4)),
            (recover, "max_count", json!(10)),
            (recover, "max_content_bytes", json!(100_000)),
            (recover, "max_wire_bytes", json!(500_000)),
            (recover, "end", json!({"page.coverage": "partial"})),
        ];
        for (i, key, to) in changes {
            let mut g = f.clone();
            g["steps"][i][key] = to;
            assert!(run_scenario(&g, Some(&fake_runtime)).is_err(), "{key}");
        }
        for i in [live, recover] {
            let mut g = f.clone();
            g["steps"][i]["message_ids"]
                .as_array_mut()
                .unwrap()
                .swap(3, 4);
            assert!(
                run_scenario(&g, Some(&fake_runtime)).is_err(),
                "step {i} ids"
            );
        }
    }

    #[test]
    fn r8_client_fixtures_fail_on_a_changed_expectation() {
        let shows = "r8-client-shows-truncation-and-resyncs-only-on-a-sequence-gap";
        assert_eq!(run_scenario(&fixture(shows), None), Ok(Outcome::Passed));
        for (key, from, to) in [
            ("chat_reopens", json!(1), json!(0)),
            ("chat_truncated", json!(true), json!(false)),
            (
                "chat_messages",
                json!(["m-0005", "m-0006", "m-0007"]),
                json!(["m-0006", "m-0005", "m-0007"]),
            ),
        ] {
            let mut f = fixture(shows);
            mutate_assert(&mut f, key, &from, to);
            assert!(run_scenario(&f, None).is_err(), "{key}");
        }
        let refuses = "r8-client-refuses-a-host-without-revision-8";
        let mut f = fixture(refuses);
        mutate_assert(&mut f, "admitted", &json!(false), json!(true));
        assert!(run_scenario(&f, None).is_err());
        let mut f = fixture(refuses);
        mutate_assert(&mut f, "registry", &json!([]), json!(["ses-aaaaaaaaaaaa"]));
        assert!(run_scenario(&f, None).is_err());
        // An older host's welcome followed by a correct one stays refused.
        let mut f = fixture(refuses);
        f["steps"][5]["json"]["data"]["revision"] = json!(8);
        assert!(run_scenario(&f, None).is_ok());

        let enables = "r8-client-enables-only-advertised-features";
        let mut f = fixture(enables);
        mutate_assert(&mut f, "lookup_enabled", &json!(false), json!(true));
        assert!(run_scenario(&f, None).is_err());
        let mut f = fixture(enables);
        let try_step = f["steps"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s.get("client_try").is_some())
            .unwrap();
        try_step["refused"] = json!("feature chat.history not advertised");
        assert!(run_scenario(&f, None).is_err());
        // Advertised, the lookup is sent, not refused.
        let mut f = fixture(enables);
        f["steps"][1]["json"]["data"]["features"]
            .as_array_mut()
            .unwrap()
            .push(json!("chat.lookup"));
        f["steps"][2]["assert_client"]["features_enabled"]
            .as_array_mut()
            .unwrap()
            .push(json!("chat.lookup"));
        f["steps"][2]["assert_client"]["lookup_enabled"] = json!(true);
        let err = run_scenario(&f, None).unwrap_err();
        assert!(err.contains("the client sent it"), "{err}");
    }

    fn fake_runtime(setup: &Setup) -> Result<Box<dyn HostUnderTest>, String> {
        Ok(Box::new(super::super::fake_runtime::FakeRuntime::new(
            setup,
        )?))
    }

    /// Every fixture whose work is implemented runs and passes, none is
    /// skipped, and exactly the others (r8 ones waiting for their work) are
    /// reported as not run.
    #[test]
    fn every_runnable_fixture_passes_and_only_the_gated_ones_are_not_run() {
        let files = scenario_files();
        let host: Vec<String> = files
            .iter()
            .filter(|(_, v)| v.get("side").is_none_or(|s| s == "host"))
            .map(|(_, v)| v["name"].as_str().unwrap().to_string())
            .collect();
        let client = files.len() - host.len();
        assert!(client >= 2 && host.len() >= 5, "fixtures missing");

        let report = run_all(&fixtures_dir(), Some(&fake_runtime));
        assert!(report.failed.is_empty(), "failed: {:#?}", report.failed);
        eprintln!(
            "fixtures passed ({}): {:?}",
            report.passed.len(),
            report.passed
        );
        assert!(report.skipped.is_empty(), "skipped: {:?}", report.skipped);
        assert_eq!(report.passed.len(), files.len());
        for name in &host {
            assert!(report.passed.contains(name), "host scenario {name} ran");
        }
        let mut gated: Vec<String> = scenario_paths(&fixtures_dir())
            .iter()
            .map(|p| p.file_stem().unwrap().to_string_lossy().into_owned())
            .filter(|n| !files.iter().any(|(_, v)| v["name"] == n.as_str()))
            .collect();
        gated.sort();
        let mut not_run: Vec<String> = report.not_run.iter().map(|(n, _)| n.clone()).collect();
        not_run.sort();
        assert_eq!(not_run, gated, "not run: exactly the gated fixtures");
        eprintln!(
            "fixtures not run ({}): {:?}",
            report.not_run.len(),
            report.not_run
        );

        // Without a host, exactly the host scenarios are reported as skipped.
        let hostless = run_all(&fixtures_dir(), None);
        assert_eq!(hostless.skipped, host);
        assert_eq!(hostless.passed.len(), client);
    }

    /// The same fixtures with receipts in a `FileJournal` on disk.
    #[test]
    fn every_fixture_passes_with_the_file_journal() {
        use super::super::fake_runtime::FakeRuntime;
        use super::super::file_journal::FileJournal;
        use super::super::host::HostConfig;
        let dirs = std::cell::RefCell::new(Vec::new());
        let factory = |setup: &Setup| -> Result<Box<dyn HostUnderTest>, String> {
            let dir = tempfile::tempdir().map_err(|e| e.to_string())?;
            let journal = FileJournal::open(&dir.path().join("state")).map_err(|e| e.0)?;
            dirs.borrow_mut().push(dir);
            Ok(Box::new(FakeRuntime::with_journal(
                setup,
                HostConfig::default(),
                journal,
            )?))
        };
        let report = run_all(&fixtures_dir(), Some(&factory));
        assert!(report.failed.is_empty(), "failed: {:#?}", report.failed);
        assert!(report.skipped.is_empty(), "skipped: {:?}", report.skipped);
        assert_eq!(report.passed.len(), scenario_files().len());
    }

    /// Each host fixture fails when one of its expectations is changed, so
    /// passing means the host produced exactly what the fixture says.
    #[test]
    fn host_fixtures_fail_on_a_changed_expectation() {
        let mutations: &[(&str, &str, Value)] = &[
            ("lease-expires-without-renewal", "lease_epoch", json!(3)),
            ("removed-ops-have-no-effect", "code", json!("stale_lease")),
            (
                "dispatch-failure-before-any-effect-is-rejected",
                "detail",
                json!("write interrupted"),
            ),
            (
                "dispatch-failure-after-partial-write-is-outcome-unknown",
                "state",
                json!("rejected"),
            ),
            (
                "duplicate-submit-returns-receipt-and-reuse-is-rejected",
                "code",
                json!("busy"),
            ),
            ("family-errors-and-chat-results", "code", json!("busy")),
            (
                "receipt-query-is-scoped-to-the-exact-target",
                "receipts.#",
                json!(2),
            ),
            ("reconnect-restarts-the-registry-sequence", "seq", json!(3)),
            (
                "takeover-moves-control-and-the-old-holder-becomes-a-viewer",
                "reason",
                json!("granted"),
            ),
            (
                "exited-session-refuses-work-before-the-lease-check",
                "code",
                json!("stale_lease"),
            ),
            (
                "lease-expiry-at-the-deadline-needs-no-timer",
                "code",
                json!("lease_held"),
            ),
            (
                "approval-allow-once-is-handed-to-the-agent-and-completes",
                "state",
                json!("outcome_unknown"),
            ),
            (
                "approval-allow-always-must-name-an-offered-rule",
                "code",
                json!("forbidden"),
            ),
            (
                "approval-answered-in-the-terminal-first-refuses-the-late-remote-answer",
                "code",
                json!("forbidden"),
            ),
            (
                "approval-needs-control-and-the-lease",
                "code",
                json!("stale_lease"),
            ),
            (
                "approval-duplicate-submit-returns-the-receipt",
                "code",
                json!("busy"),
            ),
            (
                "approval-pending-is-sent-again-after-list",
                "reason",
                json!("answered_remote"),
            ),
            ("r8-approval-survives-takeover", "code", json!("forbidden")),
            (
                "r8-failed-persistence-changes-no-lease",
                "detail",
                json!("authorization history unknown"),
            ),
            (
                "r8-double-write-failure-takeover-never-runs",
                "detail",
                json!("authorization history unknown"),
            ),
            (
                "r8-crash-rejects-queued-work-whose-history-is-unknown",
                "detail",
                json!("acceptance not confirmed"),
            ),
            (
                "r8-recovered-work-needs-its-principal-confirmed",
                "detail",
                json!("control revoked"),
            ),
            (
                "r8-revoked-control-fences-work-across-reconnect-and-restart",
                "detail",
                json!("authorization history unknown"),
            ),
            (
                "r8-control-fence-holds-when-a-rejection-write-fails",
                "receipts.0.detail",
                json!("control revoked"),
            ),
            (
                "r8-send-refused-while-another-holds-then-takeover",
                "lease.ms_left",
                json!(14999),
            ),
            (
                "r8-stale-takeover-confirmation-is-refused",
                "controller.lease_epoch",
                json!(1),
            ),
            ("r8-open-with-before-is-refused", "page.count", json!(3)),
            (
                "r8-history-page-and-live-events-share-one-ordered-stream",
                "parts.#",
                json!(1),
            ),
            (
                "r8-truncated-history-reopens-once-then-stays-live",
                "page.oldest_retained",
                json!("m-0005"),
            ),
            (
                "r8-backlog-hole-is-reported-not-reopened",
                "page.holes.#",
                json!(0),
            ),
            (
                "r8-backlog-hole-is-reported-not-reopened",
                "holes",
                json!([{"after_message_id": "m-0004", "before_message_id": "m-0006"}]),
            ),
            (
                "r8-receipt-result-bounds-reply-message-ids",
                "result.more",
                json!(false),
            ),
            (
                "r8-history-selectors-are-exclusive-and-validated",
                "code",
                json!("stale_target"),
            ),
            (
                "r8-stale-or-foreign-next-token-is-stale-target",
                "page.coverage",
                json!("complete"),
            ),
            (
                "r8-approval-card-carries-the-close-reason",
                "parts.0.reason",
                json!("timed_out"),
            ),
        ];
        for (name, key, to) in mutations {
            let mut f = fixture(name);
            assert_eq!(
                run_scenario(&f, Some(&fake_runtime)),
                Ok(Outcome::Passed),
                "{name}"
            );
            let step = f["steps"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .rev()
                .find(|s| s.get("match").is_some_and(|m| m.get(*key).is_some()))
                .unwrap();
            step["match"][*key] = to.clone();
            assert!(
                run_scenario(&f, Some(&fake_runtime)).is_err(),
                "{name} {key}"
            );
        }
        // And on a changed counter.
        let mut f = fixture("dispatch-failure-before-any-effect-is-rejected");
        let last = f["steps"].as_array_mut().unwrap().last_mut().unwrap();
        last["assert"]["dispatch_attempts"] = json!(2);
        assert!(run_scenario(&f, Some(&fake_runtime)).is_err());
        // And on a changed journal state or dispatch count (r8).
        for (name, key, to) in [
            (
                "r8-failed-fence-write-rejects-queued-work-at-once",
                "journal_halted",
                json!(true),
            ),
            (
                "r8-clean-close-runs-queued-work-once-its-principal-is-confirmed",
                "dispatch_attempts",
                json!(1),
            ),
        ] {
            let mut f = fixture(name);
            let step = f["steps"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .rev()
                .find(|s| s["assert"].get(key).is_some())
                .unwrap();
            step["assert"][key] = to;
            assert!(
                run_scenario(&f, Some(&fake_runtime)).is_err(),
                "{name} {key}"
            );
        }
        // And on a changed decision handed to the agent.
        let mut f = fixture("approval-deny-carries-the-message-to-the-agent");
        let step = f["steps"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["assert"].get("approval_decisions").is_some())
            .unwrap();
        step["assert"]["approval_decisions"][0]["message"] = json!("something else");
        assert!(run_scenario(&f, Some(&fake_runtime)).is_err());
        // And on a changed push request.
        let mut f = fixture("approval-pending-is-sent-again-after-list");
        assert_eq!(run_scenario(&f, Some(&fake_runtime)), Ok(Outcome::Passed));
        let step = f["steps"]
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|s| s["assert"].get("pushes").is_some())
            .unwrap();
        step["assert"]["pushes"][1]["reason"] = json!("timed_out");
        assert!(run_scenario(&f, Some(&fake_runtime)).is_err());
    }

    fn fixture(name: &str) -> Value {
        let p = fixtures_dir().join(format!("{name}.json"));
        serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap()
    }

    /// Sets the first `assert_client` value at `key` equal to `from` to `to`.
    fn mutate_assert(v: &mut Value, key: &str, from: &Value, to: Value) {
        for step in v["steps"].as_array_mut().unwrap() {
            let asserts = step
                .get_mut("assert_client")
                .and_then(|a| a.as_object_mut());
            if let Some(a) = asserts.filter(|a| a.get(key) == Some(from)) {
                a.insert(key.into(), to);
                return;
            }
        }
        panic!("no assert_client {key} = {from}");
    }

    #[test]
    fn client_fixtures_pass_and_wrong_expectations_fail() {
        for name in [
            "late-renew-reply-does-not-resurrect-control",
            "runtime-epoch-and-sequence-ordering",
        ] {
            assert_eq!(
                run_scenario(&fixture(name), None),
                Ok(Outcome::Passed),
                "{name}"
            );
        }
        let mut f = fixture("late-renew-reply-does-not-resurrect-control");
        mutate_assert(&mut f, "deadline_ms", &json!(32000), json!(32001));
        assert!(run_scenario(&f, None).is_err());
        let mut f = fixture("late-renew-reply-does-not-resurrect-control");
        mutate_assert(&mut f, "controls", &json!(false), json!(true));
        assert!(run_scenario(&f, None).is_err());

        let mut f = fixture("runtime-epoch-and-sequence-ordering");
        mutate_assert(&mut f, "registry", &json!([]), json!(["ses-aaaaaaaaaaaa"]));
        assert!(run_scenario(&f, None).is_err());
        let mut f = fixture("runtime-epoch-and-sequence-ordering");
        mutate_assert(&mut f, "sent_list", &json!(true), json!(false));
        assert!(run_scenario(&f, None).is_err());
    }

    fn client_scenario(steps: Value) -> Value {
        let mut f = fixture("runtime-epoch-and-sequence-ordering");
        f["steps"] = steps;
        f
    }

    #[test]
    fn unknown_actions_keys_and_bad_messages_fail() {
        for steps in [
            json!([{"frobnicate": 1}]),
            json!([{"assert_client": {"colour": "red"}}]),
            json!([{"advance_ms": 1, "extra": 2}]),
            json!([{"deliver_to_client": "c1", "json": {"type": "session", "data": {"v": 2, "op": "list", "id": "11111111-1111-4111-8111-000000000001"}}}]),
            json!([{"deliver_to_client": "nobody", "json": {"type": "session", "data": {"v": 1, "op": "list", "id": "11111111-1111-4111-8111-000000000001"}}}]),
            json!([{"expect": "c1", "match": {"op": "lease"}}]),
            json!([{"assert_client": {"seq": "${never_captured}"}}]),
        ] {
            assert!(
                run_scenario(&client_scenario(steps.clone()), None).is_err(),
                "{steps}"
            );
        }
        let mut f = fixture("runtime-epoch-and-sequence-ordering");
        f["setup"]["clients"][0]["colour"] = json!("red");
        assert!(run_scenario(&f, None).is_err());
        let mut f = fixture("runtime-epoch-and-sequence-ordering");
        f["setup"]["clients"][0]["upgraded"] = json!(true);
        assert!(run_scenario(&f, None).is_err(), "upgraded is gone (r6)");
        // A client scenario can't start holding a lease.
        let mut f = fixture("runtime-epoch-and-sequence-ordering");
        f["setup"]["clients"][0]["holds_lease_epoch"] = json!(1);
        assert!(run_scenario(&f, None).is_err());
        // Requests must come from the client's own attachment.
        let mut f = fixture("late-renew-reply-does-not-resurrect-control");
        f["steps"][0]["json"]["data"]["binding"]["attachment_gen"] =
            json!("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa");
        assert!(run_scenario(&f, None).is_err());
    }

    #[test]
    fn sent_list_counts_only_lists_the_client_machine_requested() {
        let list = json!({"type": "session", "data": {"v": 1, "op": "list",
            "id": "11111111-1111-4111-8111-000000000001"}});
        let steps = json!([{"send": "c1", "json": list}, {"assert_client": {"sent_list": false}}]);
        assert_eq!(
            run_scenario(&client_scenario(steps), None),
            Ok(Outcome::Passed)
        );
    }

    #[test]
    fn unexpected_messages_left_at_the_end_fail_a_host_scenario() {
        let mut f = fixture("takeover-moves-control-and-the-old-holder-becomes-a-viewer");
        let steps = f["steps"].as_array_mut().unwrap();
        let i = steps
            .iter()
            .rposition(|s| s.get("expect").is_some())
            .unwrap();
        steps.remove(i);
        let err = run_scenario(&f, Some(&fake_runtime)).unwrap_err();
        assert!(err.contains("unexpected message"), "{err}");
    }

    #[test]
    fn lookup_paths_index_and_count_arrays() {
        let v = json!({"a": [{"b": 1}, {"b": 2}], "c": null});
        assert_eq!(lookup(&v, "a.#"), Some(json!(2)));
        assert_eq!(lookup(&v, "a.1.b"), Some(json!(2)));
        assert_eq!(lookup(&v, "a.5"), None);
        assert_eq!(lookup(&v, "c"), Some(Value::Null));
        assert_eq!(lookup(&v, "d"), None);
    }

    #[test]
    fn substitution_replaces_captures_anywhere() {
        let vars = HashMap::from([("s".to_string(), json!("abc")), ("n".to_string(), json!(5))]);
        let mut v = json!({"a": "x-${s}-y", "b": ["${n}"], "c": {"d": "${s}"}});
        substitute(&mut v, &vars).unwrap();
        assert_eq!(v, json!({"a": "x-abc-y", "b": [5], "c": {"d": "abc"}}));
        assert!(substitute(&mut json!("${missing}"), &vars).is_err());
    }

    /// A scripted host: answers every session request with `error{busy}`,
    /// every other message with a terminal-v1 `exited`, and counts events, to
    /// exercise the host-side plumbing.
    struct EchoHost {
        out: Vec<(String, Envelope)>,
        events: u64,
        now: u64,
    }

    impl HostUnderTest for EchoHost {
        fn receive(&mut self, client: &str, msg: Result<Envelope, DecodeError>, _now: u64) {
            if let Ok(Envelope::Session(m)) = msg {
                self.out.push((
                    client.to_string(),
                    Envelope::Session(wire::SessionMessage {
                        id: "11111111-1111-4111-8111-00000000beef".into(),
                        re: Some(m.id),
                        op: Op::Error {
                            code: wire::ErrorCode::Busy,
                            detail: None,
                            revision: None,
                            controller: None,
                        },
                    }),
                ));
            } else if let Ok(Envelope::Family(_)) = msg {
                let exited = json!({"v": 1, "op": "exited", "terminal_id": "ses-aaaaaaaaaaaa",
                    "generation": "22222222-2222-4222-8222-222222222222", "status": "0"});
                self.out.push((
                    client.to_string(),
                    Envelope::Family(wire::FamilyMessage {
                        family: "terminal".into(),
                        data: Some(exited),
                        binding: None,
                        request: None,
                    }),
                ));
            }
        }
        fn advance(&mut self, now: u64) {
            self.now = now;
        }
        fn event(&mut self, _e: &HostEvent, _now: u64) -> Result<(), String> {
            self.events += 1;
            Ok(())
        }
        fn drain_outgoing(&mut self) -> Vec<(String, Envelope)> {
            std::mem::take(&mut self.out)
        }
        fn counter(&self, key: &str) -> Result<Value, String> {
            match key {
                "events" => Ok(json!(self.events)),
                "now" => Ok(json!(self.now)),
                "receipts_visible" => Ok(json!({"c1": 0, "c2": 3})),
                _ => Err(format!("unknown counter {key}")),
            }
        }
    }

    #[test]
    fn host_scenarios_dispatch_to_a_host_under_test() {
        let list = |id: &str| json!({"type": "session", "data": {"v": 1, "op": "list", "id": id}});
        let mut f = fixture("lease-expires-without-renewal");
        f["steps"] = json!([
            {"hold": {"to": "c1", "op": "error"}},
            {"send": "c1", "json": list("11111111-1111-4111-8111-000000000001")},
            {"expect_none": "c1", "for_ms": 10},
            {"send": "c1", "json": list("11111111-1111-4111-8111-000000000002")},
            {"expect": "c1", "match": {"re": "11111111-1111-4111-8111-000000000002"}, "capture": {"code": "code"}},
            {"deliver": "held"},
            {"expect": "c1", "match": {"op": "error", "code": "${code}", "re": "11111111-1111-4111-8111-000000000001"}},
            {"local_input": "ses-aaaaaaaaaaaa", "bytes": "eA=="},
            {"restart_runtime": {"runtime_gen": "99999999-9999-4999-8999-999999999999", "runtime_epoch": 8}},
            {"assert": {"events": 2, "now": 10, "receipts_visible": {"c2": 3}}}
        ]);
        let factory = |_: &Setup| -> Result<Box<dyn HostUnderTest>, String> {
            Ok(Box::new(EchoHost {
                out: vec![],
                events: 0,
                now: 0,
            }))
        };
        assert_eq!(run_scenario(&f, Some(&factory)), Ok(Outcome::Passed));
        assert_eq!(run_scenario(&f, None), Ok(Outcome::Skipped));

        for bad in [
            json!({"assert": {"events": 3}}),
            json!({"assert": {"nope": 1}}),
            json!({"assert": {"after": "labels belong in note"}}),
            json!({"expect": "c1", "match": {"op": "lease"}}),
            json!({"expect_all": {"op": "error"}}),
        ] {
            let mut g = f.clone();
            g["steps"].as_array_mut().unwrap().push(bad.clone());
            assert!(run_scenario(&g, Some(&factory)).is_err(), "{bad}");
        }
    }

    #[test]
    fn expect_selects_the_next_message_of_its_type_and_op() {
        let list = json!({"type": "session", "data": {"v": 1, "op": "list",
            "id": "11111111-1111-4111-8111-000000000001"}});
        let beat = json!({"type": "heartbeat", "data": {"ts": 1}});
        let factory = |_: &Setup| -> Result<Box<dyn HostUnderTest>, String> {
            Ok(Box::new(EchoHost {
                out: vec![],
                events: 0,
                now: 0,
            }))
        };
        let run = |steps: Value| {
            let mut f = fixture("lease-expires-without-renewal");
            f["steps"] = steps;
            run_scenario(&f, Some(&factory))
        };
        // Queued: terminal exited, then session error. Each expect picks its own.
        let base = json!([{"send": "c1", "json": beat}, {"send": "c1", "json": list}]);
        let with = |extra: Value| {
            let mut steps = base.clone();
            steps
                .as_array_mut()
                .unwrap()
                .extend(extra.as_array().unwrap().iter().cloned());
            steps
        };
        assert_eq!(
            run(with(json!([
                {"expect": "c1", "match": {"op": "error", "code": "busy"}},
                {"expect": "c1", "type": "terminal", "match": {"status": "0"}},
                {"expect_none": "c1", "for_ms": 1}
            ]))),
            Ok(Outcome::Passed)
        );
        assert_eq!(
            run(with(json!([
                {"expect": "c1", "type": "session", "match": {"code": "busy"}},
                {"expect": "c1", "match": {"op": "exited"}}
            ]))),
            Ok(Outcome::Passed)
        );
        // Without a selector the very next message is taken.
        assert_eq!(
            run(with(json!([{"expect": "c1", "match": {"op": "exited"}},
                {"expect": "c1", "match": {"code": "busy"}}]))),
            Ok(Outcome::Passed)
        );
        for bad in [
            // The selected message must match fully.
            json!([{"expect": "c1", "match": {"op": "error", "code": "forbidden"}}]),
            json!([{"expect": "c1", "type": "terminal", "match": {"op": "error"}}]),
            // Without a selector the next message is the terminal one.
            json!([{"expect": "c1", "match": {"code": "busy"}}]),
            // expect_none sees every type.
            json!([{"expect": "c1", "match": {"op": "error"}}, {"expect_none": "c1", "for_ms": 1}]),
            json!([{"expect": "c1", "type": 7}]),
        ] {
            assert!(run(with(bad.clone())).is_err(), "{bad}");
        }
    }
}
