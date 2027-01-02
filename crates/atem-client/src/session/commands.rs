//! The messages of the owner's commands (session-v1 R9.19), feature
//! [`COMMANDS_FEATURE`] (`host.commands`). The statement a run and the switch
//! are signed with is [`crate::commands`].
//!
//! | Request ([`CommandsRequest`]) | Answer |
//! |---|---|
//! | `commands_set {id, on, statement?, signature?}` | `commands {re, on}` ([`Commands`]) |
//! | `command_open {id, session_id}` | `command_runs {re, session_id, runs}` ([`CommandRuns`]) |
//! | `command_run {id, statement, signature}` | `command {re, session_id, run}` ([`CommandChanged`]) |
//! | `command_stop {id, session_id, run_id}` | `command {re, session_id, run}` |
//! | `command_read {id, session_id, run_id, from}` | `command_text {re, run_id, from, text, next}` ([`CommandText`]) |
//!
//! A `!` command of the chat has no message here: it is a prompt submit that
//! carries its statement ([`read_chat_command`]).
//!
//! `commands` and `command` also come with no `re`, as events. Every message
//! has an `id` of its own. Who may send them:
//! [`crate::principal::Need::Command`], then [`crate::commands::check_rights`]
//! or [`crate::commands::verify_command`] at the host's committed head.
//!
//! Vectors: `designs/protocol/fixtures/session/commands-v1.json`.
use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use super::framing::has_control;
use super::keys::{exact, read_data, session, uuid};
use super::wire::{COMMAND_FIELD, FILES_FIELD, is_session_id, is_uuid_v4};
use crate::account_key::SignedStatement;
use crate::canonical::MAX_SAFE_INTEGER;
use crate::commands::{
    CHAT_NEEDS_CONFIRMATION, CHAT_NEVER_WAITS, CHAT_NO_FILES, Command, CommandKind,
    MAX_STATEMENT_BYTES, check_chat_text, check_text,
};
use crate::membership::entry::id_ok;

/// The feature a host lists in its welcome when it serves these requests.
/// Whether commands are on is the `commands` event's to say.
pub const COMMANDS_FEATURE: &str = "host.commands";

/// A session's list has at most this many runs.
pub const MAX_RUNS: usize = 20;

/// A `command_text` has at most this many bytes of text.
pub const MAX_READ_BYTES: usize = 64 * 1024;

/// Whether a host whose welcome lists `features` serves these requests. The
/// client core sends none to a host without it ("host feature not
/// available").
pub fn commands_allowed(features: &[String]) -> bool {
    features.iter().any(|f| f == COMMANDS_FEATURE)
}

fn text<'a>(o: &'a Map<String, Value>, key: &'static str) -> Result<&'a str, &'static str> {
    o.get(key).and_then(Value::as_str).ok_or(key)
}

fn session_id(o: &Map<String, Value>) -> Result<String, &'static str> {
    Ok(Some(text(o, "session_id")?)
        .filter(|id| is_session_id(id))
        .ok_or("session_id")?
        .to_owned())
}

/// A `session_id` that may be `null`.
fn session_or_none(o: &Map<String, Value>) -> Result<Option<String>, &'static str> {
    match o.get("session_id") {
        Some(Value::Null) => Ok(None),
        _ => session_id(o).map(Some),
    }
}

/// A JSON integer, 0 to 2^53-1.
fn number(o: &Map<String, Value>, key: &'static str) -> Result<u64, &'static str> {
    o.get(key)
        .and_then(Value::as_u64)
        .filter(|n| *n <= MAX_SAFE_INTEGER)
        .ok_or(key)
}

/// `re`, absent in an event.
fn re_or_none(o: &Map<String, Value>) -> Result<Option<String>, &'static str> {
    o.contains_key("re").then(|| uuid(o, "re")).transpose()
}

// ------------------------------------------------------------ requests

/// One request (C→H), its `id` a UUID v4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandsRequest {
    /// `commands_set`: the switch. Turning it on is signed, a statement of
    /// kind `on`; `None` turns it off.
    Set {
        id: String,
        on: Option<SignedStatement>,
    },
    /// `command_open`: the runs of a session, and its events from then on on
    /// this connection. It replaces the one before; `None` ends it.
    Open {
        id: String,
        session_id: Option<String>,
    },
    /// `command_run`: a statement of kind `run`, which says all there is.
    Run { id: String, signed: SignedStatement },
    /// `command_stop`.
    Stop {
        id: String,
        session_id: String,
        run_id: String,
    },
    /// `command_read`: the output from the byte `from` on.
    Read {
        id: String,
        session_id: String,
        run_id: String,
        from: u64,
    },
}

/// `statement` and `signature` of a message, and what the statement says:
/// one of kind `kind`. Its signature is [`crate::commands::verify_command`]'s
/// to judge.
fn signed(
    o: &Map<String, Value>,
    kind: &str,
    other: &'static str,
) -> Result<SignedStatement, &'static str> {
    const MAX_TEXT: usize = MAX_STATEMENT_BYTES.div_ceil(3) * 4;
    let bytes = |key: &'static str| {
        Some(text(o, key)?)
            .filter(|t| t.len() <= MAX_TEXT)
            .and_then(|t| STANDARD.decode(t).ok())
            .ok_or(key)
    };
    let signed = SignedStatement {
        statement: bytes("statement")?,
        signature: bytes("signature")?,
    };
    if Command::parse(&signed.statement)?.kind.as_str() != kind {
        return Err(other);
    }
    Ok(signed)
}

/// The rules of a prompt submit that is a `!` command, whoever sent it: one
/// whose text is ([`crate::commands::is_chat_command`]), or whose `payload`
/// carries a `command`. `deliver`: the submit has one. `own_device`: it came
/// from one of the owner's devices, which signs every one; a service or a
/// browser grant has nobody to ask and sends the prompt alone.
///
/// The statement, for [`crate::commands::verify_chat_command`]. `Err` is the
/// first rule broken, the `detail` of the `invalid_request`: no `command`, the
/// text ([`crate::commands::check_chat_text`]), `files`, `deliver`, then the
/// statement's own.
pub fn read_chat_command(
    payload: &Value,
    deliver: bool,
    own_device: bool,
) -> Result<Option<SignedStatement>, &'static str> {
    let command = payload.get(COMMAND_FIELD);
    if own_device && command.is_none() {
        return Err(CHAT_NEEDS_CONFIRMATION);
    }
    check_chat_text(payload["text"].as_str().ok_or("text")?)?;
    if payload.get(FILES_FIELD).is_some() {
        return Err(CHAT_NO_FILES);
    }
    if deliver {
        return Err(CHAT_NEVER_WAITS);
    }
    let Some(command) = command else {
        return Ok(None);
    };
    let command = command.as_object().filter(|c| c.len() == 2);
    let command = command.ok_or(COMMAND_FIELD)?;
    signed(command, "chat", "the statement's kind isn't chat").map(Some)
}

impl CommandsRequest {
    pub fn id(&self) -> &str {
        match self {
            CommandsRequest::Set { id, .. }
            | CommandsRequest::Open { id, .. }
            | CommandsRequest::Run { id, .. }
            | CommandsRequest::Stop { id, .. }
            | CommandsRequest::Read { id, .. } => id,
        }
    }

    pub const fn op(&self) -> &'static str {
        match self {
            CommandsRequest::Set { .. } => "commands_set",
            CommandsRequest::Open { .. } => "command_open",
            CommandsRequest::Run { .. } => "command_run",
            CommandsRequest::Stop { .. } => "command_stop",
            CommandsRequest::Read { .. } => "command_read",
        }
    }

    /// Whether `op` is one of these requests'.
    pub fn is_op(op: &str) -> bool {
        matches!(
            op,
            "commands_set" | "command_open" | "command_run" | "command_stop" | "command_read"
        )
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        let mut data = json!({"v": 1, "op": self.op(), "id": self.id()});
        let mut sign = |signed: &SignedStatement| {
            data["statement"] = json!(STANDARD.encode(&signed.statement));
            data["signature"] = json!(STANDARD.encode(&signed.signature));
        };
        match self {
            CommandsRequest::Set { on, .. } => {
                if let Some(signed) = on {
                    sign(signed);
                }
                data["on"] = json!(on.is_some());
            }
            CommandsRequest::Open { session_id, .. } => data["session_id"] = json!(session_id),
            CommandsRequest::Run { signed, .. } => sign(signed),
            CommandsRequest::Stop {
                session_id, run_id, ..
            } => {
                data["session_id"] = json!(session_id);
                data["run_id"] = json!(run_id);
            }
            CommandsRequest::Read {
                session_id,
                run_id,
                from,
                ..
            } => {
                data["session_id"] = json!(session_id);
                data["run_id"] = json!(run_id);
                data["from"] = json!(from);
            }
        }
        session(data)
    }

    /// Reads a received plaintext, strictly: one of the five, exactly its
    /// fields, a statement by its reader's rules and of the request's kind.
    /// `Err` is the reason, fit for the error's `detail`: the field that
    /// breaks its rule (`fields` for a missing or an unknown one), or the
    /// statement's reason.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not a host.commands message";
        let o = read_data(plain, SHAPE)?;
        let op = o.get("op").and_then(Value::as_str).ok_or(SHAPE)?;
        let on = o.get("on") == Some(&Value::Bool(true));
        let keys: &[&str] = match op {
            "commands_set" if on => &["id", "on", "statement", "signature"],
            "commands_set" => &["id", "on"],
            "command_open" => &["id", "session_id"],
            "command_run" => &["id", "statement", "signature"],
            "command_stop" => &["id", "session_id", "run_id"],
            "command_read" => &["id", "session_id", "run_id", "from"],
            _ => return Err(SHAPE),
        };
        exact(&o, op, keys).ok_or("fields")?;
        let id = uuid(&o, "id")?;
        Ok(match op {
            "commands_set" => CommandsRequest::Set {
                id,
                on: match o["on"].as_bool().ok_or("on")? {
                    true => Some(signed(&o, "on", "the statement's kind isn't on")?),
                    false => None,
                },
            },
            "command_open" => CommandsRequest::Open {
                id,
                session_id: session_or_none(&o)?,
            },
            "command_run" => CommandsRequest::Run {
                id,
                signed: signed(&o, "run", "the statement's kind isn't run")?,
            },
            "command_stop" => CommandsRequest::Stop {
                id,
                session_id: session_id(&o)?,
                run_id: uuid(&o, "run_id")?,
            },
            _ => CommandsRequest::Read {
                id,
                session_id: session_id(&o)?,
                run_id: uuid(&o, "run_id")?,
                from: number(&o, "from")?,
            },
        })
    }

    /// Whether it only stops something: a run, or all of them with the
    /// switch.
    pub fn only_stops(&self) -> bool {
        matches!(
            self,
            CommandsRequest::Stop { .. } | CommandsRequest::Set { on: None, .. }
        )
    }
}

// ---------------------------------------------------------- the switch

/// `commands{id, re?, on}` (H→C): whether commands are on at this host. An
/// event after the first `sessions` and at each change, and the answer to
/// `commands_set`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commands {
    pub id: String,
    pub re: Option<String>,
    pub on: bool,
}

impl Commands {
    /// The host's message (a fresh `id`), the answer to `re` or an event.
    pub fn new(re: Option<&str>, on: bool) -> Self {
        Commands {
            id: crate::session::new_id(),
            re: re.map(str::to_owned),
            on,
        }
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        let mut data = json!({"v": 1, "op": "commands", "id": self.id, "on": self.on});
        if let Some(re) = &self.re {
            data["re"] = json!(re);
        }
        session(data)
    }

    /// Reads a `commands`' `data`: exactly its fields. `Err` names the one
    /// that breaks its rule (`fields` for a missing or an unknown one), as in
    /// every reader below.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        let re = re_or_none(o)?;
        let keys: &[&str] = match re {
            Some(_) => &["id", "re", "on"],
            None => &["id", "on"],
        };
        exact(o, "commands", keys).ok_or("fields")?;
        Ok(Commands {
            id: uuid(o, "id")?,
            re,
            on: o["on"].as_bool().ok_or("on")?,
        })
    }

    /// Whether this answers `request`: a `commands_set`, its `id` echoed.
    pub fn answers(&self, request: &CommandsRequest) -> bool {
        matches!(request, CommandsRequest::Set { id, .. } if self.re.as_ref() == Some(id))
    }
}

// --------------------------------------------------------------- a run

/// How a run stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    Running,
    /// It ended by itself, with this exit code.
    Exited(u8),
    /// Somebody stopped it.
    Stopped,
    /// It was stopped after 30 minutes.
    TimedOut,
    /// It couldn't be started.
    Failed,
}

impl RunState {
    pub const fn as_str(self) -> &'static str {
        match self {
            RunState::Running => "running",
            RunState::Exited(_) => "exited",
            RunState::Stopped => "stopped",
            RunState::TimedOut => "timed_out",
            RunState::Failed => "failed",
        }
    }

    /// The exit code, of a run that exited.
    pub const fn exit_code(self) -> Option<u8> {
        match self {
            RunState::Exited(code) => Some(code),
            _ => None,
        }
    }
}

/// A run as it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub run_id: String,
    /// The device it came from.
    pub device_id: String,
    /// The command.
    pub text: String,
    /// The host's clock, in ms: only for the time of day.
    pub started_at: u64,
    /// `None` while it runs.
    pub ended_at: Option<u64>,
    /// How long it has run, or took, in ms, by the host's monotonic clock.
    pub elapsed_ms: u64,
    pub state: RunState,
    /// How many bytes of output there were so far.
    pub size: u64,
}

impl Run {
    fn to_json(&self) -> Value {
        json!({
            "run_id": self.run_id, "device_id": self.device_id, "text": self.text,
            "started_at": self.started_at, "ended_at": self.ended_at,
            "elapsed_ms": self.elapsed_ms, "state": self.state.as_str(),
            "exit_code": self.state.exit_code(), "size": self.size,
        })
    }

    /// Exactly its nine fields: `exit_code` a number from 0 to 255 with
    /// `exited` and `null` otherwise, `ended_at` `null` exactly with
    /// `running`.
    fn from_json(value: &Value) -> Result<Run, &'static str> {
        const KEYS: [&str; 9] = [
            "run_id",
            "device_id",
            "text",
            "started_at",
            "ended_at",
            "elapsed_ms",
            "state",
            "exit_code",
            "size",
        ];
        let o = value.as_object().ok_or("run")?;
        if o.len() != KEYS.len() || KEYS.iter().any(|key| !o.contains_key(*key)) {
            return Err("run");
        }
        let exit_code = match &o["exit_code"] {
            Value::Null => None,
            value => Some(
                value
                    .as_u64()
                    .and_then(|n| u8::try_from(n).ok())
                    .ok_or("exit_code")?,
            ),
        };
        let state = match (text(o, "state")?, exit_code) {
            ("exited", Some(code)) => RunState::Exited(code),
            ("exited", None) => return Err("exit_code"),
            ("running", None) => RunState::Running,
            ("stopped", None) => RunState::Stopped,
            ("timed_out", None) => RunState::TimedOut,
            ("failed", None) => RunState::Failed,
            ("running" | "stopped" | "timed_out" | "failed", Some(_)) => return Err("exit_code"),
            _ => return Err("state"),
        };
        let ended_at = match &o["ended_at"] {
            Value::Null => None,
            _ => Some(number(o, "ended_at")?),
        };
        if ended_at.is_none() != (state == RunState::Running) {
            return Err("ended_at");
        }
        Ok(Run {
            run_id: uuid(o, "run_id")?,
            device_id: Some(text(o, "device_id")?)
                .filter(|id| id_ok(id))
                .ok_or("device_id")?
                .to_owned(),
            text: Some(text(o, "text")?)
                .filter(|text| check_text(text).is_ok())
                .ok_or("text")?
                .to_owned(),
            started_at: number(o, "started_at")?,
            ended_at,
            elapsed_ms: number(o, "elapsed_ms")?,
            state,
            size: number(o, "size")?,
        })
    }
}

/// `command{id, re?, session_id, run}` (H→C): the answer to `command_run`
/// and `command_stop`, and an event when a run starts, has new output and
/// ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandChanged {
    pub id: String,
    pub re: Option<String>,
    pub session_id: String,
    pub run: Run,
}

impl CommandChanged {
    /// The host's message (a fresh `id`), the answer to `re` or an event.
    /// `Err` names the field a reader would refuse, which closes its channel.
    pub fn new(re: Option<&str>, session_id: &str, run: Run) -> Result<Self, &'static str> {
        let message = CommandChanged {
            id: crate::session::new_id(),
            re: re.map(str::to_owned),
            session_id: session_id.to_owned(),
            run,
        };
        CommandChanged::from_data(&message.to_json()["data"])
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        let mut data = json!({
            "v": 1, "op": "command", "id": self.id, "session_id": self.session_id,
            "run": self.run.to_json(),
        });
        if let Some(re) = &self.re {
            data["re"] = json!(re);
        }
        session(data)
    }

    /// Reads a `command`'s `data`: exactly its fields.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        let re = re_or_none(o)?;
        let keys: &[&str] = match re {
            Some(_) => &["id", "re", "session_id", "run"],
            None => &["id", "session_id", "run"],
        };
        exact(o, "command", keys).ok_or("fields")?;
        Ok(CommandChanged {
            id: uuid(o, "id")?,
            re,
            session_id: session_id(o)?,
            run: Run::from_json(&o["run"])?,
        })
    }

    /// Whether this answers `request`, its `id` echoed: a `command_run` with
    /// the run its statement says, its text and the device that signed it; or
    /// a `command_stop` with the run it names.
    pub fn answers(&self, request: &CommandsRequest) -> bool {
        if self.re.as_deref() != Some(request.id()) {
            return false;
        }
        match request {
            CommandsRequest::Run { signed, .. } => match Command::parse(&signed.statement) {
                Ok(Command {
                    signer,
                    run_id,
                    kind: CommandKind::Run(asked),
                    ..
                }) => {
                    asked.session_id == self.session_id
                        && run_id == self.run.run_id
                        && asked.text == self.run.text
                        && signer == self.run.device_id
                }
                _ => false,
            },
            CommandsRequest::Stop {
                session_id, run_id, ..
            } => *session_id == self.session_id && *run_id == self.run.run_id,
            _ => false,
        }
    }
}

/// `command_runs{id, re, session_id, runs}` (H→C): a session's runs, the
/// oldest first. The answer to `command_open`; to one with no session, no
/// session and no runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandRuns {
    pub id: String,
    pub re: String,
    pub session_id: Option<String>,
    pub runs: Vec<Run>,
}

impl CommandRuns {
    /// The host's answer to the `command_open` `re` (a fresh `id`).
    pub fn new(re: &str, session_id: Option<&str>, runs: Vec<Run>) -> Result<Self, &'static str> {
        let message = CommandRuns {
            id: crate::session::new_id(),
            re: re.to_owned(),
            session_id: session_id.map(str::to_owned),
            runs,
        };
        CommandRuns::from_data(&message.to_json()["data"])
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "command_runs", "id": self.id, "re": self.re,
            "session_id": self.session_id,
            "runs": self.runs.iter().map(Run::to_json).collect::<Vec<_>>(),
        }))
    }

    /// Reads a `command_runs`' `data`: exactly its fields, at most
    /// [`MAX_RUNS`] runs, each `run_id` once.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(o, "command_runs", &["id", "re", "session_id", "runs"]).ok_or("fields")?;
        let session_id = session_or_none(o)?;
        let runs = o["runs"]
            .as_array()
            .filter(|runs| runs.len() <= MAX_RUNS)
            .filter(|runs| session_id.is_some() || runs.is_empty())
            .ok_or("runs")?
            .iter()
            .map(Run::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        let ids: BTreeSet<&String> = runs.iter().map(|run| &run.run_id).collect();
        if ids.len() != runs.len() {
            return Err("runs");
        }
        Ok(CommandRuns {
            id: uuid(o, "id")?,
            re: uuid(o, "re")?,
            session_id,
            runs,
        })
    }

    /// Whether this answers `request`: a `command_open`, its `id` echoed,
    /// with its session.
    pub fn answers(&self, request: &CommandsRequest) -> bool {
        matches!(request, CommandsRequest::Open { id, session_id }
            if *id == self.re && *session_id == self.session_id)
    }
}

// --------------------------------------------------------------- output

/// `command_text{id, re, run_id, from, text, next}` (H→C), the answer to
/// `command_read`: a run's output from the byte `from` to the byte `next`.
/// Both count bytes of UTF-8 in the whole output. When `from` is higher than
/// the one asked for, the bytes between were left out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandText {
    pub id: String,
    pub re: String,
    pub run_id: String,
    pub from: u64,
    pub text: String,
    /// `from` and the length of `text`: what to ask with next.
    pub next: u64,
}

impl CommandText {
    /// The host's answer to the `command_read` `re` (a fresh `id`): `text`,
    /// which starts at `from`.
    pub fn new(re: &str, run_id: &str, from: u64, text: String) -> Result<Self, &'static str> {
        if text.len() > MAX_READ_BYTES || has_control(&text) {
            return Err("text");
        }
        if !is_uuid_v4(re) {
            return Err("re");
        }
        if !is_uuid_v4(run_id) {
            return Err("run_id");
        }
        Ok(CommandText {
            id: crate::session::new_id(),
            re: re.to_owned(),
            run_id: run_id.to_owned(),
            from,
            next: from
                .checked_add(text.len() as u64)
                .filter(|next| *next <= MAX_SAFE_INTEGER)
                .ok_or("next")?,
            text,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "command_text", "id": self.id, "re": self.re,
            "run_id": self.run_id, "from": self.from, "text": self.text, "next": self.next,
        }))
    }

    /// Reads a `command_text`'s `data`: exactly its fields, at most
    /// [`MAX_READ_BYTES`] of text with no control character but line feed and
    /// tab, `next` its end.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(
            o,
            "command_text",
            &["id", "re", "run_id", "from", "text", "next"],
        )
        .ok_or("fields")?;
        let read = CommandText::new(
            &uuid(o, "re")?,
            &uuid(o, "run_id")?,
            number(o, "from")?,
            text(o, "text")?.to_owned(),
        )?;
        if number(o, "next")? != read.next {
            return Err("next");
        }
        Ok(CommandText {
            id: uuid(o, "id")?,
            ..read
        })
    }

    /// Whether this answers `request`: a `command_read`, its `id` echoed, of
    /// the same run, from the byte it asked for or a later one.
    pub fn answers(&self, request: &CommandsRequest) -> bool {
        matches!(request, CommandsRequest::Read { id, run_id, from, .. }
            if *id == self.re && *run_id == self.run_id && *from <= self.from)
    }
}
