//! A host's credentials over a custodian's r9 channel
//! (designs/credentials.md "Requests", "Unlock"), feature
//! [`CREDS_FEATURE`] (`host.creds`), which a host with a pinned device list
//! puts in every welcome:
//!
//! | Request ([`CredsRequest`]) | Answer |
//! |---|---|
//! | `cred_requests {id}` | `cred_requests_result {re, requests}` ([`CredRequestsResult`]): the open access requests, oldest first, at most 64 |
//! | `cred_answer {id, request_id, answer}` | `cred_answer_result {re, request_id, outcome}` ([`CredAnswerResult`]): `recorded`, or `ended` for a request that already has an answer or has ended |
//! | `host_lock {id, lock}` | `host_lock_result {re, counter}` ([`HostLockResult`]): the counter of the newest lock statement the host applied |
//! | `unlock_begin {id}` | `unlock_pending`, as `unlock_get` gets it ([`super::unlock::UnlockPending`]): the unlock for the whole host, `by: person`, opened now or open already |
//!
//! Each request has a fresh `id`, each answer carries `re` and an `id` of
//! its own, as every session message.
//!
//! **Who may call them** is `unlock_get`'s rule: a native member
//! ([`crate::principal::Need::Unlock`], the channel's check), then a
//! custodian at the host's committed head ([`super::unlock::may_unlock`]).
//! The host refuses in `unlock_get`'s order ([`CredsError`]): the channel's
//! check, `unsupported_version` on a host without the feature,
//! `invalid_request` ([`CredsRequest::decode`]), `forbidden`, and
//! `stale_target` last (`unlock_begin` on a host that is `unlocked`).
//!
//! `lock` is a lock statement as it travels
//! ([`crate::account_key::SignedStatement`]); the reader takes its shape
//! only: the statement is the host's to check
//! ([`crate::credentials::verify_host_lock_for_host`]).
//!
//! **The host's lock state** ([`CredState`], "Lock states") is no request's
//! answer: a host puts it in every welcome to a native member and sends each
//! attached one `cred_changed {id, cred}` ([`CredChanged`]) when it changes.
//!
//! Vectors: `designs/protocol/fixtures/credentials/cred-requests-v1.json`.
use serde_json::{Map, Value, json};

use super::keys::{exact, read_data, session, uuid};
use super::unlock::UnlockPending;
use crate::account_key::SignedStatement;
use crate::canonical::{MAX_SAFE_INTEGER, jcs};
use crate::credentials::names::service_ok;
use crate::credentials::{CredRequest, Reference, tools};
use crate::membership::entry::id_ok;
use crate::membership::groups::group_id_ok;
use crate::session::r9::{SessionError, code};
use crate::session::wire::{is_session_id, is_uuid_v4};
use std::collections::BTreeSet;

/// The feature a host lists in its welcome when it serves these ops.
pub const CREDS_FEATURE: &str = "host.creds";

/// A `cred_requests_result` carries at most this many requests.
pub const MAX_REQUESTS: usize = 64;

/// Whether a host whose welcome lists `features` serves these ops. The
/// client core sends none to a host without it ("host feature not
/// available").
pub fn creds_allowed(features: &[String]) -> bool {
    features.iter().any(|f| f == CREDS_FEATURE)
}

// ------------------------------------------------------------ requests

/// `cred_answer.answer`: where the manager wrote the credential, or its
/// denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredAnswer {
    /// A row in the host's scope for the asking session.
    Session,
    Repo,
    Group,
    Host,
    /// Every host.
    Global,
    Denied,
}

impl CredAnswer {
    pub const ALL: [CredAnswer; 6] = [
        CredAnswer::Session,
        CredAnswer::Repo,
        CredAnswer::Group,
        CredAnswer::Host,
        CredAnswer::Global,
        CredAnswer::Denied,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CredAnswer::Session => "session",
            CredAnswer::Repo => "repo",
            CredAnswer::Group => "group",
            CredAnswer::Host => "host",
            CredAnswer::Global => "global",
            CredAnswer::Denied => "denied",
        }
    }

    /// Exactly one of the six.
    pub fn of_str(answer: &str) -> Option<CredAnswer> {
        CredAnswer::ALL.into_iter().find(|a| a.as_str() == answer)
    }
}

/// One request under `host.creds` (C→H), its `id` a UUID v4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredsRequest {
    /// `cred_requests`: the open access requests.
    Requests { id: String },
    /// `cred_answer`: the owner's answer to one, after the manager's write
    /// is at the Station.
    Answer {
        id: String,
        request_id: String,
        answer: CredAnswer,
    },
    /// `host_lock`: a signed lock statement for the host.
    HostLock { id: String, lock: SignedStatement },
    /// `unlock_begin`: open an unlock of the whole host for a person.
    UnlockBegin { id: String },
}

impl CredsRequest {
    pub fn id(&self) -> &str {
        match self {
            CredsRequest::Requests { id }
            | CredsRequest::Answer { id, .. }
            | CredsRequest::HostLock { id, .. }
            | CredsRequest::UnlockBegin { id } => id,
        }
    }

    pub const fn op(&self) -> &'static str {
        match self {
            CredsRequest::Requests { .. } => "cred_requests",
            CredsRequest::Answer { .. } => "cred_answer",
            CredsRequest::HostLock { .. } => "host_lock",
            CredsRequest::UnlockBegin { .. } => "unlock_begin",
        }
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        let mut data = Map::new();
        data.insert("v".into(), json!(1));
        data.insert("op".into(), json!(self.op()));
        data.insert("id".into(), json!(self.id()));
        match self {
            CredsRequest::Requests { .. } | CredsRequest::UnlockBegin { .. } => {}
            CredsRequest::Answer {
                request_id, answer, ..
            } => {
                data.insert("request_id".into(), json!(request_id));
                data.insert("answer".into(), json!(answer.as_str()));
            }
            CredsRequest::HostLock { lock, .. } => {
                data.insert("lock".into(), lock.to_json());
            }
        }
        session(Value::Object(data))
    }

    /// Reads a received plaintext, strictly: one of the four ops, exactly
    /// its fields. `Err` is a short reason, fit for the error's `detail`.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not a host.creds message";
        let data = read_data(plain, SHAPE)?;
        let op = data.get("op").and_then(Value::as_str).ok_or(SHAPE)?;
        let (keys, shape): (&[&str], _) = match op {
            "cred_requests" => (&["id"], "not a cred_requests message"),
            "cred_answer" => (&["id", "request_id", "answer"], "not a cred_answer message"),
            "host_lock" => (&["id", "lock"], "not a host_lock message"),
            "unlock_begin" => (&["id"], "not an unlock_begin message"),
            _ => return Err(SHAPE),
        };
        exact(&data, op, keys).ok_or(shape)?;
        let id = uuid(&data, "id").map_err(|_| shape)?;
        Ok(match op {
            "cred_requests" => CredsRequest::Requests { id },
            "cred_answer" => CredsRequest::Answer {
                id,
                request_id: uuid(&data, "request_id").map_err(|_| shape)?,
                answer: data["answer"]
                    .as_str()
                    .and_then(CredAnswer::of_str)
                    .ok_or(shape)?,
            },
            "host_lock" => CredsRequest::HostLock {
                id,
                lock: SignedStatement::from_json(&data["lock"]).map_err(|_| shape)?,
            },
            _ => CredsRequest::UnlockBegin { id },
        })
    }
}

// ------------------------------------------------------------- answers

/// The host's own `id` for an answer to `re`.
fn answering(re: &str) -> Result<(String, String), &'static str> {
    if !is_uuid_v4(re) {
        return Err("re");
    }
    Ok((crate::session::new_id(), re.to_owned()))
}

/// `cred_requests_result` (H→C): the open access requests, oldest first by
/// `created_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredRequestsResult {
    pub id: String,
    /// The `id` of the `cred_requests` it answers.
    pub re: String,
    pub requests: Vec<CredRequest>,
}

impl CredRequestsResult {
    /// The host's answer to the `cred_requests` `re` (a fresh `id`).
    /// Refused as the reader refuses: more than 64 requests, not oldest
    /// first, one outside its rules.
    pub fn new(re: &str, requests: Vec<CredRequest>) -> Result<Self, &'static str> {
        let (id, re) = answering(re)?;
        let ordered = requests
            .windows(2)
            .all(|pair| pair[0].created_at <= pair[1].created_at);
        if requests.len() > MAX_REQUESTS
            || !ordered
            || requests.iter().any(|request| request.check().is_err())
        {
            return Err("requests");
        }
        Ok(CredRequestsResult { id, re, requests })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "cred_requests_result", "id": self.id, "re": self.re,
            "requests": self.requests.iter().map(CredRequest::to_json).collect::<Vec<_>>(),
        }))
    }

    /// Reads a `cred_requests_result`'s `data`: exactly its fields.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(o, "cred_requests_result", &["id", "re", "requests"]).ok_or("fields")?;
        let id = uuid(o, "id")?;
        let requests = o["requests"]
            .as_array()
            .filter(|requests| requests.len() <= MAX_REQUESTS)
            .ok_or("requests")?
            .iter()
            .map(|request| CredRequest::from_json(request).map_err(|_| "requests"))
            .collect::<Result<Vec<_>, _>>()?;
        let read = CredRequestsResult::new(&uuid(o, "re")?, requests)?;
        Ok(CredRequestsResult { id, ..read })
    }

    /// Whether this answers `request`: a `cred_requests`, its `id` echoed.
    pub fn answers(&self, request: &CredsRequest) -> bool {
        matches!(request, CredsRequest::Requests { id } if *id == self.re)
    }
}

/// `cred_answer_result.outcome`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredAnswerOutcome {
    /// The first answer of an open request: it stays.
    Recorded,
    /// The request already had an answer, or had ended.
    Ended,
}

impl CredAnswerOutcome {
    pub const ALL: [CredAnswerOutcome; 2] = [CredAnswerOutcome::Recorded, CredAnswerOutcome::Ended];

    pub const fn as_str(self) -> &'static str {
        match self {
            CredAnswerOutcome::Recorded => "recorded",
            CredAnswerOutcome::Ended => "ended",
        }
    }

    /// Exactly one of the two.
    pub fn of_str(outcome: &str) -> Option<CredAnswerOutcome> {
        CredAnswerOutcome::ALL
            .into_iter()
            .find(|o| o.as_str() == outcome)
    }
}

/// `cred_answer_result` (H→C): what the host did with one `cred_answer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredAnswerResult {
    pub id: String,
    /// The `id` of the `cred_answer` it answers.
    pub re: String,
    pub request_id: String,
    pub outcome: CredAnswerOutcome,
}

impl CredAnswerResult {
    /// The host's answer to the `cred_answer` `re` (a fresh `id`).
    pub fn new(
        re: &str,
        request_id: &str,
        outcome: CredAnswerOutcome,
    ) -> Result<Self, &'static str> {
        let (id, re) = answering(re)?;
        if !is_uuid_v4(request_id) {
            return Err("request_id");
        }
        Ok(CredAnswerResult {
            id,
            re,
            request_id: request_id.to_owned(),
            outcome,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "cred_answer_result", "id": self.id, "re": self.re,
            "request_id": self.request_id, "outcome": self.outcome.as_str(),
        }))
    }

    /// Reads a `cred_answer_result`'s `data`: exactly its fields.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(
            o,
            "cred_answer_result",
            &["id", "re", "request_id", "outcome"],
        )
        .ok_or("fields")?;
        Ok(CredAnswerResult {
            id: uuid(o, "id")?,
            re: uuid(o, "re")?,
            request_id: uuid(o, "request_id")?,
            outcome: o["outcome"]
                .as_str()
                .and_then(CredAnswerOutcome::of_str)
                .ok_or("outcome")?,
        })
    }

    /// Whether this answers `request`: a `cred_answer`, its `id` echoed, the
    /// same access request.
    pub fn answers(&self, request: &CredsRequest) -> bool {
        matches!(request, CredsRequest::Answer { id, request_id, .. }
            if *id == self.re && *request_id == self.request_id)
    }
}

/// `host_lock_result` (H→C): the counter of the newest lock statement the
/// host applied: the sent one's, or a higher one it had applied before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLockResult {
    pub id: String,
    /// The `id` of the `host_lock` it answers.
    pub re: String,
    /// From 1; a JSON integer, so at most 2^53−1.
    pub counter: u64,
}

impl HostLockResult {
    /// The host's answer to the `host_lock` `re` (a fresh `id`).
    pub fn new(re: &str, counter: u64) -> Result<Self, &'static str> {
        let (id, re) = answering(re)?;
        if !(1..=MAX_SAFE_INTEGER).contains(&counter) {
            return Err("counter");
        }
        Ok(HostLockResult { id, re, counter })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "host_lock_result", "id": self.id, "re": self.re,
            "counter": self.counter,
        }))
    }

    /// Reads a `host_lock_result`'s `data`: exactly its fields.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(o, "host_lock_result", &["id", "re", "counter"]).ok_or("fields")?;
        let id = uuid(o, "id")?;
        let counter = o["counter"].as_u64().ok_or("counter")?;
        let read = HostLockResult::new(&uuid(o, "re")?, counter)?;
        Ok(HostLockResult { id, ..read })
    }

    /// Whether this answers `request`: a `host_lock`, its `id` echoed.
    pub fn answers(&self, request: &CredsRequest) -> bool {
        matches!(request, CredsRequest::HostLock { id, .. } if *id == self.re)
    }
}

impl UnlockPending {
    /// Whether this answers `request`: an `unlock_begin`, its `id` echoed.
    /// The unlock is the one it names: the caller had none. That its request
    /// is the channel's host's is the connection's check.
    pub fn answers_begin(&self, request: &CredsRequest) -> bool {
        matches!(request, CredsRequest::UnlockBegin { id } if *id == self.re)
    }
}

// -------------------------------------------------------------- errors

/// Why the host refuses one of these requests: `unlock_get`'s session
/// errors ([`super::unlock::UnlockError`]), in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredsError {
    /// The host doesn't list `host.creds`.
    UnsupportedVersion,
    /// The message isn't one of these ops' shapes (the reader's reason), or
    /// its lock statement is refused (why).
    InvalidRequest(String),
    /// The caller isn't a custodian at the host's committed head.
    Forbidden,
    /// The host's state doesn't take it, in words: `unlock_begin` on a host
    /// that is `unlocked`.
    StaleTarget(&'static str),
}

impl CredsError {
    pub const fn code(&self) -> &'static str {
        match self {
            CredsError::UnsupportedVersion => code::UNSUPPORTED_VERSION,
            CredsError::InvalidRequest(_) => code::INVALID_REQUEST,
            CredsError::Forbidden => code::FORBIDDEN,
            CredsError::StaleTarget(_) => code::STALE_TARGET,
        }
    }

    pub fn detail(&self) -> &str {
        match self {
            CredsError::UnsupportedVersion => "host.creds is not advertised",
            CredsError::InvalidRequest(why) => why,
            CredsError::Forbidden => super::unlock::UnlockError::Forbidden.detail(),
            CredsError::StaleTarget(why) => why,
        }
    }

    /// The session `error` answering the request `re`.
    pub fn to_error(&self, re: Option<&str>) -> SessionError {
        SessionError {
            re: re.map(str::to_owned),
            detail: Some(self.detail().to_owned()),
            ..SessionError::new(self.code())
        }
    }
}

// ----------------------------------------------------------- the cred state

/// The whole `cred` state is at most this many bytes of `jcs`: its one size
/// bound.
pub const MAX_STATE_BYTES: usize = 16 * 1024;

/// `cred.state`: whether a host's keys are open, and for whom.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockState {
    /// The keys are sealed: agents see the names and can use no credential.
    Locked,
    /// The keys are open: agents use what their scopes give them.
    Unlocked,
    /// Locked, except for these sessions: at least one, each once, sorted.
    Session { sessions: Vec<String> },
}

impl LockState {
    pub const fn as_str(&self) -> &'static str {
        match self {
            LockState::Locked => "locked",
            LockState::Unlocked => "unlocked",
            LockState::Session { .. } => "session",
        }
    }
}

/// `cred.cause`: what began the state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CredCause {
    /// The host started.
    Start,
    /// `atem cred lock` on the host.
    Command,
    /// A manager's lock statement.
    Manager,
    /// The last session it was open for ended.
    SessionEnd,
    /// The host was removed.
    Removed,
    /// A custodian's grant: the two open states', and only theirs.
    Grant,
}

impl CredCause {
    pub const ALL: [CredCause; 6] = [
        CredCause::Start,
        CredCause::Command,
        CredCause::Manager,
        CredCause::SessionEnd,
        CredCause::Removed,
        CredCause::Grant,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CredCause::Start => "start",
            CredCause::Command => "command",
            CredCause::Manager => "manager",
            CredCause::SessionEnd => "session_end",
            CredCause::Removed => "removed",
            CredCause::Grant => "grant",
        }
    }

    /// Exactly one of the six.
    pub fn of_str(cause: &str) -> Option<CredCause> {
        CredCause::ALL.into_iter().find(|c| c.as_str() == cause)
    }
}

/// Where a default set on the host counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DefaultScope {
    /// The host's own.
    Host,
    /// One group on this host.
    Group { group_id: String },
    /// One session.
    Session { session_id: String },
}

/// One default set on the host: what a service alone means there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDefault {
    pub service: String,
    /// `ref`: a reference.
    pub reference: String,
    pub scope: DefaultScope,
}

impl HostDefault {
    /// Its place among the state's defaults: by `service` ignoring ASCII
    /// case, as the list of names compares it, then by the group or session
    /// id (the host's own first).
    fn order(&self) -> (String, &str) {
        let id = match &self.scope {
            DefaultScope::Host => "",
            DefaultScope::Group { group_id } => group_id,
            DefaultScope::Session { session_id } => session_id,
        };
        (self.service.to_ascii_lowercase(), id)
    }

    /// Its fields' rules. A connection is of the service, as in the list of
    /// names; which service a named value is of, only the list says.
    fn ok(&self) -> bool {
        let of_service = |r: Reference| {
            r.kind().is_credential()
                && r.service()
                    .is_none_or(|own| own.eq_ignore_ascii_case(&self.service))
        };
        service_ok(&self.service)
            && Reference::parse(&self.reference).is_ok_and(of_service)
            && match &self.scope {
                DefaultScope::Host => true,
                DefaultScope::Group { group_id } => group_id_ok(group_id),
                DefaultScope::Session { session_id } => is_session_id(session_id),
            }
    }

    fn to_json(&self) -> Value {
        let mut default = json!({"service": self.service, "ref": self.reference});
        match &self.scope {
            DefaultScope::Host => {}
            DefaultScope::Group { group_id } => default["group_id"] = json!(group_id),
            DefaultScope::Session { session_id } => default["session_id"] = json!(session_id),
        }
        default
    }

    fn from_json(value: &Value) -> Option<HostDefault> {
        let o = value.as_object()?;
        let text = |key: &str| o.get(key).and_then(Value::as_str).map(str::to_owned);
        let (service, reference) = (text("service")?, text("ref")?);
        let scope = match o.len() {
            2 => DefaultScope::Host,
            3 if o.contains_key("group_id") => DefaultScope::Group {
                group_id: text("group_id")?,
            },
            3 => DefaultScope::Session {
                session_id: text("session_id")?,
            },
            _ => return None,
        };
        Some(HostDefault {
            service,
            reference,
            scope,
        })
    }
}

/// A host's `cred` state (designs/credentials.md "Lock states"), in every
/// r9 welcome to a native member ([`super::r9::Welcome::cred`]) and, when it
/// changes, in `cred_changed` ([`CredChanged`]).
///
/// `{"state","since","cause","by"?,"sessions"?,"lock","defaults","tools"?}`,
/// strict: `cause` `grant` exactly for the two open states, `by` only with
/// `manager` or `grant`, `sessions` exactly with `session`; the whole at
/// most [`MAX_STATE_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredState {
    pub state: LockState,
    /// When the state began, in ms on the host's clock.
    pub since: u64,
    pub cause: CredCause,
    /// The device id of the manager whose lock statement or grant caused
    /// it.
    pub by: Option<String>,
    /// The counter of the newest lock statement the host applied, or 0; a
    /// JSON integer, so at most 2^53−1.
    pub lock: u64,
    /// The defaults set on this host, sorted by `service` ignoring ASCII
    /// case, then by the group or session id, the host's own first; one
    /// for each.
    pub defaults: Vec<HostDefault>,
    /// The host's agent tools. None only from a host that doesn't send them
    /// yet.
    pub tools: Option<HostTools>,
}

/// `cred.tools` `{"version","missing"}`: what a host has of the agent tools
/// ([`crate::credentials::tools`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostTools {
    /// The version of the `atem.tools` row the host uses, or 0; a JSON
    /// integer, so at most 2^53−1. While it is lower than the committed
    /// row's, the host hasn't looked yet.
    pub version: u64,
    /// The ids of the tools whose command isn't on the host, in the order
    /// agents see them, ticked or not; each once.
    pub missing: Vec<String>,
}

impl HostTools {
    fn ok(&self) -> bool {
        let ids: BTreeSet<&String> = self.missing.iter().collect();
        self.version <= MAX_SAFE_INTEGER
            && ids.len() == self.missing.len()
            && ids.into_iter().all(|id| tools::id_ok(id))
    }

    fn from_json(value: &Value) -> Option<HostTools> {
        let o = value.as_object().filter(|o| o.len() == 2)?;
        Some(HostTools {
            version: o.get("version")?.as_u64()?,
            missing: o
                .get("missing")?
                .as_array()?
                .iter()
                .map(|id| id.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
        })
    }
}

impl CredState {
    /// This state, checked by the reader's own rules. `Err` names the
    /// member that breaks one.
    pub fn new(state: CredState) -> Result<CredState, &'static str> {
        if let LockState::Session { sessions } = &state.state {
            let sorted = sessions.windows(2).all(|pair| pair[0] < pair[1]);
            if sessions.is_empty() || !sorted || !sessions.iter().all(|id| is_session_id(id)) {
                return Err("sessions");
            }
        }
        if state.since > MAX_SAFE_INTEGER {
            return Err("since");
        }
        if (state.cause == CredCause::Grant) == (state.state == LockState::Locked) {
            return Err("cause");
        }
        if let Some(by) = &state.by
            && !(matches!(state.cause, CredCause::Manager | CredCause::Grant) && id_ok(by))
        {
            return Err("by");
        }
        if state.lock > MAX_SAFE_INTEGER {
            return Err("lock");
        }
        let ordered = state
            .defaults
            .windows(2)
            .all(|pair| pair[0].order() < pair[1].order());
        if !ordered || !state.defaults.iter().all(HostDefault::ok) {
            return Err("defaults");
        }
        if !state.tools.as_ref().is_none_or(HostTools::ok) {
            return Err("tools");
        }
        match jcs(&state.to_json()) {
            Ok(text) if text.len() <= MAX_STATE_BYTES => Ok(state),
            _ => Err("size"),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut state = json!({
            "state": self.state.as_str(), "since": self.since, "cause": self.cause.as_str(),
            "lock": self.lock,
            "defaults": self.defaults.iter().map(HostDefault::to_json).collect::<Vec<_>>(),
        });
        if let Some(by) = &self.by {
            state["by"] = json!(by);
        }
        if let LockState::Session { sessions } = &self.state {
            state["sessions"] = json!(sessions);
        }
        if let Some(tools) = &self.tools {
            state["tools"] = json!({"version": tools.version, "missing": tools.missing});
        }
        state
    }

    /// Reads one, strictly: exactly the table's members, each by its rule.
    /// `Err` names the member (`cred` for a missing or an unknown one).
    pub fn from_json(value: &Value) -> Result<CredState, &'static str> {
        const WHAT: &str = "cred";
        let o = value.as_object().ok_or(WHAT)?;
        const KEYS: [&str; 8] = [
            "state", "since", "cause", "by", "sessions", "lock", "defaults", "tools",
        ];
        if o.keys().any(|k| !KEYS.contains(&k.as_str())) {
            return Err(WHAT);
        }
        let number = |key: &'static str| o.get(key).and_then(Value::as_u64).ok_or(key);
        let sessions = o.get("sessions");
        let state = match (o.get("state").and_then(Value::as_str), sessions) {
            (Some("locked"), None) => LockState::Locked,
            (Some("unlocked"), None) => LockState::Unlocked,
            (Some("session"), Some(ids)) => LockState::Session {
                sessions: ids
                    .as_array()
                    .ok_or("sessions")?
                    .iter()
                    .map(|id| id.as_str().map(str::to_owned).ok_or("sessions"))
                    .collect::<Result<_, _>>()?,
            },
            (Some("locked" | "unlocked" | "session"), _) => return Err("sessions"),
            _ => return Err("state"),
        };
        CredState::new(CredState {
            state,
            since: number("since")?,
            cause: o
                .get("cause")
                .and_then(Value::as_str)
                .and_then(CredCause::of_str)
                .ok_or("cause")?,
            by: match o.get("by") {
                None => None,
                Some(by) => Some(by.as_str().ok_or("by")?.to_owned()),
            },
            lock: number("lock")?,
            defaults: o
                .get("defaults")
                .and_then(Value::as_array)
                .ok_or("defaults")?
                .iter()
                .map(HostDefault::from_json)
                .collect::<Option<_>>()
                .ok_or("defaults")?,
            tools: match o.get("tools") {
                None => None,
                Some(tools) => Some(HostTools::from_json(tools).ok_or("tools")?),
            },
        })
    }
}

/// `cred_changed{id, cred}` (H→C): the host's state changed, to each
/// attached native member. An event: it answers no request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CredChanged {
    pub id: String,
    pub cred: CredState,
}

impl CredChanged {
    /// The host's event (a fresh `id`).
    pub fn new(cred: CredState) -> Result<CredChanged, &'static str> {
        Ok(CredChanged {
            id: crate::session::new_id(),
            cred: CredState::new(cred)?,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "cred_changed", "id": self.id, "cred": self.cred.to_json(),
        }))
    }

    /// Reads a `cred_changed`'s `data`: exactly its fields.
    pub fn from_data(data: &Value) -> Result<CredChanged, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(o, "cred_changed", &["id", "cred"]).ok_or("fields")?;
        Ok(CredChanged {
            id: uuid(o, "id")?,
            cred: CredState::from_json(&o["cred"])?,
        })
    }
}
