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
//! Vectors: `designs/protocol/fixtures/credentials/cred-requests-v1.json`.
use serde_json::{Map, Value, json};

use super::keys::{exact, read_data, session, uuid};
use super::unlock::UnlockPending;
use crate::account_key::SignedStatement;
use crate::canonical::MAX_SAFE_INTEGER;
use crate::credentials::CredRequest;
use crate::session::r9::{SessionError, code};
use crate::session::wire::is_uuid_v4;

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
    Project,
    Host,
    /// Every host.
    Global,
    Denied,
}

impl CredAnswer {
    pub const ALL: [CredAnswer; 6] = [
        CredAnswer::Session,
        CredAnswer::Repo,
        CredAnswer::Project,
        CredAnswer::Host,
        CredAnswer::Global,
        CredAnswer::Denied,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            CredAnswer::Session => "session",
            CredAnswer::Repo => "repo",
            CredAnswer::Project => "project",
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
    /// The unlock is the one it names: the caller had none.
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
