//! Unlock custody's ops on an r9 channel (e2e-encryption.md "Unlock custody
//! (#234)", "Unlock requests: the carrier"; session-v1 R9.8), feature
//! [`UNLOCK_FEATURE`] (`host.unlock`). A custodian told of an unlock by its
//! `unlock_requested` hint ([`crate::push::UnlockHint`]) opens a channel to
//! the host, fetches the request and answers it:
//!
//! - `unlock_get{id, unlock_id}` ([`unlock_get`], [`UnlockGet`]) →
//!   `unlock_pending{re, unlock_id, request, signature, ask}`
//!   ([`UnlockPending`]): the `atem-unlock-request-v1` statement's exact
//!   bytes and its unlock-auth signature, standard base64, and what the
//!   unlock says about itself ([`crate::custody::unlock::Ask`]). The custodian checks the bytes against the
//!   hint's `request_hash` ([`UnlockPending::matches`]), then runs its checks
//!   ([`crate::custody::unlock::check_request`]);
//! - `unlock_answer{id, unlock_id, grant | denied}`, exactly one of the two
//!   ([`unlock_answer`], [`UnlockAnswer`], [`AnswerBody`]): `grant` today's
//!   `unlockGrant` shape ([`crate::custody::unlock::GrantWire`]), `denied`
//!   `{code, reason, revoked?, held?}` ([`Denied`]) →
//!   `unlock_result{re, unlock_id, outcome}` ([`UnlockResult`],
//!   [`UnlockOutcome`]): `accepted`, `recorded` (an automatic refusal),
//!   `refused` (a grant that didn't verify or open) or `ended` (the unlock
//!   ended before: another custodian's grant, the owner's denial elsewhere,
//!   expiry).
//!
//! **Agreed with Astation** (#234 7777373284 item 1): the ops follow
//! `host_enc_key_get` exactly: each request has a fresh `id`, each answer
//! carries `re` (and an `id` of its own, as every session message), and a
//! refusal is session-v1 §7's `error{re, code, detail?}` ([`UnlockError`]):
//! `forbidden` (not a custodian at the host's committed head), `stale_target`
//! (an `unlock_id` the host doesn't know, or, for `unlock_get`, one that
//! ended), `invalid_request` (the readers below), and `unsupported_version`
//! on a host that doesn't list `host.unlock`. There is no `request_id`: the
//! `unlock_id` is the idempotency key. `held` is `{storage_kid, epoch}`
//! ([`HeldKid`]); `reason` is 1 to 256 bytes of UTF-8 with no control,
//! format, line or paragraph separator character, the service-text rule
//! ([`crate::host_route::service_text_ok`], which also refuses a blank text,
//! as Astation's proxy does), counted in bytes so Rust, Swift and Kotlin
//! agree; and a byte-identical resend of an answer gets the outcome its first
//! copy got ([`AnswerMemo`]), so a lost `unlock_result` doesn't read as
//! `ended` (what "byte-identical" means is Atem's reading R39, below).
//!
//! **Who may call them** ([`crate::principal::Need::Unlock`]): a native
//! member (the channel's check, before any field is read), then a custodian
//! at the host's committed head ([`may_unlock`], the host's check when it
//! handles the request, as `manage` is checked for `host_enc_key_get`).
//!
//! **Atem's readings, for Astation's agreement:**
//! - the host's order, as for `host_enc_key_get`: the channel's check
//!   (`forbidden` for a service or a browser, before any field is read),
//!   `unsupported_version` on a host without `host.unlock`,
//!   `invalid_request` ([`UnlockGet::decode`], [`UnlockAnswer::decode`]),
//!   `forbidden` for a native that isn't a custodian at the committed head
//!   ([`may_unlock`]); then for `unlock_answer` a resend's first outcome
//!   ([`AnswerMemo::first`]), `stale_target` for an `unlock_id` the host
//!   doesn't know ([`AnswerMemo::knows`]), and the answer judged (`ended`
//!   for one of its unlocks no longer open); for `unlock_get`,
//!   `stale_target` for an unknown or ended `unlock_id`, else its
//!   `unlock_pending`. The host keeps every unlock it asked about known,
//!   with its memo, until at least its `expires_at` + 300 s, whatever ends
//!   it first, so a resend of the grant that ended it gets `accepted` and a
//!   late answer `ended`, never `stale_target`; the memo keeps final
//!   judgements only ([`Final`]), never a transient failure ([`AnswerMemo`]
//!   has the rule);
//! - the owner's denial, which ends the unlock, is `accepted`, as a grant
//!   that ends it is ([`UnlockOutcome::of_step`]);
//! - a `grant` the wire reader takes is only its shape
//!   ([`crate::custody::unlock::GrantWire::from_json`]); its statement, its
//!   signature and its seal are the host's acceptance (`refused` when they
//!   fail), never `invalid_request`;
//! - `revoked` and `held` are read beside any code, typed, and kept as sent
//!   (a resend repeats its bytes); the run keeps `revoked` only beside
//!   `owner_denied` and `held` only beside `storage_kid_not_current`
//!   ([`crate::custody::unlock::UnlockRun::answer`], row 3's R25); a
//!   `code` the core doesn't know is `invalid_request`, so it never ends an
//!   unlock (R26);
//! - `request` is 1 byte to 1 KiB, the bound a custodian's request reader
//!   applies before it decodes ([`crate::custody::unlock::MAX_STATEMENT_BYTES`]);
//! - R39, "byte-identical": two answers are the same when everything but
//!   the message's `id` is the same JSON content ([`UnlockAnswer::digest`]):
//!   keys in another order, other white space or other string escapes
//!   (`\u0041` for `A`, `\/` for `/`) are the same answer, so an app that
//!   re-serializes its answer (Swift's dictionaries don't keep key order)
//!   still gets the first outcome. Nothing else can parse equal: the reader
//!   is strict (no duplicate keys, integers only, canonical base64, exact
//!   fields) and lossless (`revoked` and `held` kept as sent), so the same
//!   digest is the same answer the host judges, field for field.
use std::collections::{BTreeMap, VecDeque};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use crate::canonical::{StrictValue, jcs};
use crate::channel::{MAX_PLAINTEXT, Principal};
use crate::custody::custodians::custodian;
use crate::custody::unlock::{
    Answer, Ask, GrantRefusal, GrantWire, MAX_STATEMENT_BYTES, RequestRefusal, Step,
};
use crate::encoding::Hash32;
use crate::host_route::{MAX_SERVICE_TEXT_BYTES, service_text_ok};
use crate::membership::Membership;
use crate::push::UnlockPlain;
use crate::session::r9::{SessionError, code};
use crate::session::wire::is_uuid_v4;

pub use crate::custody::unlock::{DeniedCode, HeldKid, UNLOCK_TTL_MS};

/// The feature a host lists in its welcome when it serves these ops
/// (e2e-encryption.md: "listed in every welcome on a host with a pinned
/// list"; Atem's host does, in every build since the custody cutover).
pub const UNLOCK_FEATURE: &str = "host.unlock";

/// A denial's `reason` is at most this many bytes of UTF-8.
pub const MAX_REASON_BYTES: usize = MAX_SERVICE_TEXT_BYTES;

/// Whether a host whose welcome lists `features` serves `unlock_get` and
/// `unlock_answer`. The client core sends neither to a host without it
/// ("host feature not available").
pub fn unlock_allowed(features: &[String]) -> bool {
    features.iter().any(|f| f == UNLOCK_FEATURE)
}

/// Whether `principal` may call the ops at `list`'s head (the host's
/// committed head): a native member that is a custodian there
/// ([`crate::custody::custodian`]: in effect, holding `manage`, with a P-256
/// `auth_key`). Nobody on a frozen list (fail closed; the host fences remote
/// channels then anyway).
pub fn may_unlock(list: &Membership, principal: &Principal) -> bool {
    match principal {
        Principal::Native { device_id } => {
            list.frozen().is_none() && custodian(list, device_id).is_some()
        }
        Principal::Service { .. } | Principal::Browser { .. } => false,
    }
}

fn session(data: Value) -> Value {
    json!({"type": "session", "data": data})
}

/// A received session message's `data`, strictly (I-JSON, no duplicate
/// keys): `{"type":"session","data":{…}}` with `v` 1, `op` and exactly
/// `keys` (beside `v` and `op`).
fn read_data(
    plain: &[u8],
    op: &str,
    keys: &[&str],
    shape: &'static str,
) -> Result<Map<String, Value>, &'static str> {
    let root = StrictValue::parse(plain, MAX_PLAINTEXT).map_err(|_| "not strict JSON")?;
    let value = root.value();
    let data = value
        .as_object()
        .filter(|o| o.len() == 2 && value["type"] == "session")
        .and_then(|_| value["data"].as_object())
        .ok_or(shape)?;
    exact(data, op, keys).ok_or(shape)?;
    Ok(data.clone())
}

/// `data` has `v` 1, this `op` and exactly `keys` besides.
fn exact(data: &Map<String, Value>, op: &str, keys: &[&str]) -> Option<()> {
    (data.len() == keys.len() + 2
        && data.get("v").and_then(Value::as_u64) == Some(1)
        && data.get("op").and_then(Value::as_str) == Some(op)
        && keys.iter().all(|k| data.contains_key(*k)))
    .then_some(())
}

fn uuid(data: &Map<String, Value>, k: &'static str) -> Result<String, &'static str> {
    data.get(k)
        .and_then(Value::as_str)
        .filter(|s| is_uuid_v4(s))
        .map(str::to_owned)
        .ok_or(k)
}

/// Standard base64 with canonical padding, at most `max` bytes decoded
/// (refused by its text's length before it is decoded).
fn b64(value: Option<&Value>, max: usize) -> Option<Vec<u8>> {
    value
        .and_then(Value::as_str)
        .filter(|t| t.len() <= max.div_ceil(3) * 4)
        .and_then(|t| STANDARD.decode(t).ok())
        .filter(|bytes| bytes.len() <= max)
}

// ------------------------------------------------------------ unlock_get

/// `unlock_get{id, unlock_id}` (C→H): a custodian fetches the request of the
/// unlock its hint named.
pub fn unlock_get(id: &str, unlock_id: &str) -> Value {
    session(json!({"v": 1, "op": "unlock_get", "id": id, "unlock_id": unlock_id}))
}

/// An `unlock_get` as the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockGet {
    pub id: String,
    pub unlock_id: String,
}

impl UnlockGet {
    /// Reads a received plaintext, strictly: exactly `{"type":"session",
    /// "data":{"v":1,"op":"unlock_get","id":<UUID v4>,"unlock_id":<UUID
    /// v4>}}`. `Err` is a short reason, fit for the error's `detail`.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not an unlock_get message";
        let data = read_data(plain, "unlock_get", &["id", "unlock_id"], SHAPE)?;
        Ok(UnlockGet {
            id: uuid(&data, "id").map_err(|_| SHAPE)?,
            unlock_id: uuid(&data, "unlock_id").map_err(|_| SHAPE)?,
        })
    }
}

// -------------------------------------------------------- unlock_pending

/// `unlock_pending{re, unlock_id, request, signature, ask}` (H→C): the
/// answer to one `unlock_get`, or to one `unlock_begin`
/// ([`super::creds`]): the `atem-unlock-request-v1` statement's exact bytes,
/// its 64-byte unlock-auth signature, and the unlock's `ask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockPending {
    pub id: String,
    /// The `id` of the `unlock_get` it answers.
    pub re: String,
    pub unlock_id: String,
    /// The statement, 1 byte to 1 KiB.
    pub request: Vec<u8>,
    pub signature: [u8; 64],
    /// Who asks, for which session, why, and the machine proof.
    pub ask: Ask,
}

impl UnlockPending {
    /// The host's answer to the `unlock_get` or `unlock_begin` `re` (a
    /// fresh `id`).
    pub fn new(
        re: &str,
        unlock_id: &str,
        request: &[u8],
        signature: &[u8; 64],
        ask: Ask,
    ) -> Result<Self, &'static str> {
        if !is_uuid_v4(re) {
            return Err("re");
        }
        if !is_uuid_v4(unlock_id) {
            return Err("unlock_id");
        }
        if request.is_empty() || request.len() > MAX_STATEMENT_BYTES {
            return Err("request");
        }
        ask.check()?;
        Ok(UnlockPending {
            id: crate::session::new_id(),
            re: re.to_owned(),
            unlock_id: unlock_id.to_owned(),
            request: request.to_vec(),
            signature: *signature,
            ask,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "unlock_pending", "id": self.id, "re": self.re,
            "unlock_id": self.unlock_id,
            "request": STANDARD.encode(&self.request),
            "signature": STANDARD.encode(self.signature),
            "ask": self.ask.to_json(),
        }))
    }

    /// Reads an `unlock_pending`'s `data`: exactly its fields, UUID v4 ids,
    /// a request of 1 byte to 1 KiB and a 64-byte signature, each standard
    /// base64 with canonical padding, and an `ask` ([`Ask::from_json`]).
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(
            o,
            "unlock_pending",
            &["id", "re", "unlock_id", "request", "signature", "ask"],
        )
        .ok_or("fields")?;
        let request = b64(o.get("request"), MAX_STATEMENT_BYTES)
            .filter(|r| !r.is_empty())
            .ok_or("request")?;
        let signature: [u8; 64] = b64(o.get("signature"), 64)
            .and_then(|s| s.try_into().ok())
            .ok_or("signature")?;
        Ok(UnlockPending {
            id: uuid(o, "id")?,
            re: uuid(o, "re")?,
            unlock_id: uuid(o, "unlock_id")?,
            request,
            signature,
            ask: Ask::from_json(&o["ask"])?,
        })
    }

    /// Whether this answers `get`: its `id` echoed, the same unlock.
    pub fn answers(&self, get: &UnlockGet) -> bool {
        self.re == get.id && self.unlock_id == get.unlock_id
    }

    /// `SHA-256(request)`, what the hint's sealed `request_hash` names.
    pub fn request_hash(&self) -> Hash32 {
        Hash32::of(&self.request)
    }

    /// Whether the request is the one the custodian's hint named (constant
    /// time).
    pub fn matches(&self, plain: &UnlockPlain) -> bool {
        self.request_hash() == plain.request_hash
    }
}

// --------------------------------------------------------- unlock_answer

/// A custodian's `denied{code, reason, revoked?, held?}`: today's
/// `unlockDenied` shape with a code ([`DeniedCode`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denied {
    pub code: DeniedCode,
    /// 1 to 256 bytes of service text ([`service_text_ok`]).
    pub reason: String,
    /// As sent: absent, `true` or `false` ([`Denied::revoked`] reads it).
    pub revoked_field: Option<bool>,
    pub held: Option<HeldKid>,
}

impl Denied {
    /// A denial with `code` and `reason`, nothing else. `Err` for a reason
    /// that isn't service text.
    pub fn new(code: DeniedCode, reason: &str) -> Result<Self, &'static str> {
        if !service_text_ok(reason) {
            return Err("reason");
        }
        Ok(Denied {
            code,
            reason: reason.to_owned(),
            revoked_field: None,
            held: None,
        })
    }

    /// A custodian's refusal as its checks gave it
    /// ([`crate::custody::unlock::check_request`]): its code, its reason (or
    /// the code, should the reason not be service text) and its `held`.
    pub fn of(refusal: &RequestRefusal) -> Self {
        let reason = if service_text_ok(&refusal.reason) {
            refusal.reason.clone()
        } else {
            refusal.code.as_str().to_owned()
        };
        Denied {
            code: refusal.code,
            reason,
            revoked_field: None,
            held: refusal.held.clone(),
        }
    }

    /// With `revoked` ("Deny and revoke" is `owner_denied` with `true`).
    pub fn with_revoked(mut self, revoked: bool) -> Self {
        self.revoked_field = Some(revoked);
        self
    }

    /// With `held`, the kid and epoch of the copy the custodian holds.
    pub fn with_held(mut self, held: HeldKid) -> Self {
        self.held = Some(held);
        self
    }

    pub fn revoked(&self) -> bool {
        self.revoked_field == Some(true)
    }

    /// The answer the host's run takes
    /// ([`crate::custody::unlock::UnlockRun::answer`]).
    pub fn answer(&self) -> Answer {
        Answer::Denied {
            code: self.code,
            revoked: self.revoked(),
            held: self.held.clone(),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("code".into(), json!(self.code.as_str()));
        o.insert("reason".into(), json!(self.reason));
        if let Some(revoked) = self.revoked_field {
            o.insert("revoked".into(), json!(revoked));
        }
        if let Some(held) = &self.held {
            o.insert("held".into(), held.to_json());
        }
        Value::Object(o)
    }

    /// Exactly `code` and `reason`, and `revoked` (a boolean) and `held`
    /// (`{storage_kid, epoch}`) when present.
    pub fn from_json(value: &Value) -> Result<Self, &'static str> {
        let o = value.as_object().ok_or("denied")?;
        if !o
            .keys()
            .all(|k| matches!(k.as_str(), "code" | "reason" | "revoked" | "held"))
        {
            return Err("denied");
        }
        let code = o
            .get("code")
            .and_then(Value::as_str)
            .and_then(DeniedCode::of_str)
            .ok_or("denied.code")?;
        let reason = o
            .get("reason")
            .and_then(Value::as_str)
            .filter(|r| service_text_ok(r))
            .ok_or("denied.reason")?
            .to_owned();
        let revoked_field = match o.get("revoked") {
            None => None,
            Some(v) => Some(v.as_bool().ok_or("denied.revoked")?),
        };
        let held = match o.get("held") {
            None => None,
            Some(v) => Some(HeldKid::from_json(v).ok_or("denied.held")?),
        };
        Ok(Denied {
            code,
            reason,
            revoked_field,
            held,
        })
    }
}

/// An `unlock_answer`'s one answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnswerBody {
    /// A grant, today's `unlockGrant` shape.
    Grant(GrantWire),
    Denied(Denied),
}

impl AnswerBody {
    fn field(&self) -> (&'static str, Value) {
        match self {
            AnswerBody::Grant(grant) => ("grant", grant.to_json()),
            AnswerBody::Denied(denied) => ("denied", denied.to_json()),
        }
    }
}

/// `unlock_answer{id, unlock_id, grant | denied}` (C→H).
pub fn unlock_answer(id: &str, unlock_id: &str, body: &AnswerBody) -> Value {
    let (field, value) = body.field();
    let mut data = json!({"v": 1, "op": "unlock_answer", "id": id, "unlock_id": unlock_id});
    data[field] = value;
    session(data)
}

/// An `unlock_answer` as the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockAnswer {
    pub id: String,
    pub unlock_id: String,
    pub body: AnswerBody,
}

impl UnlockAnswer {
    /// Reads a received plaintext, strictly: exactly `{"type":"session",
    /// "data":{"v":1,"op":"unlock_answer","id":<UUID v4>,"unlock_id":<UUID
    /// v4>}}` and one of `grant` ([`GrantWire::from_json`]) or `denied`
    /// ([`Denied::from_json`]). `Err` is a short reason, fit for the error's
    /// `detail`.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not an unlock_answer message";
        let root = StrictValue::parse(plain, MAX_PLAINTEXT).map_err(|_| "not strict JSON")?;
        let value = root.value();
        let data = value
            .as_object()
            .filter(|o| o.len() == 2 && value["type"] == "session")
            .and_then(|_| value["data"].as_object())
            .ok_or(SHAPE)?;
        let body = if data.contains_key("grant") && !data.contains_key("denied") {
            exact(data, "unlock_answer", &["id", "unlock_id", "grant"]).ok_or(SHAPE)?;
            AnswerBody::Grant(GrantWire::from_json(&data["grant"]).map_err(|_| "grant")?)
        } else if data.contains_key("denied") && !data.contains_key("grant") {
            exact(data, "unlock_answer", &["id", "unlock_id", "denied"]).ok_or(SHAPE)?;
            AnswerBody::Denied(Denied::from_json(&data["denied"])?)
        } else {
            return Err(SHAPE);
        };
        Ok(UnlockAnswer {
            id: uuid(data, "id").map_err(|_| SHAPE)?,
            unlock_id: uuid(data, "unlock_id").map_err(|_| SHAPE)?,
            body,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        unlock_answer(&self.id, &self.unlock_id, &self.body)
    }

    /// The answer a resend repeats: `SHA-256` of `jcs({"unlock_id", "grant"
    /// | "denied"})`, everything but the message's own `id` (agreed with
    /// Astation, #234 7777373284: a byte-identical resend gets the outcome
    /// its first copy got; Atem's reading R39, for Astation's agreement:
    /// the same JSON content is the same answer, whatever its key order,
    /// white space or string escapes). The reader is strict and lossless, so
    /// two answers have the same digest exactly when the host reads the
    /// same fields from them.
    pub fn digest(&self) -> Hash32 {
        let (field, value) = self.body.field();
        let mut o = Map::new();
        o.insert("unlock_id".into(), json!(self.unlock_id));
        o.insert(field.into(), value);
        let text = jcs(&Value::Object(o)).expect("an answer is I-JSON");
        Hash32::of(text.as_bytes())
    }
}

// --------------------------------------------------------- unlock_result

/// What the host did with an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnlockOutcome {
    /// It ended the unlock: a grant whose key opened the host's file, or the
    /// owner's denial.
    Accepted,
    /// An automatic refusal, recorded; the unlock stays open.
    Recorded,
    /// A grant that didn't verify or didn't open; the unlock stays open.
    Refused,
    /// The unlock had ended (another custodian's grant came first, the owner
    /// denied it elsewhere, or it expired).
    Ended,
}

impl UnlockOutcome {
    pub const ALL: [UnlockOutcome; 4] = [
        UnlockOutcome::Accepted,
        UnlockOutcome::Recorded,
        UnlockOutcome::Refused,
        UnlockOutcome::Ended,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            UnlockOutcome::Accepted => "accepted",
            UnlockOutcome::Recorded => "recorded",
            UnlockOutcome::Refused => "refused",
            UnlockOutcome::Ended => "ended",
        }
    }

    /// Exactly one of the four.
    pub fn of_str(outcome: &str) -> Option<UnlockOutcome> {
        UnlockOutcome::ALL
            .into_iter()
            .find(|o| o.as_str() == outcome)
    }

    /// What the run's step ([`crate::custody::unlock::UnlockRun::answer`])
    /// tells the custodian: an answer that ended it `accepted`, a recorded
    /// refusal `recorded`, an unlock no longer open `ended`. (`refused` is the
    /// host's own, for a grant it didn't take: no step.)
    pub const fn of_step(step: Step) -> UnlockOutcome {
        match step {
            Step::Ended => UnlockOutcome::Accepted,
            Step::Recorded => UnlockOutcome::Recorded,
            Step::Closed => UnlockOutcome::Ended,
        }
    }
}

/// `unlock_result{re, unlock_id, outcome}` (H→C): the answer to one
/// `unlock_answer`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockResult {
    pub id: String,
    /// The `id` of the `unlock_answer` it answers.
    pub re: String,
    pub unlock_id: String,
    pub outcome: UnlockOutcome,
}

impl UnlockResult {
    /// The host's answer to the `unlock_answer` `re` (a fresh `id`).
    pub fn new(re: &str, unlock_id: &str, outcome: UnlockOutcome) -> Result<Self, &'static str> {
        if !is_uuid_v4(re) {
            return Err("re");
        }
        if !is_uuid_v4(unlock_id) {
            return Err("unlock_id");
        }
        Ok(UnlockResult {
            id: crate::session::new_id(),
            re: re.to_owned(),
            unlock_id: unlock_id.to_owned(),
            outcome,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "unlock_result", "id": self.id, "re": self.re,
            "unlock_id": self.unlock_id, "outcome": self.outcome.as_str(),
        }))
    }

    /// Reads an `unlock_result`'s `data`: exactly its fields, UUID v4 ids,
    /// one of the four outcomes.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(o, "unlock_result", &["id", "re", "unlock_id", "outcome"]).ok_or("fields")?;
        Ok(UnlockResult {
            id: uuid(o, "id")?,
            re: uuid(o, "re")?,
            unlock_id: uuid(o, "unlock_id")?,
            outcome: o
                .get("outcome")
                .and_then(Value::as_str)
                .and_then(UnlockOutcome::of_str)
                .ok_or("outcome")?,
        })
    }

    /// Whether this answers `answer`: its `id` echoed, the same unlock.
    pub fn answers(&self, answer: &UnlockAnswer) -> bool {
        self.re == answer.id && self.unlock_id == answer.unlock_id
    }
}

// --------------------------------------------------------------- errors

/// Why the host refuses an `unlock_get` or `unlock_answer`: session-v1 §7's
/// `error{re, code, detail?}` (agreed with Astation, #234 7777373284).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockError {
    /// The caller isn't a custodian at the host's committed head.
    Forbidden,
    /// An `unlock_id` the host doesn't know (or, for `unlock_get`, one that
    /// ended).
    StaleTarget,
    /// The message isn't one of these ops' shapes (the reader's reason).
    InvalidRequest(&'static str),
    /// The host doesn't list `host.unlock`.
    UnsupportedVersion,
}

impl UnlockError {
    pub const fn code(self) -> &'static str {
        match self {
            UnlockError::Forbidden => code::FORBIDDEN,
            UnlockError::StaleTarget => code::STALE_TARGET,
            UnlockError::InvalidRequest(_) => code::INVALID_REQUEST,
            UnlockError::UnsupportedVersion => code::UNSUPPORTED_VERSION,
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            UnlockError::Forbidden => "not an unlock custodian at the host's head",
            UnlockError::StaleTarget => "no open unlock of that id",
            UnlockError::InvalidRequest(why) => why,
            UnlockError::UnsupportedVersion => "host.unlock is not advertised",
        }
    }

    /// The session `error` answering the request `re`.
    pub fn to_error(self, re: Option<&str>) -> SessionError {
        SessionError {
            re: re.map(str::to_owned),
            detail: Some(self.detail().to_owned()),
            ..SessionError::new(self.code())
        }
    }
}

// -------------------------------------------------------------- the memo

/// At most this many distinct answers are kept per custodian and unlock, so
/// no custodian grows the memo; when full, the oldest that didn't end the
/// unlock goes first (the one that ended it stays).
pub const MEMO_PER_CUSTODIAN: usize = 8;

/// How long after an unlock's `expires_at` the host keeps it known, with
/// its answers' outcomes: a hint's own staleness bound
/// ([`crate::push::CLIENT_SKEW_MS`], 300 s), so a custodian still showing the
/// prompt can still get its answer's outcome.
pub const KEEP_AFTER_EXPIRY_MS: u64 = crate::push::CLIENT_SKEW_MS;

/// A final judgement of one answer: the only kind of outcome the memo keeps
/// ([`AnswerMemo::record`]). A transient host failure (the cred agent
/// unavailable, a file busy) is no judgement: the host answers nothing yet,
/// or answers without recording, and a resend is judged afresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Final(UnlockOutcome);

impl Final {
    /// What the run did with a denial, or with a grant whose step 5
    /// completed ([`crate::custody::unlock::UnlockRun::answer`]'s step):
    /// `accepted`, `recorded`, or `ended` for an unlock no longer open.
    pub const fn of_step(step: Step) -> Final {
        Final(UnlockOutcome::of_step(step))
    }

    /// A grant refused by its own bytes: a refusal of
    /// [`crate::custody::unlock::check_grant`] (steps 1 to 4), or of step 5
    /// (`open_failed`: the open with `E`, or a key that doesn't open the
    /// sealed file that carries its kid). The same bytes are refused again,
    /// so a resend gets `refused` from the memo. The refusal is the witness:
    /// a host failure has no [`GrantRefusal`], so it can't be recorded as
    /// one.
    pub fn refused(_refusal: &GrantRefusal) -> Final {
        Final(UnlockOutcome::Refused)
    }

    pub const fn outcome(self) -> UnlockOutcome {
        self.0
    }
}

/// The host's memo of the unlocks it asked about and of the outcomes it gave
/// (agreed with Astation, #234 7777373284: a byte-identical resend of an
/// answer gets the outcome its first copy got, so a lost `unlock_result`
/// doesn't read as `ended`; what "byte-identical" means is R39, at
/// [`UnlockAnswer::digest`]).
///
/// **Its lifetime** (the host's obligation, kept here): every unlock the
/// host asked about ([`AnswerMemo::asked`]) stays known, with the outcomes
/// of its answers, until at least its `expires_at` + 300 s
/// ([`KEEP_AFTER_EXPIRY_MS`]), whatever ends it first: a grant or the
/// owner's denial ending the run doesn't forget it. So a custodian's resend
/// of the grant that ended the unlock gets `accepted` again, and another
/// custodian's late answer gets `ended`, never `stale_target`
/// ([`AnswerMemo::knows`]: an `unlock_id` the memo doesn't know is
/// `stale_target`). Only [`AnswerMemo::prune`] drops an unlock, once that
/// time passed. Whether an unlock outlives a runtime restart is the host's
/// (the memo is in memory).
///
/// **What it keeps**: per unlock and custodian, each distinct answer with
/// its first outcome, a [`Final`] judgement only (never a transient
/// failure), at most [`MEMO_PER_CUSTODIAN`] (the one that ended the unlock
/// never evicted). Another custodian's identical answer is its own.
#[derive(Debug, Clone, Default)]
pub struct AnswerMemo {
    /// Each unlock asked about, and until when it is kept.
    unlocks: BTreeMap<String, u64>,
    first: BTreeMap<MemoKey, VecDeque<(Digest, UnlockOutcome)>>,
}

/// An unlock and a custodian: `(unlock_id, custodian)`.
type MemoKey = (String, String);
/// An answer's digest's bytes ([`UnlockAnswer::digest`]).
type Digest = [u8; 32];

impl AnswerMemo {
    pub fn new() -> Self {
        Self::default()
    }

    /// The host asked its custodians about `unlock_id`, open until
    /// `expires_at`: it is known, with its answers, until `expires_at` +
    /// 300 s (a later call for the same unlock keeps the later time).
    pub fn asked(&mut self, unlock_id: &str, expires_at: u64) {
        let until = expires_at.saturating_add(KEEP_AFTER_EXPIRY_MS);
        let kept = self.unlocks.entry(unlock_id.to_owned()).or_insert(until);
        *kept = (*kept).max(until);
    }

    /// Whether the host still knows `unlock_id` at `now`: an answer to it
    /// gets its first copy's outcome or a judgement (`ended` once it isn't
    /// open), never `stale_target`.
    pub fn knows(&self, unlock_id: &str, now: u64) -> bool {
        self.unlocks
            .get(unlock_id)
            .is_some_and(|until| now < *until)
    }

    /// The outcome `custodian`'s first copy of this answer got, if the memo
    /// has it.
    pub fn first(&self, custodian: &str, answer: &UnlockAnswer) -> Option<UnlockOutcome> {
        let digest = answer.digest();
        self.first
            .get(&(answer.unlock_id.clone(), custodian.to_owned()))?
            .iter()
            .find(|(d, _)| Hash32(*d) == digest)
            .map(|(_, outcome)| *outcome)
    }

    /// Records the final judgement `custodian`'s answer got. Nothing is
    /// recorded for an unlock the memo doesn't know, or when a first copy's
    /// outcome is kept already (it stays). Gives whether it recorded.
    pub fn record(&mut self, custodian: &str, answer: &UnlockAnswer, judged: Final) -> bool {
        if !self.unlocks.contains_key(&answer.unlock_id) || self.first(custodian, answer).is_some()
        {
            return false;
        }
        let kept = self
            .first
            .entry((answer.unlock_id.clone(), custodian.to_owned()))
            .or_default();
        if kept.len() >= MEMO_PER_CUSTODIAN {
            // The oldest that didn't end the unlock (R37, as reviewed).
            let at = kept
                .iter()
                .position(|(_, outcome)| *outcome != UnlockOutcome::Accepted)
                .unwrap_or(0);
            kept.remove(at);
        }
        kept.push_back((answer.digest().0, judged.outcome()));
        true
    }

    /// Drops every unlock whose time passed at `now` (`expires_at` + 300
    /// s), with its answers.
    pub fn prune(&mut self, now: u64) {
        self.unlocks.retain(|_, until| now < *until);
        let unlocks = &self.unlocks;
        self.first.retain(|(u, _), _| unlocks.contains_key(u));
    }

    pub fn is_empty(&self) -> bool {
        self.unlocks.is_empty() && self.first.is_empty()
    }
}
