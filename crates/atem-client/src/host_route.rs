//! The host route proof (§R9.7b): an r9 host proves to the relay, with no
//! Astation online, that it may hold its route.
//!
//! On every new host connection the relay sends a challenge,
//! `{"type":"relay","op":"host_challenge","v":1,"nonce":"<b64u, 32 bytes>",
//! "room":"<room code>"}`; a host with a pinned device list answers it at
//! most once with `{"type":"relay","op":"host_route","v":1,"proof":{body,
//! sig}}`. The body is
//! `{"type":"atem-host-route","v":1,"account_id","genesis_hash","host_id",
//! "atem_id","room","nonce","head":{"seq","hash"}}` and `sig` is Ed25519 by
//! the host's `host_channel_key` over `enc(["atem-host-route-v1",
//! jcs(body)])`.
//!
//! - the host builds and signs: [`HostRouteBody::at`], [`sign_host_route`],
//!   [`host_route_message`]; it reads the challenge with
//!   [`HostChallenge::parse`];
//! - the relay sends [`HostChallenge::to_json`] and verifies the answer with
//!   [`verify_host_route_message`] (the whole relay message) or
//!   [`verify_host_route`] (its `proof`), against the log it verified.
//!
//! Only a verified proof gives a route. A query-string `atem_id`, the room
//! code, a login or an old pairing never does; nothing falls back.
//!
//! A host the list removed gets no route: [`verify_host_route`] refuses its
//! proof `unknown_host`. A Station that still answers such a host's
//! `membership_fetch` for 60 seconds, up to the entry that removed it, so
//! the host reads its removal (`designs/projects.md` §10), checks who is
//! asking with [`verify_removed_host_route`]: the same proof, the same
//! checks in the same order with the same codes, except that the host must
//! be one the list removed, its key the one its newest `add_host` before
//! the removal names. It gives no route.
//!
//! A Station that doesn't serve the route's account (the delegated
//! host-work design III.5: an account disabled at Agora.Build, or no
//! Agora.Build owner at this Station) refuses a proof **that verified**
//! with its own code, `service_suspended`, and a `text` the host shows
//! ([`RelayReply::Suspended`], built by [`RelayReply::suspended`]): a
//! Station refusal, never a verifier code ([`verify_host_route`] never
//! returns it, and [`REFUSAL_CODES`] stay the verifier's ten), so a proof
//! that doesn't verify gets its verifier code and no unverified connection
//! learns an account's service state (least disclosure, D26). The `text`
//! and that order are **Atem's proposal (#120 7207832274), agreed with
//! Astation (#120 7212501350 and 7213560895)**. The open link's notice of
//! the same is [`crate::station_notice`].
use serde_json::{Map, Value, json};

use crate::canonical::{self, Numbers};
use crate::domain::SignLabel;
use crate::encoding::{Hash32, b64u, b64u_decode_array};
use crate::error::{Error, Result};
use crate::membership::{Action, Head, HostRecord, Membership};
use crate::provider::{KeyId, KeyProvider};
use crate::signed::SignedObject;

/// The challenge nonce: 32 random bytes, base64url without padding.
pub const NONCE_BYTES: usize = 32;
/// `account_id`, `host_id`, `atem_id` and `room` are 1 to this many bytes.
pub const MAX_ID_BYTES: usize = 256;
/// A `host_challenge` or `host_route` relay message at most (the proof's
/// own bounds are a signed object's: body ≤ 4096, object ≤ 16 KiB).
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024;

/// The body's `type`.
const BODY_TYPE: &str = "atem-host-route";

/// Exactly the body's fields (`sig` sits beside the body).
const BODY_FIELDS: [&str; 9] = [
    "type",
    "v",
    "account_id",
    "genesis_hash",
    "host_id",
    "atem_id",
    "room",
    "nonce",
    "head",
];

/// Why a host route proof (or a challenge) is refused. `code()` is the
/// stable name the relay logs or returns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostRouteRefusal {
    /// Not exactly the message or body of §R9.7b (strict I-JSON, exact
    /// fields, duplicate keys, bounds, encodings); the text names the part.
    Malformed(&'static str),
    /// The verifier's log is frozen (a conflict): no route is restored.
    Frozen,
    /// `account_id` or `genesis_hash` isn't the log's.
    WrongAccount,
    /// `host_id` isn't a current host (`add_host`, not removed) at the log's
    /// head. From [`verify_removed_host_route`]: it isn't a removed host
    /// there (a current host, or one no `add_host` ever named).
    UnknownHost,
    /// `sig` doesn't verify with the host's newest `host_channel_key` (a
    /// removed host's: the key of its newest `add_host` before the
    /// removal).
    BadSignature,
    /// `head` is beyond the verifier's head: its log is behind (fetch, then
    /// challenge again).
    StaleLog,
    /// `head.seq` is on the verifier's chain but its hash isn't: a fork.
    Fork,
    NonceMismatch,
    RoomMismatch,
    AtemIdMismatch,
}

impl HostRouteRefusal {
    pub fn code(&self) -> &'static str {
        match self {
            HostRouteRefusal::Malformed(_) => "malformed",
            HostRouteRefusal::Frozen => "frozen",
            HostRouteRefusal::WrongAccount => "wrong_account",
            HostRouteRefusal::UnknownHost => "unknown_host",
            HostRouteRefusal::BadSignature => "bad_signature",
            HostRouteRefusal::StaleLog => "stale_log",
            HostRouteRefusal::Fork => "fork",
            HostRouteRefusal::NonceMismatch => "nonce_mismatch",
            HostRouteRefusal::RoomMismatch => "room_mismatch",
            HostRouteRefusal::AtemIdMismatch => "atem_id_mismatch",
        }
    }
}

impl std::fmt::Display for HostRouteRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HostRouteRefusal::Malformed(what) => write!(f, "malformed ({what})"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for HostRouteRefusal {}

fn malformed(what: &'static str) -> HostRouteRefusal {
    HostRouteRefusal::Malformed(what)
}

/// A string field of 1..=[`MAX_ID_BYTES`] bytes.
fn id_field<'a>(
    o: &'a Map<String, Value>,
    key: &'static str,
) -> std::result::Result<&'a str, HostRouteRefusal> {
    o.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && s.len() <= MAX_ID_BYTES)
        .ok_or(malformed(key))
}

fn nonce_field(o: &Map<String, Value>) -> std::result::Result<[u8; NONCE_BYTES], HostRouteRefusal> {
    o.get("nonce")
        .and_then(Value::as_str)
        .and_then(|n| b64u_decode_array::<NONCE_BYTES>(n).ok())
        .ok_or(malformed("nonce"))
}

/// Strict parse of a relay message of `op` with exactly `fields` beside
/// `type`, `op` and `v: 1`.
fn relay_message(
    bytes: &[u8],
    op: &str,
    fields: &[&str],
) -> std::result::Result<Map<String, Value>, HostRouteRefusal> {
    let o = relay_object(bytes, op)?;
    exact_fields(&o, fields)?;
    Ok(o)
}

/// Strict parse of a relay message of `op` (`type` `relay`, `v: 1`), at
/// most [`MAX_MESSAGE_BYTES`]; its other fields unchecked.
fn relay_object(
    bytes: &[u8],
    op: &str,
) -> std::result::Result<Map<String, Value>, HostRouteRefusal> {
    let value =
        canonical::parse_strict(bytes, MAX_MESSAGE_BYTES, Numbers::IntegersOnly).map_err(|e| {
            match e {
                canonical::StrictError::TooLarge => malformed("too large"),
                _ => malformed("not strict JSON"),
            }
        })?;
    let o = value
        .as_object()
        .cloned()
        .ok_or(malformed("not an object"))?;
    if o.get("type").and_then(Value::as_str) != Some("relay")
        || o.get("op").and_then(Value::as_str) != Some(op)
    {
        return Err(malformed("op"));
    }
    if o.get("v").and_then(Value::as_u64) != Some(1) {
        return Err(malformed("v"));
    }
    Ok(o)
}

/// Exactly `fields` beside `type`, `op` and `v`.
fn exact_fields(
    o: &Map<String, Value>,
    fields: &[&str],
) -> std::result::Result<(), HostRouteRefusal> {
    let known = |k: &str| ["type", "op", "v"].contains(&k) || fields.contains(&k);
    if o.len() != 3 + fields.len() || !o.keys().all(|k| known(k)) {
        return Err(malformed("fields"));
    }
    Ok(())
}

// ------------------------------------------------------------ challenge

/// `{"type":"relay","op":"host_challenge","v":1,"nonce","room"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostChallenge {
    pub nonce: [u8; NONCE_BYTES],
    pub room: String,
}

impl HostChallenge {
    /// A challenge with a fresh random nonce (the relay's side).
    pub fn new(room: &str) -> Self {
        let mut nonce = [0u8; NONCE_BYTES];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
        HostChallenge {
            nonce,
            room: room.to_owned(),
        }
    }

    pub fn to_json(&self) -> Value {
        json!({"type": "relay", "op": "host_challenge", "v": 1,
               "nonce": b64u(&self.nonce), "room": self.room})
    }

    /// Exactly the challenge: strict I-JSON, these fields only, the nonce 32
    /// bytes, the room 1..=256 bytes.
    pub fn parse(bytes: &[u8]) -> std::result::Result<Self, HostRouteRefusal> {
        let o = relay_message(bytes, "host_challenge", &["nonce", "room"])?;
        Ok(HostChallenge {
            nonce: nonce_field(&o)?,
            room: id_field(&o, "room")?.to_owned(),
        })
    }
}

// ----------------------------------------------------------------- body

/// The proof's body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRouteBody {
    pub account_id: String,
    pub genesis_hash: Hash32,
    pub host_id: String,
    pub atem_id: String,
    pub room: String,
    pub nonce: [u8; NONCE_BYTES],
    pub head: Head,
}

impl HostRouteBody {
    /// The body a host signs at `log`'s head for `challenge`.
    pub fn at(log: &Membership, host_id: &str, atem_id: &str, challenge: &HostChallenge) -> Self {
        HostRouteBody {
            account_id: log.account_id().to_owned(),
            genesis_hash: log.genesis_hash(),
            host_id: host_id.to_owned(),
            atem_id: atem_id.to_owned(),
            room: challenge.room.clone(),
            nonce: challenge.nonce,
            head: log.head(),
        }
    }

    /// The body (`type` `atem-host-route`).
    pub fn to_json(&self) -> Value {
        json!({
            "type": BODY_TYPE,
            "v": 1,
            "account_id": self.account_id,
            "genesis_hash": self.genesis_hash.to_hex(),
            "host_id": self.host_id,
            "atem_id": self.atem_id,
            "room": self.room,
            "nonce": b64u(&self.nonce),
            "head": self.head.to_json(),
        })
    }

    /// Exactly the body of §R9.7b.
    fn read(body: &Value) -> std::result::Result<Self, HostRouteRefusal> {
        let o = body.as_object().ok_or(malformed("body"))?;
        if o.len() != BODY_FIELDS.len() || !o.keys().all(|k| BODY_FIELDS.contains(&k.as_str())) {
            return Err(malformed("body fields"));
        }
        if o.get("type").and_then(Value::as_str) != Some(BODY_TYPE) {
            return Err(malformed("type"));
        }
        Ok(HostRouteBody {
            account_id: id_field(o, "account_id")?.to_owned(),
            genesis_hash: o
                .get("genesis_hash")
                .and_then(Value::as_str)
                .and_then(|h| Hash32::from_hex(h).ok())
                .ok_or(malformed("genesis_hash"))?,
            host_id: id_field(o, "host_id")?.to_owned(),
            atem_id: id_field(o, "atem_id")?.to_owned(),
            room: id_field(o, "room")?.to_owned(),
            nonce: nonce_field(o)?,
            head: o
                .get("head")
                .and_then(Head::from_json)
                .ok_or(malformed("head"))?,
        })
    }
}

/// The host signs `body` with its `host_channel_key` (behind `provider`).
pub fn sign_host_route(
    provider: &dyn KeyProvider,
    host_key: &KeyId,
    body: &HostRouteBody,
) -> Result<SignedObject> {
    if [&body.account_id, &body.host_id, &body.atem_id, &body.room]
        .iter()
        .any(|s| s.is_empty() || s.len() > MAX_ID_BYTES)
    {
        return Err(Error::Malformed("an id of 1 to 256 bytes"));
    }
    SignedObject::sign(provider, host_key, body.to_json())
}

/// `{"type":"relay","op":"host_route","v":1,"proof":{body, sig}}`.
pub fn host_route_message(proof: &SignedObject) -> Value {
    json!({"type": "relay", "op": "host_route", "v": 1, "proof": proof.to_json()})
}

// ------------------------------------------------------- relay replies

/// The verifier's refusal codes, by `code()` (a `host_route_refused` names
/// one, with no `text`).
pub const REFUSAL_CODES: [&str; 10] = [
    "malformed",
    "frozen",
    "wrong_account",
    "unknown_host",
    "bad_signature",
    "stale_log",
    "fork",
    "nonce_mismatch",
    "room_mismatch",
    "atem_id_mismatch",
];

/// A Station's refusal of a proof that verified: the account's service is
/// suspended at this Station (the delegated host-work design III.5).
pub const SERVICE_SUSPENDED: &str = "service_suspended";

/// The Station's own refusal codes (never the verifier's): a
/// `host_route_refused` naming one carries a `text`
/// ([`RelayReply::Suspended`]).
pub const STATION_REFUSAL_CODES: [&str; 1] = [SERVICE_SUSPENDED];

/// A Station's `text` (a suspension's) is 1 to this many bytes of UTF-8.
pub const MAX_SERVICE_TEXT_BYTES: usize = 256;

/// Whether `text` is a Station's text a host may show (`atem status`,
/// runtime.log): 1 to [`MAX_SERVICE_TEXT_BYTES`] bytes of UTF-8, nonblank
/// (not every character White_Space, Unicode 18.0.0's, the framing module's
/// table: [`crate::session::framing::is_white_space`]; around a visible
/// character it stays, as sent), with no character of General Category Cc,
/// Cf, Zl or Zp (the pinned Unicode data's), so no terminal escape, bidi
/// control, line break or text of nothing but White_Space reaches a
/// terminal (invisible characters that aren't White_Space, such as U+3164
/// or U+2800, still read: Astation's rule is White_Space). **Atem's
/// proposal (#120 7207832274), agreed with Astation (#120 7212501350 and
/// 7213560895; nonblank: item 3 of 7213560895)**. Every reader and builder
/// of both forms checks it ([`RelayReply::suspended`],
/// [`RelayReply::parse`], `station_notice::ServiceSuspended`).
pub fn service_text_ok(text: &str) -> bool {
    use unicode_properties::{GeneralCategory, UnicodeGeneralCategory};
    !text.is_empty()
        && text.len() <= MAX_SERVICE_TEXT_BYTES
        && !text.chars().all(crate::session::framing::is_white_space)
        && !text.chars().any(|c| {
            matches!(
                c.general_category(),
                GeneralCategory::Control
                    | GeneralCategory::Format
                    | GeneralCategory::LineSeparator
                    | GeneralCategory::ParagraphSeparator
            )
        })
}

/// The relay's answer to a proof: `host_route_ok` once it verified it
/// (the route is the host's), or `host_route_refused` with the
/// verifier's code, or with the Station's `service_suspended` and its text
/// for a proof that verified (the relay closes the connection after
/// either).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayReply {
    /// `{"type":"relay","op":"host_route_ok","v":1,"host_id","head":{"seq","hash"}}`.
    Ok { host_id: String, head: Head },
    /// `{"type":"relay","op":"host_route_refused","v":1,"code"}`: one of
    /// the verifier's [`REFUSAL_CODES`].
    Refused { code: String },
    /// `{"type":"relay","op":"host_route_refused","v":1,"code":
    /// "service_suspended","text"}`: the Station doesn't serve the route's
    /// account; `text` is [`service_text_ok`]'s.
    Suspended { text: String },
}

impl RelayReply {
    /// The relay's `host_route_ok` for a verified route.
    pub fn ok(route: &HostRoute) -> Self {
        RelayReply::Ok {
            host_id: route.host_id.clone(),
            head: route.head,
        }
    }

    /// The relay's `host_route_refused` for a refusal.
    pub fn refused(refusal: &HostRouteRefusal) -> Self {
        RelayReply::Refused {
            code: refusal.code().to_owned(),
        }
    }

    /// The Station's `host_route_refused` with `service_suspended` for a
    /// proof that verified, its `text` [`service_text_ok`]'s (else
    /// `Malformed("text")`).
    pub fn suspended(text: &str) -> Result<Self> {
        if !service_text_ok(text) {
            return Err(Error::Malformed("text"));
        }
        Ok(RelayReply::Suspended {
            text: text.to_owned(),
        })
    }

    pub fn to_json(&self) -> Value {
        match self {
            RelayReply::Ok { host_id, head } => json!({"type": "relay", "op": "host_route_ok",
                "v": 1, "host_id": host_id, "head": head.to_json()}),
            RelayReply::Refused { code } => json!({"type": "relay", "op": "host_route_refused",
                "v": 1, "code": code}),
            RelayReply::Suspended { text } => json!({"type": "relay", "op": "host_route_refused",
                "v": 1, "code": SERVICE_SUSPENDED, "text": text}),
        }
    }

    /// Exactly one of the two replies (strict I-JSON, exact fields per
    /// code: a verifier code alone, `service_suspended` with its `text`);
    /// `None` for any other relay message.
    pub fn parse(bytes: &[u8]) -> Option<std::result::Result<Self, HostRouteRefusal>> {
        let op = serde_json::from_slice::<Value>(bytes)
            .ok()?
            .get("op")?
            .as_str()?
            .to_owned();
        Some(match op.as_str() {
            "host_route_ok" => relay_message(bytes, "host_route_ok", &["host_id", "head"])
                .and_then(|o| {
                    Ok(RelayReply::Ok {
                        host_id: id_field(&o, "host_id")?.to_owned(),
                        head: o
                            .get("head")
                            .and_then(Head::from_json)
                            .ok_or(malformed("head"))?,
                    })
                }),
            "host_route_refused" => refused_reply(bytes),
            _ => return None,
        })
    }
}

/// A `host_route_refused`: a verifier code with exactly `code`, or
/// `service_suspended` with exactly `code` and `text` (a valid one).
fn refused_reply(bytes: &[u8]) -> std::result::Result<RelayReply, HostRouteRefusal> {
    let o = relay_object(bytes, "host_route_refused")?;
    let code = o
        .get("code")
        .and_then(Value::as_str)
        .ok_or(malformed("code"))?;
    if REFUSAL_CODES.contains(&code) {
        exact_fields(&o, &["code"])?;
        return Ok(RelayReply::Refused {
            code: code.to_owned(),
        });
    }
    if code != SERVICE_SUSPENDED {
        return Err(malformed("code"));
    }
    exact_fields(&o, &["code", "text"])?;
    let text = o
        .get("text")
        .and_then(Value::as_str)
        .filter(|t| service_text_ok(t))
        .ok_or(malformed("text"))?;
    Ok(RelayReply::Suspended {
        text: text.to_owned(),
    })
}

// --------------------------------------------------------- verification

/// A verified proof: the host may hold its route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRoute {
    pub host_id: String,
    /// The head the host signed at (the verifier's head or an ancestor).
    pub head: Head,
}

/// Verifies a `proof` (`{"body","sig"}` as received) against the
/// verifier's log and its own challenge. In this order: exact fields
/// (`malformed`); the log not frozen (`frozen`); `account_id` and
/// `genesis_hash` the log's (`wrong_account`); `host_id` a current host at
/// the log's head (`unknown_host`); `sig` by its newest `host_channel_key`
/// (`bad_signature`); `head` the log's head or one of its ancestors
/// (`stale_log` beyond it, `fork` off it); then `nonce`, `room` and
/// `atem_id` equal to the relay's (`nonce_mismatch`, `room_mismatch`,
/// `atem_id_mismatch`).
pub fn verify_host_route(
    log: &Membership,
    proof_json: &[u8],
    expected_nonce: &[u8; NONCE_BYTES],
    expected_room: &str,
    expected_atem_id: &str,
) -> std::result::Result<HostRoute, HostRouteRefusal> {
    let object = parse_proof(proof_json)?;
    verify_object(
        log,
        &object,
        expected_nonce,
        expected_room,
        expected_atem_id,
    )
}

/// A `proof` as received, read strictly as a signed object.
fn parse_proof(proof_json: &[u8]) -> std::result::Result<SignedObject, HostRouteRefusal> {
    SignedObject::parse(proof_json).map_err(|e| match e {
        Error::UnknownType => malformed("type"),
        Error::TooLarge => malformed("too large"),
        Error::Strict(_) => malformed("not strict JSON"),
        Error::Malformed(what) => malformed(what),
        _ => malformed("proof"),
    })
}

/// [`verify_host_route`] of a whole `host_route` relay message (exact
/// fields: `type`, `op`, `v`, `proof`).
pub fn verify_host_route_message(
    log: &Membership,
    message: &[u8],
    expected_nonce: &[u8; NONCE_BYTES],
    expected_room: &str,
    expected_atem_id: &str,
) -> std::result::Result<HostRoute, HostRouteRefusal> {
    let o = relay_message(message, "host_route", &["proof"])?;
    let object = SignedObject::from_value(&o["proof"]).map_err(|e| match e {
        Error::UnknownType => malformed("type"),
        Error::TooLarge => malformed("too large"),
        Error::Malformed(what) => malformed(what),
        _ => malformed("proof"),
    })?;
    verify_object(
        log,
        &object,
        expected_nonce,
        expected_room,
        expected_atem_id,
    )
}

/// A verified proof by a host the list removed
/// ([`verify_removed_host_route`]): who signed it, never a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedHostRoute {
    pub host_id: String,
    /// The trust generation of the host's newest `add_host` before its
    /// removal, whose key signed the proof.
    pub host_trust_gen: u64,
    /// The `seq` of the `remove_host` entry that removed it.
    pub removed_at_seq: u64,
}

/// Verifies a `proof` (`{"body","sig"}` as received) as a **removed**
/// host's: everything [`verify_host_route`] checks, in its order and with
/// its codes, against the same inputs, except the host. `host_id` must be
/// a host the log removed and hasn't added again (`unknown_host` for a
/// current host and for a host no `add_host` ever named), and `sig` must
/// be by the key its newest `add_host` before the removal names
/// (`bad_signature`). The answer names the host, that `add_host`'s trust
/// generation and the `seq` of the `remove_host` that removed it; it is no
/// route ([`RelayReply::ok`] takes none of it).
pub fn verify_removed_host_route(
    log: &Membership,
    proof_json: &[u8],
    expected_nonce: &[u8; NONCE_BYTES],
    expected_room: &str,
    expected_atem_id: &str,
) -> std::result::Result<RemovedHostRoute, HostRouteRefusal> {
    let object = parse_proof(proof_json)?;
    let (body, host_trust_gen) = verify_object_of(
        log,
        &object,
        expected_nonce,
        expected_room,
        expected_atem_id,
        Membership::removed_host,
    )?;
    // A removed host's newest `remove_host` is the one that removed it: the
    // verifier takes a `remove_host` only of a current host.
    let removed_at_seq = log
        .entries()
        .iter()
        .rev()
        .find(|entry| {
            matches!(&entry.action, Action::RemoveHost { host_id } if *host_id == body.host_id)
        })
        .map(|entry| entry.seq)
        .ok_or(HostRouteRefusal::UnknownHost)?;
    Ok(RemovedHostRoute {
        host_id: body.host_id,
        host_trust_gen,
        removed_at_seq,
    })
}

fn verify_object(
    log: &Membership,
    object: &SignedObject,
    expected_nonce: &[u8; NONCE_BYTES],
    expected_room: &str,
    expected_atem_id: &str,
) -> std::result::Result<HostRoute, HostRouteRefusal> {
    let (body, _) = verify_object_of(
        log,
        object,
        expected_nonce,
        expected_room,
        expected_atem_id,
        Membership::host,
    )?;
    Ok(HostRoute {
        host_id: body.host_id,
        head: body.head,
    })
}

/// The one order of checks, for a current host's proof (`host_of`:
/// [`Membership::host`]) and a removed host's
/// ([`Membership::removed_host`]): the body and the trust generation of the
/// record whose key signed it.
fn verify_object_of(
    log: &Membership,
    object: &SignedObject,
    expected_nonce: &[u8; NONCE_BYTES],
    expected_room: &str,
    expected_atem_id: &str,
    host_of: for<'a> fn(&'a Membership, &str) -> Option<&'a HostRecord>,
) -> std::result::Result<(HostRouteBody, u64), HostRouteRefusal> {
    if object.label() != SignLabel::HostRoute {
        return Err(malformed("type"));
    }
    let body = HostRouteBody::read(object.body())?;
    if log.frozen().is_some() {
        return Err(HostRouteRefusal::Frozen);
    }
    if body.account_id != log.account_id() || body.genesis_hash != log.genesis_hash() {
        return Err(HostRouteRefusal::WrongAccount);
    }
    let host = host_of(log, &body.host_id).ok_or(HostRouteRefusal::UnknownHost)?;
    object
        .verify(&host.host_key)
        .map_err(|_| HostRouteRefusal::BadSignature)?;
    let ours = log.head();
    if body.head.seq > ours.seq {
        return Err(HostRouteRefusal::StaleLog);
    }
    match log.entry(body.head.seq) {
        Some(entry) if entry.hash() == body.head.hash => {}
        _ => return Err(HostRouteRefusal::Fork),
    }
    if !crate::encoding::ct_eq(&body.nonce, expected_nonce) {
        return Err(HostRouteRefusal::NonceMismatch);
    }
    if body.room != expected_room {
        return Err(HostRouteRefusal::RoomMismatch);
    }
    if body.atem_id != expected_atem_id {
        return Err(HostRouteRefusal::AtemIdMismatch);
    }
    let host_trust_gen = host.host_trust_gen;
    Ok((body, host_trust_gen))
}
