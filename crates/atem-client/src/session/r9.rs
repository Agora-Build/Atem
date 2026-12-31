//! The r9 session messages of §R9.8.
//!
//! The `hello` is the `finish` plaintext: `{"type":"session","data":{"v":1,
//! "op":"hello","id":…,"revision":9,"proof":{"principal":…,"sig":…},
//! "membership":{"head":…,"entries":[…],"more"?:true},"grant"?:…}}`. The
//! client never assembles it: [`crate::channel::Signed::finish_hello`] builds
//! it with [`hello_bytes`] around the `sig_c` it just made, so the proof can't
//! disagree with the transcript. It is sent as `jcs` (the bytes hashed into
//! `th4`), and its `entries` array is exactly the encoding
//! [`crate::channel::carriage::carried_bytes`] measures.
//!
//! The host reads it with [`Hello::parse`] (the proof it needs to derive the
//! record keys; a hello without a readable proof is the clear
//! `handshake_failed`), then [`Hello::check`] (revision 9, the membership and
//! grant fields) whose refusal is the encrypted first record.
use serde_json::{Map, Value, json};

use crate::SignedObject;
use crate::canonical::{StrictValue, jcs};
use crate::channel::carriage::Carriage;
use crate::channel::{ClientProof, MAX_PLAINTEXT, Principal};
use crate::encoding::{b64u, b64u_decode};
use crate::membership::Head;
use crate::session::wire::is_uuid_v4;

/// The revision an r9 `hello` must carry and `welcome` echoes.
pub const REVISION: u64 = 9;

/// The features an r9 host advertises: the nine of r8 plus r9's five.
pub const R9_FEATURES: &[&str] = &[
    "membership.carry",
    "push.sealed",
    "approval.seen",
    "grant.revoke",
    "recovery.wait",
];

/// The `hello`'s bytes (`jcs`): what the client seals as `finish` and the
/// host hashes into `th4`. `grant` only for a browser.
pub fn hello_bytes(
    id: &str,
    principal: &Principal,
    sig_c: &[u8],
    carriage: &Carriage,
    grant: Option<&SignedObject>,
) -> Vec<u8> {
    let mut membership = Map::new();
    membership.insert("head".into(), carriage.head.to_json());
    membership.insert(
        "entries".into(),
        Value::Array(carriage.entries.iter().map(SignedObject::to_json).collect()),
    );
    if carriage.more {
        membership.insert("more".into(), Value::Bool(true));
    }
    let mut data = Map::new();
    data.insert("v".into(), json!(1));
    data.insert("op".into(), json!("hello"));
    data.insert("id".into(), json!(id));
    data.insert("revision".into(), json!(REVISION));
    data.insert(
        "proof".into(),
        json!({"principal": principal.to_json(), "sig": b64u(sig_c)}),
    );
    data.insert("membership".into(), Value::Object(membership));
    if let Some(grant) = grant {
        data.insert("grant".into(), grant.to_json());
    }
    let hello = json!({"type": "session", "data": Value::Object(data)});
    jcs(&hello)
        .expect("a hello holds strings, small integers and signed objects")
        .into_bytes()
}

/// The `hello.membership` the host reads.
#[derive(Debug, Clone)]
pub struct HelloMembership {
    /// The head the client reports (its own).
    pub head: Head,
    /// The carried entries as received (`Membership::evaluate` parses them).
    pub entries: Vec<StrictValue>,
    pub more: bool,
}

/// Why a `hello` is refused once its proof was read (the host's encrypted
/// first record: a session `error`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HelloRefusal {
    /// No `revision: 9` (`unsupported_version`, with `revision: 9`, §R9.8),
    /// or a form r9 removed (`resume`).
    UnsupportedVersion,
    /// A field rule broken (`invalid_request`): `membership` missing or
    /// malformed, `id` not a string, a grant beside a non-browser.
    InvalidRequest(&'static str),
}

impl HelloRefusal {
    /// The session `error` the host sends as its first record.
    pub fn to_error(&self, re: Option<&str>) -> SessionError {
        match self {
            HelloRefusal::UnsupportedVersion => SessionError {
                re: re.map(str::to_owned),
                revision: Some(REVISION),
                ..SessionError::new(code::UNSUPPORTED_VERSION)
            },
            HelloRefusal::InvalidRequest(what) => SessionError {
                re: re.map(str::to_owned),
                detail: Some((*what).to_owned()),
                ..SessionError::new(code::INVALID_REQUEST)
            },
        }
    }
}

/// A `hello` as the host received it.
#[derive(Debug, Clone)]
pub struct Hello {
    /// `data.id` (the `welcome`'s `re`), when it is a string.
    pub id: Option<String>,
    /// `data.revision` when it is an integer.
    pub revision: Option<u64>,
    /// What the host keys the channel with (whatever `sig_c` is worth).
    pub proof: ClientProof,
    /// `None` when absent or malformed ([`Hello::check`] refuses it).
    pub membership: Option<HelloMembership>,
    /// The signed grant (a browser's).
    pub grant: Option<SignedObject>,
    resume: bool,
    membership_present: bool,
    id_present: bool,
}

impl Hello {
    /// Reads a `hello`. `None` when no proof can be read (not strict JSON,
    /// not a session `hello`, no `proof{principal, sig}`, or a browser
    /// principal without a readable grant): the host can't derive `th4` and
    /// answers the clear `handshake_failed` ([`crate::channel::Opened::malformed`]).
    pub fn parse(bytes: &[u8]) -> Option<Hello> {
        let root = StrictValue::parse(bytes, MAX_PLAINTEXT).ok()?;
        if root.value().get("type")?.as_str()? != "session" {
            return None;
        }
        let data = root.get("data")?;
        let object = data.value().as_object()?;
        if object.get("op")?.as_str()? != "hello" || object.get("v")?.as_u64()? != 1 {
            return None;
        }
        let grant = match data.get("grant") {
            Some(g) => Some(SignedObject::from_strict(&g).ok()?),
            None => None,
        };
        let proof = data.get("proof")?;
        let proof_object = proof.value().as_object()?;
        if proof_object.len() != 2 {
            return None;
        }
        let principal =
            Principal::from_json(proof.get("principal")?.value(), grant.as_ref()).ok()?;
        let sig_c = b64u_decode(proof_object.get("sig")?.as_str()?).ok()?;
        let membership = data.get("membership").and_then(|m| {
            let object = m.value().as_object()?;
            let allowed = object
                .keys()
                .all(|k| matches!(k.as_str(), "head" | "entries" | "more"));
            if !allowed {
                return None;
            }
            let head = Head::from_json(object.get("head")?)?;
            let entries = m.get("entries")?.items()?;
            let more = match object.get("more") {
                None => false,
                Some(Value::Bool(b)) => *b,
                Some(_) => return None,
            };
            Some(HelloMembership {
                head,
                entries,
                more,
            })
        });
        Some(Hello {
            id: object.get("id").and_then(Value::as_str).map(str::to_owned),
            id_present: object.contains_key("id"),
            revision: object.get("revision").and_then(Value::as_u64),
            proof: ClientProof { principal, sig_c },
            membership_present: object.contains_key("membership"),
            membership,
            grant,
            resume: object.contains_key("resume"),
        })
    }

    /// The field rules once the channel is keyed: `revision: 9` first (so a
    /// revision-8 hello is `unsupported_version` whatever else it carries),
    /// no `resume`, a string `id`, and a well-formed `membership`.
    pub fn check(&self) -> Result<&HelloMembership, HelloRefusal> {
        if self.revision != Some(REVISION) || self.resume {
            return Err(HelloRefusal::UnsupportedVersion);
        }
        if !self.id_present || self.id.is_none() {
            return Err(HelloRefusal::InvalidRequest("hello.id"));
        }
        if !self.membership_present {
            return Err(HelloRefusal::InvalidRequest("hello.membership"));
        }
        self.membership
            .as_ref()
            .ok_or(HelloRefusal::InvalidRequest("hello.membership"))
    }
}

/// Session error codes used in r9 (§R9.11 and r8's).
pub mod code {
    pub const HANDSHAKE_FAILED: &str = "handshake_failed";
    pub const UNAUTHORIZED: &str = "unauthorized";
    pub const FORBIDDEN: &str = "forbidden";
    pub const MEMBERSHIP_INVALID: &str = "membership_invalid";
    pub const MEMBERSHIP_INCOMPLETE: &str = "membership_incomplete";
    pub const RECOVERY_PENDING: &str = "recovery_pending";
    pub const UNSUPPORTED_VERSION: &str = "unsupported_version";
    pub const INVALID_REQUEST: &str = "invalid_request";
    pub const ACCOUNT_FROZEN: &str = "account_frozen";
    pub const BUSY: &str = "busy";
    pub const STALE_TARGET: &str = "stale_target";
    pub const UNKNOWN_SESSION: &str = "unknown_session";
}

/// The detail of a held host's `busy` (designs/groups.md §8).
pub const HOST_NEEDS_UPDATE: &str = "this host needs an update";

/// A session `error` with r9's fields (§R9.11): `head`, `index`, `detail`
/// and `need_before` for `membership_invalid`; `head` for
/// `membership_incomplete`; `entry_hash`/`effective_at` for
/// `recovery_pending`; `revision` for `unsupported_version`;
/// `unknown_action` for a held host's `busy` (designs/groups.md §8).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionError {
    pub id: Option<String>,
    pub re: Option<String>,
    pub code: String,
    pub detail: Option<String>,
    pub revision: Option<u64>,
    pub head: Option<Head>,
    pub index: Option<u64>,
    pub need_before: Option<u64>,
    pub entry_hash: Option<crate::Hash32>,
    pub effective_at: Option<u64>,
    /// Where the host's device list is held (designs/groups.md §8).
    pub unknown_action: Option<crate::membership::UnknownAction>,
    /// r8 §F: the lease holder a `lease_held` names (a confirmed takeover
    /// sends it back as `expected_controller`).
    pub controller: Option<crate::session::wire::Controller>,
    /// The files a `files_not_ready` names (a `submit`'s `files`).
    pub file_ids: Vec<String>,
}

impl SessionError {
    /// A new error with a fresh message `id` (every session message has
    /// one, so r8's decoder and machines read it too).
    pub fn new(code: &str) -> Self {
        SessionError {
            id: Some(crate::session::new_id()),
            code: code.to_owned(),
            ..Default::default()
        }
    }

    /// A held host's refusal of a `hello` (designs/groups.md §8): `busy`,
    /// [`HOST_NEEDS_UPDATE`], with where its list is held.
    pub fn host_needs_update(unknown: crate::membership::UnknownAction) -> Self {
        SessionError {
            detail: Some(HOST_NEEDS_UPDATE.to_owned()),
            unknown_action: Some(unknown),
            ..SessionError::new(code::BUSY)
        }
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        let mut data = Map::new();
        data.insert("v".into(), json!(1));
        data.insert("op".into(), json!("error"));
        if let Some(id) = &self.id {
            data.insert("id".into(), json!(id));
        }
        if let Some(re) = &self.re {
            data.insert("re".into(), json!(re));
        }
        data.insert("code".into(), json!(self.code));
        if let Some(detail) = &self.detail {
            data.insert("detail".into(), json!(detail));
        }
        if let Some(revision) = self.revision {
            data.insert("revision".into(), json!(revision));
        }
        if let Some(head) = &self.head {
            data.insert("head".into(), head.to_json());
        }
        if let Some(index) = self.index {
            data.insert("index".into(), json!(index));
        }
        if let Some(need_before) = self.need_before {
            data.insert("need_before".into(), json!(need_before));
        }
        if let Some(hash) = &self.entry_hash {
            data.insert("entry_hash".into(), json!(hash.to_hex()));
        }
        if let Some(at) = self.effective_at {
            data.insert("effective_at".into(), json!(at));
        }
        if let Some(unknown) = &self.unknown_action {
            data.insert("unknown_action".into(), unknown.to_json());
        }
        if let Some(c) = &self.controller {
            data.insert(
                "controller".into(),
                json!({"controller_session": c.controller_session, "lease_epoch": c.lease_epoch}),
            );
        }
        if !self.file_ids.is_empty() {
            data.insert("file_ids".into(), json!(self.file_ids));
        }
        json!({"type": "session", "data": Value::Object(data)})
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_json().to_string().into_bytes()
    }

    /// Reads a session `error` (`data.op == "error"`); `None` for anything
    /// else. Unknown fields are ignored (§1); known ones must be well typed.
    pub fn from_data(data: &Value) -> Option<SessionError> {
        let object = data.as_object()?;
        if object.get("op")?.as_str()? != "error" {
            return None;
        }
        let opt_str = |k: &str| -> Option<Option<String>> {
            match object.get(k) {
                None => Some(None),
                Some(v) => Some(Some(v.as_str()?.to_owned())),
            }
        };
        let opt_u64 = |k: &str| -> Option<Option<u64>> {
            match object.get(k) {
                None => Some(None),
                Some(v) => Some(Some(v.as_u64()?)),
            }
        };
        Some(SessionError {
            id: opt_str("id")?,
            re: opt_str("re")?,
            code: object.get("code")?.as_str()?.to_owned(),
            detail: opt_str("detail")?,
            revision: opt_u64("revision")?,
            head: match object.get("head") {
                None => None,
                Some(h) => Some(Head::from_json(h)?),
            },
            index: opt_u64("index")?,
            need_before: opt_u64("need_before")?,
            entry_hash: match object.get("entry_hash") {
                None => None,
                Some(h) => Some(crate::Hash32::from_hex(h.as_str()?).ok()?),
            },
            effective_at: opt_u64("effective_at")?,
            unknown_action: match object.get("unknown_action") {
                None => None,
                Some(u) => Some(crate::membership::UnknownAction::from_json(u)?),
            },
            controller: match object.get("controller") {
                None | Some(Value::Null) => None,
                Some(c) => Some(crate::session::wire::Controller {
                    controller_session: c.get("controller_session")?.as_str()?.to_owned(),
                    lease_epoch: c.get("lease_epoch")?.as_u64()?,
                }),
            },
            file_ids: match object.get("file_ids") {
                None => Vec::new(),
                Some(ids) => crate::session::wire::file_ids(ids)?,
            },
        })
    }
}

// ---------------------------------------------------------------- welcome

/// One entry of `pending_recovery` (§R9.5, §R9.8): what is pending on the
/// host, `effective_at` on the host's clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingRecovery {
    pub entry_hash: crate::Hash32,
    pub seq: u64,
    /// `recovery_add` or `set_recovery_key`.
    pub action: String,
    /// The member for `recovery_add`, the requesting manager for
    /// `set_recovery_key`.
    pub subject: String,
    pub effective_at: u64,
}

impl PendingRecovery {
    pub fn to_json(&self) -> Value {
        json!({"entry_hash": self.entry_hash.to_hex(), "seq": self.seq, "action": self.action,
               "subject": self.subject, "effective_at": self.effective_at})
    }

    pub fn from_json(value: &Value) -> Option<PendingRecovery> {
        let o = value.as_object()?;
        Some(PendingRecovery {
            entry_hash: crate::Hash32::from_hex(o.get("entry_hash")?.as_str()?).ok()?,
            seq: o.get("seq")?.as_u64()?,
            action: o.get("action")?.as_str()?.to_owned(),
            subject: o.get("subject")?.as_str()?.to_owned(),
            effective_at: o.get("effective_at")?.as_u64()?,
        })
    }

    /// The host's own list ([`crate::membership::Membership::pending_recovery`]).
    pub fn of(summary: &crate::membership::PendingSummary) -> PendingRecovery {
        PendingRecovery {
            entry_hash: summary.entry_hash,
            seq: summary.seq,
            action: summary.action.to_owned(),
            subject: summary.subject.clone(),
            effective_at: summary.effective_at,
        }
    }
}

fn pending_list(value: &Value) -> Option<Vec<PendingRecovery>> {
    value
        .as_array()?
        .iter()
        .map(PendingRecovery::from_json)
        .collect()
}

/// The r9 `welcome` (§R9.8): r8's fields with `revision: 9`, plus the
/// principal, its kind, permissions and scope, the head after the carriage,
/// `pending_recovery` (always present), `channel_id`, the host verifier's
/// report `verifier` (optional; Atem's proposal, for Astation's agreement),
/// the host's `display_name` (optional; Atem's proposal, for Astation's
/// agreement: designs/atem-identity.md) and its lock state `cred` (optional:
/// designs/credentials.md "Lock states").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    pub id: String,
    pub re: Option<String>,
    pub account_id: String,
    pub atem_device_id: String,
    pub host_trust_gen: u64,
    pub runtime_gen: String,
    pub controller_session: String,
    pub attachment_gen: String,
    pub client_kind: crate::principal::ClientKind,
    pub permissions: Vec<crate::principal::Permission>,
    pub authorization_ms_left: u64,
    pub server_time: u64,
    pub revision: u64,
    pub features: Vec<String>,
    pub principal: String,
    pub scope: Option<crate::principal::ScopeView>,
    pub head: Head,
    pub pending_recovery: Vec<PendingRecovery>,
    pub channel_id: String,
    /// The host verifier's report (R9.2 "How a verifier reports itself"):
    /// absent from hosts that send none, never `null`.
    pub verifier: Option<crate::membership::VerifierInventory>,
    /// What a person calls the host, any script
    /// ([`crate::identity::DisplayName`], in its canonical form on the
    /// wire): absent from hosts that send none (a host sends it to native
    /// members only), never `null`. An app shows it beside the host's id,
    /// never in its place (names aren't unique), in a bidi isolate
    /// (designs/atem-identity.md "Showing a name").
    pub display_name: Option<crate::identity::DisplayName>,
    /// The host's lock state ([`crate::session::creds::CredState`], checked
    /// by its rules): a host sends it to native members only, never `null`.
    /// `cred_changed` replaces it.
    pub cred: Option<crate::session::creds::CredState>,
}

impl Welcome {
    /// What the host's verifier reports about itself, if it did (R9.2 "How
    /// a verifier reports itself"; Atem's proposal, for Astation's
    /// agreement).
    pub fn verifier(&self) -> Option<&crate::membership::VerifierInventory> {
        self.verifier.as_ref()
    }

    pub fn to_json(&self) -> Value {
        let mut data = json!({
            "v": 1, "op": "welcome", "id": self.id,
            "account_id": self.account_id, "atem_device_id": self.atem_device_id,
            "host_trust_gen": self.host_trust_gen, "runtime_gen": self.runtime_gen,
            "controller_session": self.controller_session, "attachment_gen": self.attachment_gen,
            "client_kind": self.client_kind.as_str(),
            "permissions": self.permissions.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
            "authorization_ms_left": self.authorization_ms_left, "server_time": self.server_time,
            "revision": self.revision, "features": self.features,
            "principal": self.principal, "head": self.head.to_json(),
            "pending_recovery": self.pending_recovery.iter().map(PendingRecovery::to_json).collect::<Vec<_>>(),
            "channel_id": self.channel_id,
        });
        if let Some(re) = &self.re {
            data["re"] = json!(re);
        }
        if let Some(scope) = &self.scope {
            data["scope"] = scope.to_json();
        }
        if let Some(verifier) = &self.verifier {
            data["verifier"] = verifier.to_json();
        }
        if let Some(name) = &self.display_name {
            data["display_name"] = json!(name.as_str());
        }
        if let Some(cred) = &self.cred {
            data["cred"] = cred.to_json();
        }
        json!({"type": "session", "data": data})
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_json().to_string().into_bytes()
    }

    /// Reads a `welcome`'s `data` (unknown fields ignored, §1; every field
    /// above required, `scope`, `verifier`, `display_name` and `cred`
    /// optional, `verifier` read strictly inside:
    /// [`crate::membership::VerifierInventory::from_json`]; `display_name`
    /// a string in its canonical form: [`crate::identity::DisplayName::read`];
    /// `cred` strictly: [`crate::session::creds::CredState::from_json`]).
    /// The client's checks against its own state are [`crate::connect`]'s.
    pub fn from_data(data: &Value) -> Result<Welcome, &'static str> {
        use crate::membership::VerifierInventory;
        use crate::principal::{ClientKind, Permission, ScopeView};
        use crate::session::creds::CredState;
        let o = data.as_object().ok_or("welcome")?;
        if o.get("op").and_then(Value::as_str) != Some("welcome") {
            return Err("op");
        }
        let s = |k: &'static str| -> Result<String, &'static str> {
            o.get(k).and_then(Value::as_str).map(str::to_owned).ok_or(k)
        };
        let n = |k: &'static str| -> Result<u64, &'static str> {
            o.get(k).and_then(Value::as_u64).ok_or(k)
        };
        let permissions = o
            .get("permissions")
            .and_then(Value::as_array)
            .ok_or("permissions")?
            .iter()
            .map(|p| match p.as_str() {
                Some("view") => Ok(Permission::View),
                Some("control") => Ok(Permission::Control),
                _ => Err("permissions"),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let features = o
            .get("features")
            .and_then(Value::as_array)
            .ok_or("features")?
            .iter()
            .map(|f| f.as_str().map(str::to_owned).ok_or("features"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Welcome {
            id: s("id")?,
            re: match o.get("re") {
                None => None,
                Some(v) => Some(v.as_str().ok_or("re")?.to_owned()),
            },
            account_id: s("account_id")?,
            atem_device_id: s("atem_device_id")?,
            host_trust_gen: n("host_trust_gen")?,
            runtime_gen: s("runtime_gen")?,
            controller_session: s("controller_session")?,
            attachment_gen: s("attachment_gen")?,
            client_kind: ClientKind::parse(&s("client_kind")?).ok_or("client_kind")?,
            permissions,
            authorization_ms_left: n("authorization_ms_left")?,
            server_time: n("server_time")?,
            revision: n("revision")?,
            features,
            principal: s("principal")?,
            scope: match o.get("scope") {
                None => None,
                Some(v) => Some(ScopeView::from_json(v).ok_or("scope")?),
            },
            head: o.get("head").and_then(Head::from_json).ok_or("head")?,
            pending_recovery: o
                .get("pending_recovery")
                .and_then(pending_list)
                .ok_or("pending_recovery")?,
            channel_id: s("channel_id")?,
            verifier: match o.get("verifier") {
                None => None,
                Some(v) => Some(VerifierInventory::from_json(v)?),
            },
            display_name: match o.get("display_name") {
                None => None,
                Some(v) => Some(
                    v.as_str()
                        .and_then(crate::identity::DisplayName::read)
                        .ok_or("display_name")?,
                ),
            },
            cred: match o.get("cred") {
                None => None,
                Some(v) => Some(CredState::from_json(v).map_err(|_| "cred")?),
            },
        })
    }
}

// ------------------------------------------------- the new session ops

fn session(data: Value) -> Value {
    json!({"type": "session", "data": data})
}

/// `membership{entries}` (C→H): entries carried on an open channel.
pub fn membership_op(id: &str, entries: &[SignedObject]) -> Value {
    session(json!({"v": 1, "op": "membership", "id": id,
        "entries": entries.iter().map(SignedObject::to_json).collect::<Vec<_>>()}))
}

/// `membership_head{re?, head, pending_recovery}` (H→C): the reply to
/// `membership`, or an event when the head moves or a pending entry changes.
pub fn membership_head(
    id: &str,
    re: Option<&str>,
    head: Head,
    pending: &[PendingRecovery],
) -> Value {
    let mut data = json!({"v": 1, "op": "membership_head", "id": id, "head": head.to_json(),
        "pending_recovery": pending.iter().map(PendingRecovery::to_json).collect::<Vec<_>>()});
    if let Some(re) = re {
        data["re"] = json!(re);
    }
    session(data)
}

/// `revoke_grant{grant_id}` (C→H).
pub fn revoke_grant(id: &str, grant_id: &str) -> Value {
    session(json!({"v": 1, "op": "revoke_grant", "id": id, "grant_id": grant_id}))
}

/// `grant_revoked{re}` (H→C).
pub fn grant_revoked(id: &str, re: &str) -> Value {
    session(json!({"v": 1, "op": "grant_revoked", "id": id, "re": re}))
}

/// `approval_seen{binding, approval_id}` (C→H, §R9.9): send only when the
/// card was rendered in a focused foreground window and the user was active
/// in the last 60 s.
pub fn approval_seen(id: &str, binding: &Value, approval_id: &str) -> Value {
    session(
        json!({"v": 1, "op": "approval_seen", "id": id, "binding": binding,
        "approval_id": approval_id}),
    )
}

/// `seen{re}` (H→C).
pub fn seen(id: &str, re: &str) -> Value {
    session(json!({"v": 1, "op": "seen", "id": id, "re": re}))
}

/// Whether a host whose welcome lists `features` serves `host_enc_key_get`
/// and `host_enc_key_new`: [`SENDERS_FEATURE`] or [`NATIVE_MAIL_FEATURE`]
/// listed, either of which brings the host encryption key
/// (designs/offline-tasks.md §3.1). The client core sends neither to a
/// host without one ("host feature not available").
///
/// [`SENDERS_FEATURE`]: crate::session::host_work::SENDERS_FEATURE
/// [`NATIVE_MAIL_FEATURE`]: crate::session::host_work::NATIVE_MAIL_FEATURE
pub fn host_enc_key_allowed(features: &[String]) -> bool {
    use crate::session::host_work::{NATIVE_MAIL_FEATURE, SENDERS_FEATURE};
    features
        .iter()
        .any(|f| f == SENDERS_FEATURE || f == NATIVE_MAIL_FEATURE)
}

/// `host_enc_key_get{}` (C→H, feature [`SENDERS_FEATURE`] or
/// [`NATIVE_MAIL_FEATURE`], [`host_enc_key_allowed`]; delegated host-work
/// design II.4.1, session-v1 R9.14): a native manager asks the host for the
/// encryption key it vouches for, to draft the `host_enc_key` device-list
/// entry. The host answers one [`HostEncKey`]. Only native members holding
/// `manage` at the host's head get it (the channel admits no service or
/// browser; `manage` is checked when the host handles it). Nothing here
/// advertises the op.
///
/// [`SENDERS_FEATURE`]: crate::session::host_work::SENDERS_FEATURE
/// [`NATIVE_MAIL_FEATURE`]: crate::session::host_work::NATIVE_MAIL_FEATURE
pub fn host_enc_key_get(id: &str) -> Value {
    session(json!({"v": 1, "op": "host_enc_key_get", "id": id}))
}

/// A `host_enc_key_get` as the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEncKeyGet {
    pub id: String,
}

impl HostEncKeyGet {
    /// Reads a received plaintext, strictly (I-JSON, no duplicate keys):
    /// exactly `{"type":"session","data":{"v":1,"op":"host_enc_key_get",
    /// "id":<UUID v4>}}`. `Err` is a short reason, fit for the error's
    /// `detail`.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not a host_enc_key_get message";
        let root = StrictValue::parse(plain, MAX_PLAINTEXT).map_err(|_| "not strict JSON")?;
        let value = root.value();
        let data = value
            .as_object()
            .filter(|o| o.len() == 2 && value["type"] == "session")
            .and_then(|_| value["data"].as_object())
            .filter(|d| {
                d.len() == 3
                    && d.get("v").and_then(Value::as_u64) == Some(1)
                    && d.get("op").and_then(Value::as_str) == Some("host_enc_key_get")
            })
            .ok_or(SHAPE)?;
        let id = data
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| is_uuid_v4(id))
            .ok_or(SHAPE)?;
        Ok(HostEncKeyGet { id: id.to_owned() })
    }
}

/// `host_enc_key_new{id, request_id}` (C→H, feature [`SENDERS_FEATURE`] or
/// [`NATIVE_MAIL_FEATURE`], [`host_enc_key_allowed`]; the routine rotation
/// of a host's encryption key, agreed with Astation on 2026-11-23, #120
/// comment 7089435308): a native manager asks the host for a *new* key, to
/// draft a `host_enc_key` entry that rotates the one the device list holds. The host answers one [`HostEncKey`] with this
/// request's `request_id` and `state: "pending"`: the key the host made for
/// a rotation (or its own key no entry has set yet), at most one such key
/// at a time; whether the device list holds it by now is for the manager's
/// own log to say. Any request while that key isn't set, from this manager
/// or another, gets it; a retry under the same `request_id` gets the same
/// key, before or after an entry set it (the host keeps a bounded record of
/// the `request_id`s it answered). Only native members holding `manage` at
/// the host's head get it, checked at every request and retry, as for
/// [`host_enc_key_get`], which stays a pure read. `request_id` is a UUID v4
/// the answer echoes.
///
/// [`SENDERS_FEATURE`]: crate::session::host_work::SENDERS_FEATURE
/// [`NATIVE_MAIL_FEATURE`]: crate::session::host_work::NATIVE_MAIL_FEATURE
pub fn host_enc_key_new(id: &str, request_id: &str) -> Value {
    session(json!({"v": 1, "op": "host_enc_key_new", "id": id, "request_id": request_id}))
}

/// A `host_enc_key_new` as the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEncKeyNew {
    pub id: String,
    pub request_id: String,
}

impl HostEncKeyNew {
    /// Reads a received plaintext, strictly (I-JSON, no duplicate keys):
    /// exactly `{"type":"session","data":{"v":1,"op":"host_enc_key_new",
    /// "id":<UUID v4>,"request_id":<UUID v4>}}`. `Err` is a short reason,
    /// fit for the error's `detail`.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not a host_enc_key_new message";
        let root = StrictValue::parse(plain, MAX_PLAINTEXT).map_err(|_| "not strict JSON")?;
        let value = root.value();
        let data = value
            .as_object()
            .filter(|o| o.len() == 2 && value["type"] == "session")
            .and_then(|_| value["data"].as_object())
            .filter(|d| {
                d.len() == 4
                    && d.get("v").and_then(Value::as_u64) == Some(1)
                    && d.get("op").and_then(Value::as_str) == Some("host_enc_key_new")
            })
            .ok_or(SHAPE)?;
        let uuid = |k: &str| {
            data.get(k)
                .and_then(Value::as_str)
                .filter(|s| is_uuid_v4(s))
                .map(str::to_owned)
                .ok_or(SHAPE)
        };
        Ok(HostEncKeyNew {
            id: uuid("id")?,
            request_id: uuid("request_id")?,
        })
    }
}

/// The one state a `host_enc_key_new`'s answer names: a key the host
/// handed out for a rotation, no entry having set it when the host first
/// answered for it; a retry's answer keeps it after an entry set the key
/// (no other wire value: the manager's own log says whether it is set, so a
/// retry after the promotion can still read `pending`; Atem's reading,
/// agreed with Astation, #120 comment 7208696433; host-work-v1 §11.5).
pub const HOST_ENC_KEY_PENDING: &str = "pending";

/// `host_enc_key{re, host_id, host_trust_gen, enc_key, enc_sig}` (H→C): the
/// answer to one `host_enc_key_get`, and with `request_id` and `state:
/// "pending"` the answer to one `host_enc_key_new`. The host's X25519 key
/// for its current trust generation (its current key, or for a new key its
/// pending one) and the host's `enc_sig` over it, by its `host_key` (the
/// newest `add_host`'s), in the `host_enc_key` entry's own forms: what a
/// manager needs to draft the entry ([`HostEncKey::action`]). The binding
/// verifies on its own, so the channel needs no trust: the device-list
/// verifier checks it against the chain (`bad_enc_sig`,
/// `host_trust_gen_not_current`), and `check_change` says first when the
/// key was set before (`enc_key_reused`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostEncKey {
    pub id: String,
    /// The `id` of the `host_enc_key_get` or `host_enc_key_new` it answers.
    pub re: String,
    /// A `host_enc_key_new`'s answer: that request's `request_id` (on the
    /// wire with `state: "pending"`, [`HOST_ENC_KEY_PENDING`]). `None` for a
    /// `host_enc_key_get`'s answer, which carries neither field.
    pub request_id: Option<String>,
    /// The host's `atem_device_id` (its `host_id` in the device list).
    pub host_id: String,
    pub host_trust_gen: u64,
    /// X25519.
    pub enc_key: crate::keys::PublicKey,
    /// 64 bytes: Ed25519 by the host's `host_key` over
    /// [`crate::membership::host_enc_sig_input`].
    pub enc_sig: Vec<u8>,
}

impl HostEncKey {
    /// Reads a `host_enc_key`'s `data`: exactly its fields, UUID v4 ids, an
    /// id-grammar `host_id`, a generation of 1 or more, an X25519 key and a
    /// 64-byte signature; for a `host_enc_key_new`'s answer also a UUID v4
    /// `request_id` and `state: "pending"`, both or neither.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        if o.get("op").and_then(Value::as_str) != Some("host_enc_key") {
            return Err("op");
        }
        if o.get("v").and_then(Value::as_u64) != Some(1) {
            return Err("v");
        }
        let uuid = |k: &'static str| -> Result<String, &'static str> {
            o.get(k)
                .and_then(Value::as_str)
                .filter(|s| is_uuid_v4(s))
                .map(str::to_owned)
                .ok_or(k)
        };
        let request_id = match (o.get("request_id"), o.get("state")) {
            (None, None) => None,
            (Some(_), Some(state)) if state.as_str() == Some(HOST_ENC_KEY_PENDING) => {
                Some(uuid("request_id")?)
            }
            (_, Some(_)) => return Err("state"),
            (Some(_), None) => return Err("request_id"),
        };
        // `v`, `op`, `id`, `re`, `host_id`, `host_trust_gen`, `enc_key`,
        // `enc_sig`, and a new key's `request_id` and `state`.
        if o.len() != 8 + 2 * usize::from(request_id.is_some()) {
            return Err("fields");
        }
        let host_id = o
            .get("host_id")
            .and_then(Value::as_str)
            .filter(|id| crate::membership::entry::id_ok(id))
            .ok_or("host_id")?
            .to_owned();
        let host_trust_gen = o
            .get("host_trust_gen")
            .and_then(Value::as_u64)
            .filter(|g| (1..=crate::canonical::MAX_SAFE_INTEGER).contains(g))
            .ok_or("host_trust_gen")?;
        let enc_key = o
            .get("enc_key")
            .and_then(|k| crate::keys::PublicKey::from_json_as(k, crate::keys::Alg::X25519).ok())
            .ok_or("enc_key")?;
        let enc_sig = o
            .get("enc_sig")
            .and_then(Value::as_str)
            .and_then(|s| crate::encoding::b64u_decode_array::<64>(s).ok())
            .ok_or("enc_sig")?
            .to_vec();
        Ok(HostEncKey {
            id: uuid("id")?,
            re: uuid("re")?,
            request_id,
            host_id,
            host_trust_gen,
            enc_key,
            enc_sig,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        let mut message = session(
            json!({"v": 1, "op": "host_enc_key", "id": self.id, "re": self.re,
            "host_id": self.host_id, "host_trust_gen": self.host_trust_gen,
            "enc_key": self.enc_key.to_json(), "enc_sig": b64u(&self.enc_sig)}),
        );
        if let Some(request_id) = &self.request_id {
            message["data"]["request_id"] = json!(request_id);
            message["data"]["state"] = json!(HOST_ENC_KEY_PENDING);
        }
        message
    }

    /// Whether this answers the `host_enc_key_get` whose `id` is
    /// `request_id` on a channel to `host_id` at `host_trust_gen` (the
    /// welcome's `atem_device_id` and `host_trust_gen`): a key of another
    /// host or generation is no answer, nor is a new key's answer.
    pub fn answers(&self, request_id: &str, host_id: &str, host_trust_gen: u64) -> bool {
        self.request_id.is_none()
            && self.re == request_id
            && self.host_id == host_id
            && self.host_trust_gen == host_trust_gen
    }

    /// Whether this answers the `host_enc_key_new{id, request_id}` sent on a
    /// channel to `host_id` at `host_trust_gen`: both of that request's
    /// ids echoed, from that host at that generation.
    pub fn answers_new(
        &self,
        id: &str,
        request_id: &str,
        host_id: &str,
        host_trust_gen: u64,
    ) -> bool {
        self.request_id.as_deref() == Some(request_id)
            && self.re == id
            && self.host_id == host_id
            && self.host_trust_gen == host_trust_gen
    }

    /// The `host_enc_key` action a manager drafts from it
    /// ([`crate::membership::host_enc_key`]); `retire_previous` after a
    /// suspected compromise, `signed_at` the time it signs.
    pub fn action(
        &self,
        retire_previous: bool,
        signed_at: u64,
    ) -> Result<crate::membership::Action, crate::membership::Invalid> {
        crate::membership::host_enc_key(
            &self.host_id,
            self.host_trust_gen,
            &self.enc_key,
            &self.enc_sig,
            retire_previous,
            signed_at,
        )
    }
}

/// A session-family message a client received, r9's own ops read here; the
/// rest goes to r8's decoder ([`crate::session::wire::decode`]).
#[derive(Debug, Clone, PartialEq)]
pub enum Incoming {
    Welcome(Box<Welcome>),
    /// A session `error` with r9's fields (also for r8's codes).
    Error(Box<SessionError>),
    MembershipHead {
        re: Option<String>,
        head: Head,
        pending_recovery: Vec<PendingRecovery>,
    },
    GrantRevoked {
        re: String,
    },
    Seen {
        re: String,
    },
    HostWorkResult(Box<crate::session::host_work::Response>),
    /// A `host_enc_key` (H→C), the answer to `host_enc_key_get` or
    /// `host_enc_key_new`.
    HostEncKey(Box<HostEncKey>),
    /// An `unlock_pending` (H→C), the answer to `unlock_get` (unlock
    /// custody, feature `host.unlock`) or `unlock_begin` (`host.creds`).
    UnlockPending(Box<crate::session::unlock::UnlockPending>),
    /// An `unlock_result` (H→C), the answer to `unlock_answer`.
    UnlockResult(crate::session::unlock::UnlockResult),
    /// A `key_info` (H→C), the answer to `key_get` (K delivery, feature
    /// `host.keys`).
    KeyInfo(Box<crate::session::keys::KeyInfo>),
    /// A `key_put_result` (H→C), the answer to `key_put`.
    KeyPutResult(crate::session::keys::KeyPutResult),
    /// A `cred_requests_result` (H→C), the answer to `cred_requests`
    /// (feature `host.creds`).
    CredRequestsResult(Box<crate::session::creds::CredRequestsResult>),
    /// A `cred_answer_result` (H→C), the answer to `cred_answer`.
    CredAnswerResult(crate::session::creds::CredAnswerResult),
    /// A `host_lock_result` (H→C), the answer to `host_lock`.
    HostLockResult(crate::session::creds::HostLockResult),
    /// A `cred_changed` (H→C): the host's lock state changed.
    CredChanged(Box<crate::session::creds::CredChanged>),
    /// A `load` (H→C): what is used of the host's machine.
    Load(Box<crate::session::load::Load>),
    /// A `commands` (H→C, feature `host.commands`): whether commands are on,
    /// the answer to `commands_set` or an event.
    Commands(crate::session::commands::Commands),
    /// A `command` (H→C): a run as it is now, the answer to `command_run` and
    /// `command_stop` or an event.
    Command(Box<crate::session::commands::CommandChanged>),
    /// A `command_runs` (H→C), the answer to `command_open`.
    CommandRuns(Box<crate::session::commands::CommandRuns>),
    /// A `command_text` (H→C), the answer to `command_read`.
    CommandText(Box<crate::session::commands::CommandText>),
    /// Any other message (r8's session ops, terminal-v1, chat-v1).
    Other,
}

impl Incoming {
    /// Classifies a record's plaintext. `Err` for something that isn't a
    /// readable session-family message, or an r9 op with bad fields.
    pub fn parse(plain: &[u8]) -> Result<Incoming, &'static str> {
        let root = crate::canonical::parse_strict(
            plain,
            MAX_PLAINTEXT,
            crate::canonical::Numbers::AllowFractions,
        )
        .map_err(|_| "not strict JSON")?;
        if root.get("type").and_then(Value::as_str) != Some("session") {
            return Ok(Incoming::Other);
        }
        let data = root.get("data").ok_or("data")?;
        let re = || data.get("re").and_then(Value::as_str).map(str::to_owned);
        Ok(match data.get("op").and_then(Value::as_str).ok_or("op")? {
            "welcome" => Incoming::Welcome(Box::new(Welcome::from_data(data)?)),
            "error" => Incoming::Error(Box::new(SessionError::from_data(data).ok_or("error")?)),
            "membership_head" => Incoming::MembershipHead {
                re: re(),
                head: data.get("head").and_then(Head::from_json).ok_or("head")?,
                pending_recovery: data
                    .get("pending_recovery")
                    .and_then(pending_list)
                    .ok_or("pending_recovery")?,
            },
            "grant_revoked" => Incoming::GrantRevoked {
                re: re().ok_or("re")?,
            },
            "seen" => Incoming::Seen {
                re: re().ok_or("re")?,
            },
            "host_work_result" => Incoming::HostWorkResult(Box::new(
                crate::session::host_work::Response::from_data(data)?,
            )),
            "host_enc_key" => Incoming::HostEncKey(Box::new(HostEncKey::from_data(data)?)),
            "unlock_pending" => Incoming::UnlockPending(Box::new(
                crate::session::unlock::UnlockPending::from_data(data)?,
            )),
            "unlock_result" => {
                Incoming::UnlockResult(crate::session::unlock::UnlockResult::from_data(data)?)
            }
            "key_info" => {
                Incoming::KeyInfo(Box::new(crate::session::keys::KeyInfo::from_data(data)?))
            }
            "key_put_result" => {
                Incoming::KeyPutResult(crate::session::keys::KeyPutResult::from_data(data)?)
            }
            "cred_requests_result" => Incoming::CredRequestsResult(Box::new(
                crate::session::creds::CredRequestsResult::from_data(data)?,
            )),
            "cred_answer_result" => Incoming::CredAnswerResult(
                crate::session::creds::CredAnswerResult::from_data(data)?,
            ),
            "host_lock_result" => {
                Incoming::HostLockResult(crate::session::creds::HostLockResult::from_data(data)?)
            }
            "cred_changed" => Incoming::CredChanged(Box::new(
                crate::session::creds::CredChanged::from_data(data)?,
            )),
            "load" => Incoming::Load(Box::new(crate::session::load::Load::from_data(data)?)),
            "commands" => Incoming::Commands(crate::session::commands::Commands::from_data(data)?),
            "command" => Incoming::Command(Box::new(
                crate::session::commands::CommandChanged::from_data(data)?,
            )),
            "command_runs" => Incoming::CommandRuns(Box::new(
                crate::session::commands::CommandRuns::from_data(data)?,
            )),
            "command_text" => Incoming::CommandText(Box::new(
                crate::session::commands::CommandText::from_data(data)?,
            )),
            _ => Incoming::Other,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `host_enc_key_get` and its answer (delegated host-work design II.4.1:
    /// the manager gets `{enc_pub, enc_sig}` from the host over its channel).
    mod host_enc_key_get {
        use super::*;
        use crate::keys::{Alg, PublicKey};

        const ID: &str = "aaaaaaaa-0000-4000-8000-0000000000e1";
        const REPLY: &str = "aaaaaaaa-0000-4000-8000-0000000000e2";

        fn bytes(message: &Value) -> Vec<u8> {
            message.to_string().into_bytes()
        }

        fn answer() -> HostEncKey {
            HostEncKey {
                id: REPLY.into(),
                re: ID.into(),
                host_id: "host-a".into(),
                host_trust_gen: 2,
                enc_key: PublicKey::new(Alg::X25519, &[9u8; 32]).unwrap(),
                enc_sig: vec![7u8; 64],
                request_id: None,
            }
        }

        fn parse_answer(data: &Value) -> Result<HostEncKey, &'static str> {
            match Incoming::parse(&bytes(&json!({"type": "session", "data": data})))? {
                Incoming::HostEncKey(answer) => Ok(*answer),
                other => panic!("not a host_enc_key: {other:?}"),
            }
        }

        /// The request and its answer, as built, sent and read on each end.
        #[test]
        fn host_enc_key_get_round_trip() {
            // C→H: exactly `v`, `op` and `id`.
            let request = host_enc_key_get(ID);
            assert_eq!(request["type"], "session");
            assert_eq!(
                request["data"],
                json!({"v": 1, "op": "host_enc_key_get", "id": ID})
            );
            assert_eq!(
                HostEncKeyGet::decode(&bytes(&request)),
                Ok(HostEncKeyGet { id: ID.into() })
            );
            // H→C: what a manager needs to draft the `host_enc_key` entry,
            // in the entry's own forms (`enc_key{alg, pub}`, `enc_sig`).
            let sent = answer().to_json();
            assert_eq!(sent["type"], "session");
            assert_eq!(
                sent["data"],
                json!({"v": 1, "op": "host_enc_key", "id": REPLY, "re": ID,
                    "host_id": "host-a", "host_trust_gen": 2,
                    "enc_key": {"alg": "x25519", "pub": b64u(&[9u8; 32])},
                    "enc_sig": b64u(&[7u8; 64])})
            );
            let Ok(Incoming::HostEncKey(read)) = Incoming::parse(&bytes(&sent)) else {
                panic!("a host_enc_key");
            };
            assert_eq!(*read, answer());
            // It answers the request it names, from the host the channel
            // reaches, at that host's trust generation.
            assert!(read.answers(ID, "host-a", 2));
            assert!(!read.answers(REPLY, "host-a", 2));
            assert!(!read.answers(ID, "host-b", 2));
            assert!(!read.answers(ID, "host-a", 1));
            // It drafts the entry the manager signs (the binding is the
            // verifier's to check against the chain).
            assert_eq!(
                read.action(false, 1_793_620_800_000),
                Ok(crate::membership::Action::HostEncKey {
                    host_id: "host-a".into(),
                    host_trust_gen: 2,
                    enc_key: PublicKey::new(Alg::X25519, &[9u8; 32]).unwrap(),
                    enc_sig: vec![7u8; 64],
                    retire_previous: false,
                })
            );
        }

        /// The host reads the request strictly: exactly its fields, a UUID v4
        /// id, strict JSON, as every r9 session op.
        #[test]
        fn the_request_is_read_strictly() {
            let good = host_enc_key_get(ID);
            let refused = |f: &dyn Fn(&mut Value)| {
                let mut m = good.clone();
                f(&mut m);
                assert!(HostEncKeyGet::decode(&bytes(&m)).is_err(), "{m}");
            };
            refused(&|m| m["data"]["extra"] = json!(1));
            refused(&|m| m["data"]["v"] = json!(2));
            refused(&|m| m["data"]["op"] = json!("host_enc_key"));
            refused(&|m| m["data"]["id"] = json!("not-a-uuid"));
            refused(&|m| m["data"]["id"] = json!(null));
            refused(&|m| {
                m["data"].as_object_mut().unwrap().remove("id");
            });
            refused(&|m| m["type"] = json!("terminal"));
            refused(&|m| m["extra"] = json!(1));
            let dup = format!(
                r#"{{"type":"session","data":{{"v":1,"op":"host_enc_key_get","id":"{ID}","id":"{REPLY}"}}}}"#
            );
            assert!(HostEncKeyGet::decode(dup.as_bytes()).is_err());
            assert!(HostEncKeyGet::decode(b"{").is_err());
        }

        /// The answer is read as strictly: every field, no more, `null`
        /// nowhere, an X25519 key and a 64-byte signature, a generation of 1
        /// or more.
        #[test]
        fn the_answer_is_read_strictly() {
            let good = answer().to_json()["data"].clone();
            assert!(parse_answer(&good).is_ok());
            let refused = |f: &dyn Fn(&mut Value)| {
                let mut d = good.clone();
                f(&mut d);
                assert!(parse_answer(&d).is_err(), "{d}");
            };
            refused(&|d| d["extra"] = json!(1));
            refused(&|d| d["v"] = json!(2));
            for field in [
                "id",
                "re",
                "host_id",
                "host_trust_gen",
                "enc_key",
                "enc_sig",
            ] {
                refused(&|d| {
                    d.as_object_mut().unwrap().remove(field);
                });
                refused(&|d| d[field] = json!(null));
            }
            refused(&|d| d["re"] = json!("not-a-uuid"));
            refused(&|d| d["id"] = json!("not-a-uuid"));
            refused(&|d| d["host_id"] = json!(""));
            refused(&|d| d["host_id"] = json!("host a"));
            refused(&|d| d["host_id"] = json!("h".repeat(129)));
            refused(&|d| d["host_trust_gen"] = json!(0));
            refused(&|d| d["host_trust_gen"] = json!("2"));
            refused(&|d| d["enc_key"]["alg"] = json!("ed25519"));
            refused(&|d| d["enc_key"]["pub"] = json!(b64u(&[9u8; 31])));
            refused(&|d| d["enc_key"]["extra"] = json!(1));
            refused(&|d| d["enc_key"] = json!(b64u(&[9u8; 32])));
            refused(&|d| d["enc_sig"] = json!(b64u(&[7u8; 63])));
            refused(&|d| d["enc_sig"] = json!(b64u(&[7u8; 65])));
            refused(&|d| d["enc_sig"] = json!("not base64url!"));
            // A get's answer carries no `request_id` nor `state`.
            refused(&|d| d["state"] = json!("pending"));
            refused(&|d| d["request_id"] = json!(NEW_REQUEST));
        }

        const NEW_REQUEST: &str = "aaaaaaaa-0000-4000-8000-0000000000e3";

        fn pending() -> HostEncKey {
            HostEncKey {
                request_id: Some(NEW_REQUEST.into()),
                ..answer()
            }
        }

        /// `host_enc_key_new{id, request_id}` and its answer, the `host_enc_key`
        /// of a pending key (routine rotation, agreed with Astation on
        /// 2026-11-23, #120 comment 7089435308): the get's answer with this
        /// request's `request_id` and `state: "pending"`.
        #[test]
        fn host_enc_key_new_round_trip() {
            let request = host_enc_key_new(ID, NEW_REQUEST);
            assert_eq!(
                request,
                json!({"type": "session", "data": {"v": 1, "op": "host_enc_key_new",
                    "id": ID, "request_id": NEW_REQUEST}})
            );
            assert_eq!(
                HostEncKeyNew::decode(&bytes(&request)),
                Ok(HostEncKeyNew {
                    id: ID.into(),
                    request_id: NEW_REQUEST.into()
                })
            );
            let sent = pending().to_json();
            assert_eq!(
                sent["data"],
                json!({"v": 1, "op": "host_enc_key", "id": REPLY, "re": ID,
                    "request_id": NEW_REQUEST, "state": "pending",
                    "host_id": "host-a", "host_trust_gen": 2,
                    "enc_key": {"alg": "x25519", "pub": b64u(&[9u8; 32])},
                    "enc_sig": b64u(&[7u8; 64])})
            );
            let read = parse_answer(&sent["data"]).unwrap();
            assert_eq!(read, pending());
            // It answers exactly the `host_enc_key_new` it echoes, from the
            // channel's host at its generation; never a get.
            assert!(read.answers_new(ID, NEW_REQUEST, "host-a", 2));
            assert!(!read.answers_new(ID, REPLY, "host-a", 2));
            assert!(!read.answers_new(REPLY, NEW_REQUEST, "host-a", 2));
            assert!(!read.answers_new(ID, NEW_REQUEST, "host-b", 2));
            assert!(!read.answers_new(ID, NEW_REQUEST, "host-a", 1));
            assert!(!read.answers(ID, "host-a", 2), "no get's answer");
            assert!(!answer().answers_new(ID, NEW_REQUEST, "host-a", 2));
            // It drafts the entry as a get's answer does.
            assert_eq!(
                read.action(true, 1).unwrap(),
                answer().action(true, 1).unwrap()
            );
        }

        /// The request is read as strictly as a get: exactly `v`, `op`, `id`
        /// and `request_id`, both UUID v4.
        #[test]
        fn the_new_request_is_read_strictly() {
            let good = host_enc_key_new(ID, NEW_REQUEST);
            let refused = |f: &dyn Fn(&mut Value)| {
                let mut m = good.clone();
                f(&mut m);
                assert!(HostEncKeyNew::decode(&bytes(&m)).is_err(), "{m}");
            };
            refused(&|m| m["data"]["extra"] = json!(1));
            refused(&|m| m["data"]["v"] = json!(2));
            refused(&|m| m["data"]["op"] = json!("host_enc_key_get"));
            for field in ["id", "request_id"] {
                refused(&|m| m["data"][field] = json!("not-a-uuid"));
                refused(&|m| m["data"][field] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8"));
                refused(&|m| m["data"][field] = json!(null));
                refused(&|m| {
                    m["data"].as_object_mut().unwrap().remove(field);
                });
            }
            refused(&|m| m["type"] = json!("terminal"));
            let dup = format!(
                r#"{{"type":"session","data":{{"v":1,"op":"host_enc_key_new","id":"{ID}","request_id":"{NEW_REQUEST}","request_id":"{REPLY}"}}}}"#
            );
            assert!(HostEncKeyNew::decode(dup.as_bytes()).is_err());
            // A get is no new request, nor the other way round.
            assert!(HostEncKeyNew::decode(&bytes(&host_enc_key_get(ID))).is_err());
            assert!(HostEncKeyGet::decode(&bytes(&good)).is_err());
        }

        /// The pending answer: `request_id` and `state` both or neither, the
        /// state `pending` only.
        #[test]
        fn the_pending_answer_is_read_strictly() {
            let good = pending().to_json()["data"].clone();
            let refused = |f: &dyn Fn(&mut Value)| {
                let mut d = good.clone();
                f(&mut d);
                assert!(parse_answer(&d).is_err(), "{d}");
            };
            for field in ["request_id", "state"] {
                refused(&|d| {
                    d.as_object_mut().unwrap().remove(field);
                });
                refused(&|d| d[field] = json!(null));
            }
            refused(&|d| d["state"] = json!("current"));
            refused(&|d| d["state"] = json!("Pending"));
            refused(&|d| d["request_id"] = json!("not-a-uuid"));
            refused(&|d| d["extra"] = json!(1));
        }
    }

    /// The welcome's optional `verifier` (R9.2 "How a verifier reports
    /// itself", R9.8; Atem's proposal, for Astation's agreement): read
    /// strictly when present, absent as before.
    mod verifier {
        use super::*;
        use crate::membership::{VerifierInventory, known_actions};
        use crate::principal::{ClientKind, Permission};

        fn welcome() -> Welcome {
            Welcome {
                id: "aaaaaaaa-0000-4000-8000-0000000000d1".into(),
                re: Some("aaaaaaaa-0000-4000-8000-0000000000d2".into()),
                account_id: "acct-test-1".into(),
                atem_device_id: "host-a".into(),
                host_trust_gen: 1,
                runtime_gen: "rg".into(),
                controller_session: "cs".into(),
                attachment_gen: "ag".into(),
                client_kind: ClientKind::Native,
                permissions: vec![Permission::View, Permission::Control],
                authorization_ms_left: 1000,
                server_time: 1_793_620_800_000,
                revision: REVISION,
                features: vec!["membership.carry".into()],
                principal: "member:dev-phone".into(),
                scope: None,
                head: Head {
                    seq: 4,
                    hash: crate::Hash32([4; 32]),
                },
                pending_recovery: vec![],
                channel_id: "ch-1".into(),
                verifier: None,
                display_name: None,
                cred: None,
            }
        }

        /// The `data` of a welcome carrying `verifier` as given.
        fn data_with(verifier: Value) -> Value {
            let mut data = welcome().to_json()["data"].clone();
            data["verifier"] = verifier;
            data
        }

        fn read(data: &Value) -> Result<Welcome, &'static str> {
            let bytes = json!({"type": "session", "data": data}).to_string();
            match Incoming::parse(bytes.as_bytes())? {
                Incoming::Welcome(w) => Ok(*w),
                other => panic!("not a welcome: {other:?}"),
            }
        }

        #[test]
        fn welcome_reads_an_optional_verifier() {
            let ours = VerifierInventory::ours();
            assert_eq!(ours.actions(), known_actions());
            let data = data_with(json!({"version": 3, "actions": known_actions()}));
            let w = read(&data).unwrap();
            assert_eq!(w.verifier(), Some(&ours));
            assert_eq!(w.to_json()["data"], data, "written back as read");

            // A newer host may know actions this build doesn't: its names
            // are read, never judged.
            let newer = data_with(json!({"version": 4, "actions": ["add", "zz_later_action"]}));
            let w = read(&newer).unwrap();
            let v = w.verifier().unwrap();
            assert_eq!(
                (v.version(), v.actions()),
                (4, &["add".to_owned(), "zz_later_action".to_owned()][..])
            );

            // The bounds: 64 names, a 32-byte name, the largest version.
            let many: Vec<String> = (0..64).map(|i| format!("a{i:02}")).collect();
            assert_eq!(
                read(&data_with(json!({"version": 3, "actions": many})))
                    .unwrap()
                    .verifier()
                    .unwrap()
                    .actions()
                    .len(),
                64
            );
            let long = format!("a{}", "_".repeat(31));
            assert!(read(&data_with(json!({"version": 3, "actions": [long]}))).is_ok());
            assert!(read(&data_with(json!({"version": u32::MAX, "actions": ["add"]}))).is_ok());
        }

        #[test]
        fn welcome_refuses_a_malformed_verifier() {
            let many: Vec<String> = (0..65).map(|i| format!("a{i:02}")).collect();
            let long = format!("a{}", "_".repeat(32));
            for (why, verifier) in [
                ("null", json!(null)),
                ("not an object", json!([2, ["add"]])),
                (
                    "unknown field",
                    json!({"version": 3, "actions": ["add"], "extra": 1}),
                ),
                ("no version", json!({"actions": ["add"]})),
                ("no actions", json!({"version": 3})),
                ("version 0", json!({"version": 0, "actions": ["add"]})),
                (
                    "version negative",
                    json!({"version": -1, "actions": ["add"]}),
                ),
                (
                    "version a fraction",
                    json!({"version": 1.5, "actions": ["add"]}),
                ),
                (
                    "version a string",
                    json!({"version": "3", "actions": ["add"]}),
                ),
                (
                    "version above u32",
                    json!({"version": u64::from(u32::MAX) + 1, "actions": ["add"]}),
                ),
                (
                    "actions not an array",
                    json!({"version": 3, "actions": "add"}),
                ),
                ("no action", json!({"version": 3, "actions": []})),
                ("65 actions", json!({"version": 3, "actions": many})),
                (
                    "not sorted",
                    json!({"version": 3, "actions": ["remove", "add"]}),
                ),
                (
                    "a duplicate",
                    json!({"version": 3, "actions": ["add", "add"]}),
                ),
                ("not a string", json!({"version": 3, "actions": ["add", 7]})),
                ("empty name", json!({"version": 3, "actions": [""]})),
                ("upper case", json!({"version": 3, "actions": ["Add"]})),
                ("a hyphen", json!({"version": 3, "actions": ["add-host"]})),
                (
                    "a leading digit",
                    json!({"version": 3, "actions": ["1add"]}),
                ),
                (
                    "a leading underscore",
                    json!({"version": 3, "actions": ["_add"]}),
                ),
                ("33 bytes", json!({"version": 3, "actions": [long]})),
            ] {
                assert_eq!(
                    read(&data_with(verifier)).map(|_| ()),
                    Err("verifier"),
                    "{why}"
                );
            }
        }

        #[test]
        fn a_welcome_without_verifier_still_reads() {
            let data = welcome().to_json()["data"].clone();
            assert!(
                data.get("verifier").is_none(),
                "nothing written without one"
            );
            let w = read(&data).unwrap();
            assert_eq!(w.verifier(), None);
            assert_eq!(w, welcome());
            // Other unknown fields are still ignored (§1), beside it or not.
            let mut more = data.clone();
            more["later_field"] = json!({"x": 1});
            assert_eq!(read(&more).unwrap(), welcome());
            let mut both = data_with(json!({"version": 3, "actions": known_actions()}));
            both["later_field"] = json!(1);
            assert_eq!(
                read(&both).unwrap().verifier(),
                Some(&VerifierInventory::ours())
            );
        }

        /// The welcome's optional `display_name` (designs/atem-identity.md;
        /// Atem's proposal, for Astation's agreement): absent as before,
        /// any script in its canonical form, written back as read.
        #[test]
        fn welcome_reads_an_optional_display_name() {
            let data = welcome().to_json()["data"].clone();
            assert!(
                data.get("display_name").is_none(),
                "nothing written without one"
            );
            for name in ["Genie", "私のパソコン端末", "我的电脑 🚀", "a b"] {
                let mut with = data.clone();
                with["display_name"] = json!(name);
                let w = read(&with).unwrap();
                assert_eq!(w.display_name.as_ref().map(|n| n.as_str()), Some(name));
                assert_eq!(w.to_json()["data"], with, "written back as read");
            }
        }

        /// A `display_name` that isn't a string in its canonical form
        /// refuses the welcome, as a malformed `verifier` does.
        #[test]
        fn welcome_refuses_a_malformed_display_name() {
            for (why, name) in [
                ("null", json!(null)),
                ("a number", json!(7)),
                ("empty", json!("")),
                ("blank", json!("   ")),
                ("untrimmed", json!(" Genie")),
                ("not NFC", json!("e\u{301}cole")),
                ("a control character", json!("a\u{7}b")),
                ("a bidi override", json!("evil\u{202e}gpj")),
                ("a line separator", json!("a\u{2028}b")),
                ("private use", json!("pua\u{e000}")),
                ("65 characters", json!("名".repeat(65))),
            ] {
                let mut data = welcome().to_json()["data"].clone();
                data["display_name"] = name;
                assert_eq!(read(&data).map(|_| ()), Err("display_name"), "{why}");
            }
        }

        /// The welcome's optional `cred` (designs/credentials.md "Lock
        /// states"): absent as before, written back as read; one that isn't
        /// a `cred` state refuses the welcome.
        #[test]
        fn welcome_reads_an_optional_cred_and_refuses_a_malformed_one() {
            let data = welcome().to_json()["data"].clone();
            assert!(data.get("cred").is_none(), "nothing written without one");
            let locked = json!({"state": "locked", "since": 1_793_264_007_000_u64,
                "cause": "start", "lock": 0, "defaults": []});
            let mut with = data.clone();
            with["cred"] = locked.clone();
            let w = read(&with).unwrap();
            assert_eq!(w.cred.as_ref().unwrap().to_json(), locked);
            assert_eq!(w.to_json()["data"], with, "written back as read");
            let mut open = locked;
            open["state"] = json!("unlocked");
            for (why, cred) in [
                ("null", json!(null)),
                ("a word", json!("locked")),
                ("a member it hasn't", json!({"state": "locked"})),
                ("an open state no grant caused", open),
            ] {
                let mut data = data.clone();
                data["cred"] = cred;
                assert_eq!(read(&data).map(|_| ()), Err("cred"), "{why}");
            }
        }
    }

    /// r8 §F: a `lease_held` names the holder; the client keeps it (a
    /// confirmed takeover sends it back as `expected_controller`), and the
    /// wire form the bindings hand to apps carries it.
    #[test]
    fn a_lease_held_error_keeps_its_controller() {
        let data = json!({"v": 1, "op": "error", "id": "aaaaaaaa-0000-4000-8000-000000000001",
            "re": "aaaaaaaa-0000-4000-8000-000000000002", "code": "lease_held",
            "controller": {"controller_session": "cccccccc-0000-4000-8000-000000000003",
                           "lease_epoch": 4}});
        let e = SessionError::from_data(&data).unwrap();
        let c = e.controller.clone().unwrap();
        assert_eq!(c.controller_session, "cccccccc-0000-4000-8000-000000000003");
        assert_eq!(c.lease_epoch, 4);
        assert_eq!(e.to_json()["data"]["controller"], data["controller"]);
        // Absent or null: none; mistyped: not an error message we read.
        let mut none = data.clone();
        none["controller"] = Value::Null;
        assert!(SessionError::from_data(&none).unwrap().controller.is_none());
        none.as_object_mut().unwrap().remove("controller");
        assert!(SessionError::from_data(&none).unwrap().controller.is_none());
        let mut bad = data.clone();
        bad["controller"]["lease_epoch"] = json!("4");
        assert!(SessionError::from_data(&bad).is_none());
    }
}
