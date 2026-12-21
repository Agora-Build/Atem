//! K delivery on an r9 channel (e2e-encryption.md "K rotation v2 (#234)",
//! "The `host.keys` carrier"; session-v1 R9.16), feature [`KEYS_FEATURE`]
//! (`host.keys`). A custodian told by a host's `key_needed` hint
//! ([`crate::push::KeyHint`]) that it lacks a key, a state or `on` opens a
//! channel to the host (which authenticates the host by its
//! `host_channel_key`), asks what it holds and needs, and puts what it
//! signs:
//!
//! - `key_get{id}` ([`key_get`], [`KeyGet`]) → `key_info{re, device_id,
//!   device_pub, head, current_kid, locked, held, lacking, state, need,
//!   pending, migration, held_plain, held_vaults}` ([`KeyInfo`]): what a grant must name
//!   (the list carries no `device_pub`) and what counts on the host at its
//!   committed head;
//! - `key_put{id, state?, grants}` ([`key_put`], [`KeyPut`]): an optional
//!   `atem-account-state-v2` and 0 to 8 `atem-grant-v2`s, at least one item
//!   in all → `key_put_result{re, state?, grants}` ([`KeyPutResult`]), one
//!   [`ItemResult`] per item, the grants in the request's order:
//!   `applied`, `duplicate`, `pending` or `refused`, with a code for the
//!   last two ([`crate::account_key::KeyCode`]) and an optional `detail`.
//!
//! As `host_enc_key_get` and the unlock ops: each request has a fresh `id`,
//! each answer carries `re` (and an `id` of its own), and a refusal is
//! session-v1 §7's `error{re, code, detail?}` ([`KeysError`]).
//!
//! **Who may call them** ([`crate::principal::Need::Keys`]): a native member
//! (the channel's check, before any field is read), then a custodian at the
//! host's committed head ([`may_keys`]), nobody on a frozen list: exactly
//! [`crate::session::unlock::may_unlock`].
//!
//! **The host's order** (as `host_enc_key_get` and R9.15's): the channel's
//! check, `unsupported_version` (`host.keys is not advertised`),
//! `invalid_request` (the readers below), `forbidden` (not a custodian),
//! `busy` ([`BUSY_AGENT`]: the cred agent unavailable or the list
//! unreadable; [`BUSY_CALLS`]: more than [`MAX_KEY_CALLS`] waiting), then the
//! answer.
//!
//! **Atem's readings, for Astation's confirmation:**
//! - R-10: `key_info`'s fields beyond the agreed four (`device_id`,
//!   `device_pub`, the kids held, the kid lacking);
//! - R-11: the state is judged before the grants;
//! - R-12: no memo: every outcome is a function of the host's book, so a
//!   resend after a lost result is judged again and gets `duplicate` for
//!   what applied;
//! - R-20: `key_info.held_plain`, the items (memory rows, skill rows,
//!   vault fields) the host's last migration pass under the counting
//!   `enabling` held because the relay served them in plain text, with no
//!   evidence on the host that the account was encrypted before: they may
//!   be legacy rows a rotation cut off from the account's first migration,
//!   so the host keeps no report (no `need: on`) until the owner decides in
//!   Astation (#130's quarantine); 0 otherwise (also when the host holds
//!   such rows on evidence: they are the relay's, and it reports); and
//!   `key_info.held_vaults`, of those, the vaults that wait whole for a
//!   plain summary (the relay's rewrite can't leave a summary out): their
//!   sealed entries stay under the older key, so a manager signing `on`
//!   without this host's report would lose them;
//! - the readers take only shapes: statements, signatures and seals are the
//!   judgement's (`refused`), never `invalid_request` (as R9.15).
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use crate::account_key::{
    KGrantWire, KeyCode, KeyMode, KeyNeed, KeyStatus, MAX_PENDING, MigrationReport, Outcome,
    SignedStatement,
};
use crate::canonical::StrictValue;
use crate::channel::{MAX_PLAINTEXT, Principal};
use crate::credentials::statements::kid_ok;
use crate::host_route::service_text_ok;
use crate::membership::entry::id_ok;
use crate::membership::{Head, Membership};
use crate::session::r9::{SessionError, code};
use crate::session::wire::is_uuid_v4;

/// The feature a host lists in its welcome when it serves these ops: every
/// r9 welcome on a host with a pinned list, hosting on or off (as
/// `host.unlock`).
pub const KEYS_FEATURE: &str = "host.keys";

/// A `key_put` carries at most this many grants (a `k_backup` lists at most
/// 8 kids).
pub const MAX_GRANTS: usize = 8;

/// The host answers `busy` beyond this many key calls waiting.
pub const MAX_KEY_CALLS: usize = 16;

/// `busy`'s detail when the cred agent is unavailable (or the list
/// unreadable).
pub const BUSY_AGENT: &str = "the cred agent is unavailable";

/// `busy`'s detail beyond [`MAX_KEY_CALLS`] waiting.
pub const BUSY_CALLS: &str = "too many key calls";

/// Whether a host whose welcome lists `features` serves `key_get` and
/// `key_put`. The client core sends neither to a host without it ("host
/// feature not available").
pub fn keys_allowed(features: &[String]) -> bool {
    features.iter().any(|f| f == KEYS_FEATURE)
}

/// Whether `principal` may call the ops at `list`'s head (the host's
/// committed head): a native member that is a custodian there. Nobody on a
/// frozen list.
pub fn may_keys(list: &Membership, principal: &Principal) -> bool {
    crate::session::unlock::may_unlock(list, principal)
}

fn session(data: Value) -> Value {
    json!({"type": "session", "data": data})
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

/// A received session message's `data`, strictly (I-JSON, no duplicate
/// keys): `{"type":"session","data":{…}}`.
fn read_data(plain: &[u8], shape: &'static str) -> Result<Map<String, Value>, &'static str> {
    let root = StrictValue::parse(plain, MAX_PLAINTEXT).map_err(|_| "not strict JSON")?;
    let value = root.value();
    value
        .as_object()
        .filter(|o| o.len() == 2 && value["type"] == "session")
        .and_then(|_| value["data"].as_object())
        .cloned()
        .ok_or(shape)
}

// ------------------------------------------------------------ key_get

/// `key_get{id}` (C→H): what the host holds and needs.
pub fn key_get(id: &str) -> Value {
    session(json!({"v": 1, "op": "key_get", "id": id}))
}

/// A `key_get` as the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyGet {
    pub id: String,
}

impl KeyGet {
    /// Reads a received plaintext, strictly: exactly
    /// `{"type":"session","data":{"v":1,"op":"key_get","id":<UUID v4>}}`.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not a key_get message";
        let data = read_data(plain, SHAPE)?;
        exact(&data, "key_get", &["id"]).ok_or(SHAPE)?;
        Ok(KeyGet {
            id: uuid(&data, "id").map_err(|_| SHAPE)?,
        })
    }
}

// ------------------------------------------------------------ key_info

/// `key_info.state`: the counting state, its kid (the current one) and
/// mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyStateInfo {
    pub kid: String,
    pub mode: KeyMode,
}

/// `key_info` (H→C), the answer to one `key_get`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub id: String,
    /// The `id` of the `key_get` it answers.
    pub re: String,
    /// The host's `atem_device_id`: what a grant names.
    pub device_id: String,
    /// The host's X25519 device key, pinned at its verification: what a
    /// grant is sealed to and names.
    pub device_pub: [u8; 32],
    /// The committed head the host judges at.
    pub head: Head,
    /// `kids[0]` of the newest `k_backup`; none: no key yet.
    pub current_kid: Option<String>,
    /// The cred agent is locked (then nothing is held or lacking, and
    /// nothing needed).
    pub locked: bool,
    /// The kids whose `K` the host holds, in the `k_backup`'s order.
    pub held: Vec<String>,
    /// The current kid when its `K` isn't held.
    pub lacking: Option<String>,
    /// The counting state.
    pub state: Option<KeyStateInfo>,
    pub need: Option<KeyNeed>,
    /// Items kept pending, 0 to 8.
    pub pending: u64,
    /// This host's migration report for the counting `enabling` state.
    pub migration: Option<MigrationReport>,
    /// The items the host's last migration pass under the counting
    /// `enabling` state held without a report (R-20): the relay served them
    /// in plain text, and the host has no evidence the account was
    /// encrypted before. Nonzero only under `enabling` with no report.
    pub held_plain: u64,
    /// Of those, the vaults that wait whole for a plain summary (R-20):
    /// their sealed entries stay under the older key until the owner
    /// decides. Nonzero only beside a nonzero `held_plain`.
    pub held_vaults: u64,
}

impl KeyInfo {
    /// The host's answer to the `key_get` `re` (a fresh `id`) from its cred
    /// agent's status at its committed head, its own device, the migration
    /// report the book serves and the items its last pass held without one
    /// (`held_plain`, R-20), with the vaults that wait whole (`held_vaults`).
    pub fn of_status(
        re: &str,
        device_id: &str,
        device_pub: &[u8; 32],
        status: &KeyStatus,
        migration: Option<&MigrationReport>,
        held_plain: u64,
        held_vaults: u64,
    ) -> Result<Self, &'static str> {
        if !is_uuid_v4(re) {
            return Err("re");
        }
        let info = KeyInfo {
            id: crate::session::new_id(),
            re: re.to_owned(),
            device_id: device_id.to_owned(),
            device_pub: *device_pub,
            head: status.head,
            current_kid: status.current_kid.clone(),
            locked: status.locked,
            held: status.held.clone(),
            lacking: status.lacking.clone(),
            state: status
                .state
                .zip(status.current_kid.clone())
                .map(|(mode, kid)| KeyStateInfo { kid, mode }),
            need: status.need,
            pending: status.pending as u64,
            migration: migration.cloned(),
            held_plain,
            held_vaults,
        };
        info.check()?;
        Ok(info)
    }

    /// What every `key_info` satisfies (the host's builder and the client's
    /// reader alike): the id rule, kids of 8 lowercase hex, and the fields
    /// consistent with each other.
    fn check(&self) -> Result<(), &'static str> {
        if !id_ok(&self.device_id) {
            return Err("device_id");
        }
        let kid = |k: &String| kid_ok(k);
        if self.current_kid.as_ref().is_some_and(|k| !kid(k)) {
            return Err("current_kid");
        }
        if self.held.len() > MAX_GRANTS
            || !self.held.iter().all(kid)
            || (1..self.held.len()).any(|i| self.held[..i].contains(&self.held[i]))
        {
            return Err("held");
        }
        if self.pending > MAX_PENDING as u64 {
            return Err("pending");
        }
        if self.held_plain > crate::canonical::MAX_SAFE_INTEGER
            || (self.held_plain > 0
                && (self.migration.is_some()
                    || self
                        .state
                        .as_ref()
                        .is_none_or(|s| s.mode != KeyMode::Enabling)))
        {
            return Err("held_plain");
        }
        if self.held_vaults > crate::canonical::MAX_SAFE_INTEGER
            || (self.held_vaults > 0 && self.held_plain == 0)
        {
            return Err("held_vaults");
        }
        let Some(current) = &self.current_kid else {
            // No key yet: nothing held, lacking, counting or needed.
            if !self.held.is_empty()
                || self.lacking.is_some()
                || self.state.is_some()
                || self.need.is_some()
                || self.migration.is_some()
            {
                return Err("no current kid");
            }
            return Ok(());
        };
        if self.locked && (!self.held.is_empty() || self.lacking.is_some() || self.need.is_some()) {
            return Err("locked");
        }
        if let Some(lacking) = &self.lacking
            && (lacking != current || self.held.contains(lacking))
        {
            return Err("lacking");
        }
        if !self.locked && self.lacking.is_none() && !self.held.contains(current) {
            return Err("lacking");
        }
        if self.state.as_ref().is_some_and(|s| s.kid != *current) {
            return Err("state");
        }
        if let Some(report) = &self.migration
            && self
                .state
                .as_ref()
                .is_none_or(|s| s.mode != KeyMode::Enabling || s.kid != report.kid)
        {
            return Err("migration");
        }
        let need_ok = match self.need {
            None => true,
            Some(KeyNeed::Grant) => self.lacking.is_some(),
            Some(KeyNeed::State) => self.lacking.is_none() && self.state.is_none(),
            Some(KeyNeed::On) => self.lacking.is_none() && self.migration.is_some(),
        };
        if !need_ok {
            return Err("need");
        }
        Ok(())
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "key_info", "id": self.id, "re": self.re,
            "device_id": self.device_id,
            "device_pub": STANDARD.encode(self.device_pub),
            "head": self.head.to_json(),
            "current_kid": self.current_kid,
            "locked": self.locked,
            "held": self.held,
            "lacking": self.lacking,
            "state": self.state.as_ref().map(|s| json!({"kid": s.kid, "mode": s.mode.as_str()})),
            "need": self.need.map(KeyNeed::as_str),
            "pending": self.pending,
            "migration": self.migration.as_ref().map(MigrationReport::to_json),
            "held_plain": self.held_plain,
            "held_vaults": self.held_vaults,
        }))
    }

    /// Reads a `key_info`'s `data`: exactly its fields, UUID v4 ids, a
    /// 32-byte `device_pub` in standard base64, and every field the rules
    /// [`KeyInfo::of_status`] keeps.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(
            o,
            "key_info",
            &[
                "id",
                "re",
                "device_id",
                "device_pub",
                "head",
                "current_kid",
                "locked",
                "held",
                "lacking",
                "state",
                "need",
                "pending",
                "migration",
                "held_plain",
                "held_vaults",
            ],
        )
        .ok_or("fields")?;
        let nullable_kid = |k: &'static str| -> Result<Option<String>, &'static str> {
            match o.get(k) {
                Some(Value::Null) => Ok(None),
                Some(Value::String(s)) if kid_ok(s) => Ok(Some(s.clone())),
                _ => Err(k),
            }
        };
        let device_pub: [u8; 32] = o
            .get("device_pub")
            .and_then(Value::as_str)
            .filter(|t| t.len() == 44)
            .and_then(|t| STANDARD.decode(t).ok())
            .and_then(|b| b.try_into().ok())
            .ok_or("device_pub")?;
        let held = o
            .get("held")
            .and_then(Value::as_array)
            .ok_or("held")?
            .iter()
            .map(|v| v.as_str().map(str::to_owned).ok_or("held"))
            .collect::<Result<Vec<_>, _>>()?;
        let state = match o.get("state") {
            Some(Value::Null) => None,
            Some(Value::Object(s)) if s.len() == 2 => Some(KeyStateInfo {
                kid: s
                    .get("kid")
                    .and_then(Value::as_str)
                    .filter(|k| kid_ok(k))
                    .ok_or("state")?
                    .to_owned(),
                mode: s
                    .get("mode")
                    .and_then(Value::as_str)
                    .and_then(KeyMode::of_str)
                    .ok_or("state")?,
            }),
            _ => return Err("state"),
        };
        let need = match o.get("need") {
            Some(Value::Null) => None,
            Some(Value::String(n)) => Some(KeyNeed::of_str(n).ok_or("need")?),
            _ => return Err("need"),
        };
        let migration = match o.get("migration") {
            Some(Value::Null) => None,
            Some(v) => Some(MigrationReport::from_json(v).ok_or("migration")?),
            None => return Err("migration"),
        };
        let info = KeyInfo {
            id: uuid(o, "id")?,
            re: uuid(o, "re")?,
            device_id: o
                .get("device_id")
                .and_then(Value::as_str)
                .ok_or("device_id")?
                .to_owned(),
            device_pub,
            head: o.get("head").and_then(Head::from_json).ok_or("head")?,
            current_kid: nullable_kid("current_kid")?,
            locked: o.get("locked").and_then(Value::as_bool).ok_or("locked")?,
            held,
            lacking: nullable_kid("lacking")?,
            state,
            need,
            pending: o.get("pending").and_then(Value::as_u64).ok_or("pending")?,
            migration,
            held_plain: o
                .get("held_plain")
                .and_then(Value::as_u64)
                .ok_or("held_plain")?,
            held_vaults: o
                .get("held_vaults")
                .and_then(Value::as_u64)
                .ok_or("held_vaults")?,
        };
        info.check()?;
        Ok(info)
    }

    /// Whether this answers `get`: its `id` echoed.
    pub fn answers(&self, get: &KeyGet) -> bool {
        self.re == get.id
    }

    /// The host as a grant names it, in `account_id` (the custodian's list's
    /// account).
    pub fn host(&self, account_id: &str) -> crate::account_key::HostKeyIdentity {
        crate::account_key::HostKeyIdentity {
            account_id: account_id.to_owned(),
            device_id: self.device_id.clone(),
            device_pub: self.device_pub,
        }
    }
}

// ------------------------------------------------------------ key_put

/// `key_put{id, state?, grants}` (C→H).
pub fn key_put(id: &str, state: Option<&SignedStatement>, grants: &[KGrantWire]) -> Value {
    let mut data = json!({
        "v": 1, "op": "key_put", "id": id,
        "grants": grants.iter().map(KGrantWire::to_json).collect::<Vec<_>>(),
    });
    if let Some(state) = state {
        data["state"] = state.to_json();
    }
    session(data)
}

/// A `key_put` as the host reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPut {
    pub id: String,
    pub state: Option<SignedStatement>,
    pub grants: Vec<KGrantWire>,
}

impl KeyPut {
    /// Reads a received plaintext, strictly: exactly `{"type":"session",
    /// "data":{"v":1,"op":"key_put","id":<UUID v4>,"grants":[…]}}` with an
    /// optional `state`; `state` a `{statement, signature}` and each grant
    /// the `unlockGrant` shape, each field standard base64 of at most 1 KiB;
    /// 0 to 8 grants, at least one item in all. Shapes only: the
    /// statements are the judgement's.
    pub fn decode(plain: &[u8]) -> Result<Self, &'static str> {
        const SHAPE: &str = "not a key_put message";
        let data = read_data(plain, SHAPE)?;
        let has_state = data.contains_key("state");
        let keys: &[&str] = if has_state {
            &["id", "state", "grants"]
        } else {
            &["id", "grants"]
        };
        exact(&data, "key_put", keys).ok_or(SHAPE)?;
        let id = uuid(&data, "id").map_err(|_| SHAPE)?;
        let state = match data.get("state") {
            None => None,
            Some(v) => Some(SignedStatement::from_json(v).map_err(|_| "state")?),
        };
        let grants = data
            .get("grants")
            .and_then(Value::as_array)
            .filter(|g| g.len() <= MAX_GRANTS)
            .ok_or("grants")?
            .iter()
            .map(|g| KGrantWire::from_json(g).map_err(|_| "grants"))
            .collect::<Result<Vec<_>, _>>()?;
        if state.is_none() && grants.is_empty() {
            return Err("no item");
        }
        Ok(KeyPut { id, state, grants })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        key_put(&self.id, self.state.as_ref(), &self.grants)
    }
}

// ------------------------------------------------------- key_put_result

/// What the host did with one item.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemOutcome {
    Applied,
    Duplicate,
    Pending,
    Refused,
}

impl ItemOutcome {
    pub const ALL: [ItemOutcome; 4] = [
        ItemOutcome::Applied,
        ItemOutcome::Duplicate,
        ItemOutcome::Pending,
        ItemOutcome::Refused,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            ItemOutcome::Applied => "applied",
            ItemOutcome::Duplicate => "duplicate",
            ItemOutcome::Pending => "pending",
            ItemOutcome::Refused => "refused",
        }
    }

    pub fn of_str(outcome: &str) -> Option<ItemOutcome> {
        ItemOutcome::ALL.into_iter().find(|o| o.as_str() == outcome)
    }
}

/// One item's result: its outcome, a code for `pending` (a pending code)
/// and `refused` (any other wire code), and an optional `detail` of 1 to
/// 256 bytes of service text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemResult {
    pub outcome: ItemOutcome,
    pub code: Option<KeyCode>,
    pub detail: Option<String>,
}

impl ItemResult {
    /// The result of a host's [`Outcome`]: a refusal's reason as its
    /// `detail` when it is service text, a pending item's why
    /// ([`KeyCode::pending_reason`]), none otherwise.
    pub fn of(outcome: &Outcome) -> ItemResult {
        match outcome {
            Outcome::Applied => ItemResult {
                outcome: ItemOutcome::Applied,
                code: None,
                detail: None,
            },
            Outcome::Duplicate => ItemResult {
                outcome: ItemOutcome::Duplicate,
                code: None,
                detail: None,
            },
            Outcome::Pending(code) => ItemResult {
                outcome: ItemOutcome::Pending,
                code: Some(*code),
                detail: code.pending_reason().map(str::to_owned),
            },
            Outcome::Refused(refusal) => ItemResult {
                outcome: ItemOutcome::Refused,
                code: Some(refusal.code),
                detail: service_text_ok(&refusal.reason).then(|| refusal.reason.clone()),
            },
        }
    }

    fn check(&self) -> Result<(), &'static str> {
        let code_ok = match (self.outcome, self.code) {
            (ItemOutcome::Applied | ItemOutcome::Duplicate, None) => true,
            (ItemOutcome::Pending, Some(code)) => code.is_pending(),
            (ItemOutcome::Refused, Some(code)) => {
                !code.is_pending() && code != KeyCode::SigningFailed
            }
            _ => false,
        };
        if !code_ok {
            return Err("code");
        }
        if self.detail.as_deref().is_some_and(|d| !service_text_ok(d)) {
            return Err("detail");
        }
        Ok(())
    }

    pub fn to_json(&self) -> Value {
        let mut o = Map::new();
        o.insert("outcome".into(), json!(self.outcome.as_str()));
        if let Some(code) = self.code {
            o.insert("code".into(), json!(code.as_str()));
        }
        if let Some(detail) = &self.detail {
            o.insert("detail".into(), json!(detail));
        }
        Value::Object(o)
    }

    /// Exactly `outcome`, `code` when `pending` or `refused` (and only
    /// then), and an optional `detail`.
    pub fn from_json(value: &Value) -> Result<ItemResult, &'static str> {
        let o = value.as_object().ok_or("item")?;
        if !o
            .keys()
            .all(|k| matches!(k.as_str(), "outcome" | "code" | "detail"))
        {
            return Err("item");
        }
        let result = ItemResult {
            outcome: o
                .get("outcome")
                .and_then(Value::as_str)
                .and_then(ItemOutcome::of_str)
                .ok_or("outcome")?,
            code: match o.get("code") {
                None => None,
                Some(v) => Some(v.as_str().and_then(KeyCode::of_str).ok_or("code")?),
            },
            detail: match o.get("detail") {
                None => None,
                Some(v) => Some(v.as_str().ok_or("detail")?.to_owned()),
            },
        };
        result.check()?;
        Ok(result)
    }
}

/// `key_put_result{re, state?, grants}` (H→C), the answer to one
/// `key_put`: `state` exactly when the `key_put` had one, a result per
/// grant in its order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPutResult {
    pub id: String,
    /// The `id` of the `key_put` it answers.
    pub re: String,
    pub state: Option<ItemResult>,
    pub grants: Vec<ItemResult>,
}

impl KeyPutResult {
    /// The host's answer to the `key_put` `re` (a fresh `id`).
    pub fn new(
        re: &str,
        state: Option<ItemResult>,
        grants: Vec<ItemResult>,
    ) -> Result<Self, &'static str> {
        if !is_uuid_v4(re) {
            return Err("re");
        }
        if grants.len() > MAX_GRANTS || (state.is_none() && grants.is_empty()) {
            return Err("grants");
        }
        for item in state.iter().chain(&grants) {
            item.check()?;
        }
        Ok(KeyPutResult {
            id: crate::session::new_id(),
            re: re.to_owned(),
            state,
            grants,
        })
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        let mut data = json!({
            "v": 1, "op": "key_put_result", "id": self.id, "re": self.re,
            "grants": self.grants.iter().map(ItemResult::to_json).collect::<Vec<_>>(),
        });
        if let Some(state) = &self.state {
            data["state"] = state.to_json();
        }
        session(data)
    }

    /// Reads a `key_put_result`'s `data`: exactly its fields, UUID v4 ids,
    /// an optional `state` and 0 to 8 grants, each an [`ItemResult`], at
    /// least one item in all.
    pub fn from_data(data: &Value) -> Result<Self, &'static str> {
        let o = data.as_object().ok_or("data")?;
        let keys: &[&str] = if o.contains_key("state") {
            &["id", "re", "state", "grants"]
        } else {
            &["id", "re", "grants"]
        };
        exact(o, "key_put_result", keys).ok_or("fields")?;
        let state = match o.get("state") {
            None => None,
            Some(v) => Some(ItemResult::from_json(v)?),
        };
        let grants = o
            .get("grants")
            .and_then(Value::as_array)
            .filter(|g| g.len() <= MAX_GRANTS)
            .ok_or("grants")?
            .iter()
            .map(ItemResult::from_json)
            .collect::<Result<Vec<_>, _>>()?;
        if state.is_none() && grants.is_empty() {
            return Err("no item");
        }
        Ok(KeyPutResult {
            id: uuid(o, "id")?,
            re: uuid(o, "re")?,
            state,
            grants,
        })
    }

    /// Whether this answers `put`: its `id` echoed, a state result exactly
    /// when it had a state, one result per grant.
    pub fn answers(&self, put: &KeyPut) -> bool {
        self.re == put.id
            && self.state.is_some() == put.state.is_some()
            && self.grants.len() == put.grants.len()
    }
}

// --------------------------------------------------------------- errors

/// Why the host refuses a `key_get` or `key_put`: session-v1 §7's
/// `error{re, code, detail?}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeysError {
    /// The caller isn't a custodian at the host's committed head (or the
    /// list is frozen).
    Forbidden,
    /// The message isn't one of these ops' shapes (the reader's reason).
    InvalidRequest(&'static str),
    /// The host doesn't list `host.keys`.
    Unsupported,
    /// [`BUSY_AGENT`] or [`BUSY_CALLS`].
    Busy(&'static str),
}

impl KeysError {
    pub const fn code(self) -> &'static str {
        match self {
            KeysError::Forbidden => code::FORBIDDEN,
            KeysError::InvalidRequest(_) => code::INVALID_REQUEST,
            KeysError::Unsupported => code::UNSUPPORTED_VERSION,
            KeysError::Busy(_) => code::BUSY,
        }
    }

    pub const fn detail(self) -> &'static str {
        match self {
            KeysError::Forbidden => "not a key custodian at the host's head",
            KeysError::InvalidRequest(why) | KeysError::Busy(why) => why,
            KeysError::Unsupported => "host.keys is not advertised",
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
