//! Relay client for /api/memory and /api/skills (skill rows in the skill
//! file transport, `skill_wire`). Request building is pure (unit-tested);
//! `KnowledgeClient` only sends. Auth = the Astation pairing session: the
//! paired Astation is the account, so any machine paired with it (and
//! approved by it) can sync.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::future::Future;
use atem_client::rows::reseal;
use atem_client::rows::scope::RowScope;

use crate::memory::model::{Memory, PulledSkill, Scope, Skill, WireMemory};
use crate::memory::skill_wire::WireSkill;
use crate::memory::store::PendingOp;
use crate::memory::crypto::{
    memory_rewrite_cost, memory_seal_cost, plan_groups, scope_cost, skill_rewrite_cost, skill_seal_cost, Cost,
    EncryptionContext, EncryptionMode, RepoNaming, Steps, WireRow,
};

pub const PULL_LIMIT: u32 = 200;

/// What a migration's rewrite did (`KnowledgeClient::migrate_encryption`):
/// the rows it left under repos this host can't name, and the digest of
/// the repo names it named rows with (`EncryptionContext::names_digest`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rewritten {
    pub left: u64,
    pub names: atem_client::encoding::Hash32,
}

/// What an encryption migration rewrites on the relay, per batch POST.
#[derive(Clone, Copy)]
enum Rewrite {
    Memory,
    Skills,
}

impl Rewrite {
    fn memory(self) -> bool {
        matches!(self, Self::Memory)
    }

    /// Rows per POST.
    fn chunk(self) -> usize {
        match self { Self::Memory => 64, Self::Skills => 16 }
    }

    /// Most bytes of JSON per POST (`fitting`): three quarters of the
    /// Station's cap on the route (2 MiB on `/api/memory/batch`, 16 MiB on
    /// `/api/skills/batch`), so 64 large facts or 16 skills near the 1 MiB
    /// skill limit are cut into more POSTs, never one the route refuses on
    /// every pass. A row larger than that goes alone.
    fn budget(self) -> usize {
        match self {
            Self::Memory => 1536 << 10,
            Self::Skills => 12 << 20,
        }
    }

    /// The row a rewrite op names, for an error.
    fn row(self, op: &Value) -> String {
        let text = |name: &str| match &op[name] {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        match self {
            Self::Memory => format!("memory row {}", text("id")),
            Self::Skills => format!("skill {} version {}", text("name"), text("version")),
        }
    }

    fn refused(self) -> &'static str {
        match self {
            Self::Memory => "relay refused a memory encryption rewrite",
            Self::Skills => "relay refused a skill encryption rewrite",
        }
    }
}

/// The length of `value` as compact JSON, the form a request body is sent
/// in, counted without building the text.
pub(crate) fn json_len(value: &Value) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // A `Value` always serializes, and this writer never fails.
    let _ = serde_json::to_writer(&mut count, value);
    count.0
}

#[derive(Debug, Clone, PartialEq)]
pub struct ApiRequest {
    pub method: &'static str,
    pub url: String,
    pub body: Option<Value>,
}

fn base_trim(b: &str) -> &str {
    b.trim_end_matches('/')
}

fn enc(s: &str) -> String {
    urlencoding::encode(s).into_owned()
}

fn pull(base: &str, client_id: &str, route: &str, since: i64, limit: u32) -> ApiRequest {
    ApiRequest {
        method: "GET",
        url: format!("{}/api/{}?id={}&since={}&limit={}", base_trim(base), route, enc(client_id), since, limit),
        body: None,
    }
}

pub fn memory_pull_request(base: &str, client_id: &str, since: i64, limit: u32) -> ApiRequest {
    pull(base, client_id, "memory", since, limit)
}
pub fn skills_pull_request(base: &str, client_id: &str, since: i64, limit: u32) -> ApiRequest {
    pull(base, client_id, "skills", since, limit)
}

/// A skill named by its scope fields and name, as a query.
fn skill_key_query(scope: &RowScope, name: &str) -> String {
    format!(
        "scope={}&host={}&project={}&repo={}&name={}",
        scope.scope(), enc(scope.host()), enc(scope.project()), enc(scope.repo()), enc(name),
    )
}

pub fn skill_versions_request(base: &str, client_id: &str, scope: &RowScope, name: &str) -> ApiRequest {
    ApiRequest {
        method: "GET",
        url: format!("{}/api/skills/versions?id={}&{}", base_trim(base), enc(client_id), skill_key_query(scope, name)),
        body: None,
    }
}

pub fn skill_version_request(base: &str, client_id: &str, scope: &RowScope, name: &str, version: i64) -> ApiRequest {
    ApiRequest {
        method: "GET",
        url: format!("{}/api/skills/version?id={}&{}&version={}", base_trim(base), enc(client_id), skill_key_query(scope, name), version),
        body: None,
    }
}

/// One entry of `GET /api/skills/versions` (no files).
#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct SkillVersionInfo {
    pub version: i64,
    pub created_at: i64,
    #[serde(default)]
    pub source_agent: String,
    #[serde(default)]
    pub source_machine: String,
    #[serde(default)]
    pub file_count: i64,
    #[serde(default)]
    pub deleted: bool,
    #[serde(default)]
    pub purged: bool,
}

#[derive(Deserialize)]
struct VersionsPage {
    versions: Vec<SkillVersionInfo>,
}
#[derive(Deserialize)]
struct VersionPage {
    skill: WireSkill,
}

/// The per-op answer to a skill push whose base isn't the skill's latest
/// version on the Station, tombstones and purged records included: the
/// Station stores each push at the version it was sealed under or not at
/// all (compare-and-set; Astation PR #76 at 89a2d50, Atem #130).
pub const VERSION_CONFLICT: &str = "version_conflict";

/// The Station's final answer to a write in a scope this host isn't sent,
/// or whose host or project isn't live (memory-and-vault-scopes.md "What
/// Station sends"): of an `add` or a `push` per op, of a vault call as 403.
pub const OUT_OF_SCOPE: &str = "out of scope";

/// The per-op refusals Atem treats as temporary (an owner decision, not the
/// Station's: its route header at 9eb5320 calls every per-op refusal
/// permanent, and `designs/protocol/skill-file-wire.md` at 89a2d50 says only
/// "Policy and store refusals remain per operation; transient failures remain
/// HTTP 503"). Each says an op's protected fields don't match the encryption
/// mode or key the Station has for the account: the route checks each op
/// against the state it read for the batch (`memory …` / `skill does not
/// match the account encryption mode`), and the store repeats the check
/// inside its write transaction (`content does not match …`); Astation
/// `relay-server/src/knowledge_routes.rs` and `knowledge_store.rs` at
/// 9eb5320. That is a race (a mode change, a key rotation, a migration, or a
/// device behind the account's state) unless the op's own value can never
/// pass, which `sync::judge_mode_refusals` finds (`ModeRefusal::Own`). Every
/// other per-op refusal, and any text not listed here, is permanent. Atem
/// asked Astation for a stable retry flag (Atem #130).
pub const TEMPORARY_REFUSALS: [&str; 3] = [
    "memory does not match the account encryption mode",
    "skill does not match the account encryption mode",
    "content does not match the account encryption mode",
];

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct OpResult {
    pub ok: bool,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub canonical_id: Option<String>,
    #[serde(default)]
    pub seq: Option<i64>,
    #[serde(default)]
    pub version: Option<i64>,
    #[serde(default)]
    pub error: Option<String>,
    /// With a `version_conflict`: the skill's latest version on the Station.
    #[serde(default)]
    pub current_version: Option<i64>,
    /// Set by the client, never on the wire: what checking a
    /// `version_conflict` found (`sync::check_conflicts`).
    #[serde(skip)]
    pub check: ConflictCheck,
    /// Set by the client, never on the wire: for a refusal in
    /// `TEMPORARY_REFUSALS`, what the op as it went out makes of it
    /// (`sync::judge_mode_refusals`).
    #[serde(skip)]
    pub mode_refusal: ModeRefusal,
}

/// What a refusal in `TEMPORARY_REFUSALS` means for the op as it went out
/// (`sync::judge_mode_refusals`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ModeRefusal {
    /// Sealed: the account's mode or key on the Station isn't the one Atem
    /// sealed under (a rotation, a migration racing the push). For now.
    #[default]
    Changing,
    /// The op's own value can never pass while the state lasts (a repo
    /// kept under an earlier key's hash): refused for good, why given.
    Own(String),
}

/// What checking a push's `version_conflict` found (`sync::check_conflicts`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ConflictCheck {
    /// No check ran (not a push, or not a conflict).
    #[default]
    NotChecked,
    /// Another write holds the attempted version, or it was purged or never
    /// stored: a concurrent edit.
    Concurrent,
    /// The Station's latest version is below the push's base: the local
    /// copy is ahead of it (a push it refused was acked, or a delete of a
    /// skill it didn't have). Settled like a concurrent edit.
    Ahead,
    /// Reading the attempted version failed.
    ReadFailed,
    /// The answer names no `current_version`.
    NoCurrentVersion,
    /// The answer's `current_version` is out of range (negative, or leaving
    /// no room for the next version): a protocol error.
    BadCurrentVersion,
}

/// The largest skill version the Station accepts (JavaScript's safe
/// integers); a `current_version` at or above it can't be built on.
pub const MAX_SKILL_VERSION: i64 = 9_007_199_254_740_991;

impl OpResult {
    pub fn is_version_conflict(&self) -> bool {
        !self.ok && self.error.as_deref() == Some(VERSION_CONFLICT)
    }

    /// A refusal for now (`TEMPORARY_REFUSALS`, unless the op's own value
    /// causes it: `ModeRefusal::Own`): the op stays queued.
    pub fn is_temporary_refusal(&self) -> bool {
        !self.ok
            && self.error.as_deref().is_some_and(|error| TEMPORARY_REFUSALS.contains(&error))
            && !matches!(self.mode_refusal, ModeRefusal::Own(_))
    }
}

#[derive(Deserialize)]
struct BatchResponse {
    results: Vec<OpResult>,
}
#[derive(Deserialize)]
struct MemoryPage {
    memories: Vec<WireMemory>,
}
#[derive(Deserialize)]
struct SkillPage {
    skills: Vec<WireSkill>,
}

/// Whether a 404 body is the Station's answer for a skill version it never
/// had (`/api/skills/version`), not a route it doesn't have.
pub fn is_missing_version(body: &str) -> bool {
    serde_json::from_str::<Value>(body).is_ok_and(|body| body["error"] == "no such skill version")
}

#[derive(Debug)]
pub enum ApiError {
    /// Network failure: changes stay queued and sync next time.
    Offline(String),
    Http(u16, String),
    Decode(String),
    Encryption(String),
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ApiError::Offline(e) => write!(f, "relay unreachable: {}", e),
            ApiError::Http(code, body) => write!(f, "relay returned {}: {}", code, body),
            ApiError::Decode(e) => write!(f, "unexpected relay response: {}", e),
            ApiError::Encryption(e) => write!(f, "end-to-end encryption: {}", e),
        }
    }
}

impl std::error::Error for ApiError {}

impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        // The whole chain: the cause (a locked agent, a hang-up) is the useful part.
        Self::Encryption(format!("{error:#}"))
    }
}

/// The `Authorization` header value for a pairing session. Pure so it can be
/// unit-tested without a live `KnowledgeClient`.
pub fn auth_header(session_id: &str) -> String {
    format!("session {}", session_id)
}

/// Cheap to clone (the HTTP client is shared): a pull fetches its next page
/// on a task of its own.
#[derive(Clone)]
pub struct KnowledgeClient {
    base: String,
    client_id: String,
    session_id: String,
    /// The paired Astation id — the relay account this client syncs with.
    astation_id: String,
    http: reqwest::Client,
    encryption_with: Option<(crate::paths::CredPaths, std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>)>,
    /// The data account one sync seals for (`for_sync`), once it read the
    /// account's state; shared by its clones.
    sync_account: Option<std::sync::Arc<std::sync::OnceLock<String>>>,
}

/// Why a sync stops when this device's verification names another data
/// account than the one it started with.
pub const ACCOUNT_CHANGED: &str = "this device was verified with another account during this sync, so nothing more is sent or accepted this sync; the rest stays queued. Check `atem status`, then sync again.";

/// `ops` with every repo pulled as a hash this Atem has named since put
/// back under its name (`EncryptionContext::name_scopes`): a replacement
/// queued while its fact was unnamed goes out like any other once the
/// name is known, never with a stale hash. What `seal_ops` seals, and what
/// an op sealed ahead is compared with before its POST (`seal_state`).
fn named_ops(encryption: &EncryptionContext, mut ops: Vec<PendingOp>) -> anyhow::Result<Vec<PendingOp>> {
    encryption.name_scopes(ops.iter_mut().filter_map(|op| match op {
        PendingOp::AddMemory { memory } => Some(&mut memory.scope),
        PendingOp::PushSkill { skill, .. } => Some(&mut skill.scope),
        PendingOp::DeleteSkill { scope, .. } | PendingOp::PurgeSkill { scope, .. } => Some(scope),
        PendingOp::DeleteMemory { .. } | PendingOp::InvalidateMemory { .. } => None,
    }))?;
    Ok(ops)
}

/// The wire form of `ops` (as `named_ops` made them), sealed: one batch of
/// cred-agent requests for the memories, one for the skills, one for the
/// scopes of deleted and purged skills.
fn sealed_ops(encryption: &EncryptionContext, ops: &[PendingOp]) -> anyhow::Result<Vec<Value>> {
    let mut memories = encryption.seal_memories(ops.iter().filter_map(|op| match op {
        PendingOp::AddMemory { memory } => Some(memory.clone()),
        _ => None,
    }).collect())?.into_iter();
    let mut skills = encryption.seal_skills(ops.iter().filter_map(|op| match op {
        PendingOp::PushSkill { skill, .. } => Some(skill.clone()),
        _ => None,
    }).collect())?.into_iter();
    let mut scopes = encryption.row_scopes(ops.iter().filter_map(|op| match op {
        PendingOp::DeleteSkill { scope, .. } | PendingOp::PurgeSkill { scope, .. } => Some(scope.clone()),
        _ => None,
    }).collect())?.into_iter();
    let missing = || anyhow::anyhow!("a sealed row of the batch is missing");
    ops.iter().map(|op| Ok(match op {
        PendingOp::AddMemory { .. } => json!({"op": "add", "memory": memories.next().ok_or_else(missing)?}),
        PendingOp::DeleteMemory { id } => json!({"op": "delete", "id": id}),
        PendingOp::InvalidateMemory { id, invalid_at, superseded_by } => json!({"op": "invalidate", "id": id, "invalid_at": invalid_at, "superseded_by": superseded_by}),
        PendingOp::PushSkill { base_version, .. } => json!({"op": "push", "skill": skills.next().ok_or_else(missing)?, "base_version": base_version}),
        PendingOp::DeleteSkill { name, .. } => on_skill("delete", &scopes.next().ok_or_else(missing)?, json!({"name": name})),
        PendingOp::PurgeSkill { name, versions, .. } => on_skill("purge", &scopes.next().ok_or_else(missing)?, json!({"name": name, "versions": versions})),
    })).collect()
}

/// The op `op` on the skill `rest` names in `scope`.
fn on_skill(op: &str, scope: &RowScope, mut rest: Value) -> Value {
    rest["op"] = op.into();
    for (field, value) in [("scope", scope.scope()), ("host", scope.host()), ("project", scope.project()), ("repo", scope.repo())] {
        rest[field] = value.into();
    }
    rest
}

/// What `sealed_ops` asks the cred agent for `op`, for `Planner`: an
/// estimate, never a result (`Cost`).
pub(crate) fn seal_cost(op: &PendingOp) -> Steps {
    let none = Cost::default();
    [none, match op {
        PendingOp::AddMemory { memory } => memory_seal_cost(memory),
        PendingOp::PushSkill { skill, .. } => skill_seal_cost(skill),
        PendingOp::DeleteSkill { scope, .. } | PendingOp::PurgeSkill { scope, .. } => scope_cost(scope),
        PendingOp::DeleteMemory { .. } | PendingOp::InvalidateMemory { .. } => none,
    }]
}

/// The account state a batch was sealed under (mode, key, data account).
/// An op sealed ahead of its POST is sent as sealed only while the state is
/// still this one: after a mode or key change it is sealed again, as if it
/// had been sealed just before its POST.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealState {
    mode: EncryptionMode,
    kid: Option<String>,
    data_account: String,
}

impl SealState {
    fn of(encryption: &EncryptionContext) -> Self {
        Self {
            mode: encryption.mode,
            kid: encryption.kid.clone(),
            data_account: encryption.data_account.clone(),
        }
    }

    /// The state as one string (mode, key, data account), to
    /// tell whether two refusals for now came under the same state
    /// (`sync::apply_batch`).
    pub fn fingerprint(&self) -> String {
        format!(
            "{:?}:{}:{}",
            self.mode,
            self.kid.as_deref().unwrap_or_default(),
            self.data_account,
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(mode: EncryptionMode, kid: Option<&str>) -> Self {
        Self { mode, kid: kid.map(str::to_string), data_account: "acct-1".into() }
    }
}

/// The body of a batch POST, serialized from borrowed ops.
#[derive(Serialize)]
struct Batch<'a> {
    ops: &'a [Value],
}

impl KnowledgeClient {
    pub fn new(base: String, client_id: String, session_id: String, astation_id: String) -> Self {
        Self {
            base,
            client_id,
            session_id,
            astation_id,
            http: reqwest::Client::builder()
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_else(|_| reqwest::Client::new()),
            encryption_with: None,
            sync_account: None,
        }
    }

    /// The one gate for relay data (`crypto::require_verified`) for this
    /// client's profile: an unverified device syncs nothing.
    pub fn require_verified(&self) -> anyhow::Result<()> {
        crate::memory::crypto::require_verified(&self.paths(), &self.astation_id).map(|_| ())
    }

    /// The cred directory of this client's profile.
    fn paths(&self) -> crate::paths::CredPaths {
        match &self.encryption_with {
            Some((paths, _)) => paths.clone(),
            None => crate::paths::CredPaths::default_paths(),
        }
    }

    /// Where this client's profile keeps its device list.
    pub fn pairing(&self) -> crate::paths::PairingPaths {
        crate::paths::ProfilePaths::in_dir(self.paths().profile_dir()).pairing
    }

    /// This client for one sync, which seals for one data account: once it
    /// read the account's state (at its start, here, or at any seal or open
    /// since), a later read that names another data account fails with
    /// `ACCOUNT_CHANGED`, so nothing more is sealed, sent, opened or acked;
    /// this device's verification removed fails every read with
    /// `NOT_VERIFIED`. The state is read again at each chunk and page (a new
    /// key is followed).
    pub async fn for_sync(&self) -> Self {
        let client = Self { sync_account: Some(Default::default()), ..self.clone() };
        // The state it starts under; one that can't be read latches nothing
        // (every later read fails the same way).
        let _ = client.encryption().await;
        client
    }

    pub(crate) fn with_encryption(mut self, paths: crate::paths::CredPaths, agent: std::sync::Arc<dyn crate::memory::cred_agent::CredAgentApi>) -> Self {
        self.encryption_with = Some((paths, agent));
        self
    }

    /// The account this client syncs with (the paired Astation id). Pull
    /// cursors are kept per account.
    pub fn account(&self) -> &str {
        &self.astation_id
    }

    async fn send(&self, req: ApiRequest) -> Result<reqwest::Response, ApiError> {
        let mut rb = match req.method {
            "POST" => self.http.post(&req.url),
            _ => self.http.get(&req.url),
        };
        if let Some(b) = req.body {
            rb = rb.json(&b);
        }
        self.finish(rb).await
    }

    async fn finish(&self, rb: reqwest::RequestBuilder) -> Result<reqwest::Response, ApiError> {
        let rb = rb.header("Authorization", auth_header(&self.session_id));
        let resp = rb.send().await.map_err(|e| ApiError::Offline(e.to_string()))?;
        if !resp.status().is_success() {
            let code = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(ApiError::Http(code, body));
        }
        Ok(resp)
    }

    /// The account's encryption state now (read at every seal and open,
    /// through the per-process memo of what counts), built off the async
    /// thread (the agent's socket); during a sync, only while it names the
    /// data account the sync started with.
    async fn encryption(&self) -> Result<EncryptionContext, ApiError> {
        self.encryption_as(false).await
    }

    /// [`KnowledgeClient::encryption`] with `live`: what counts asked of the
    /// agent now, never the memo (the check before a POST of ops sealed
    /// ahead).
    async fn encryption_as(&self, live: bool) -> Result<EncryptionContext, ApiError> {
        let astation_id = self.astation_id.clone();
        let with = self.encryption_with.clone();
        let encryption = crate::memory::cred_agent::blocking(move || {
            let (paths, agent) = match with {
                Some(with) => with,
                None => (
                    crate::paths::CredPaths::default_paths(),
                    crate::memory::cred_agent::default_agent(),
                ),
            };
            if live {
                EncryptionContext::for_astation_live(&astation_id, &paths, agent)
            } else {
                EncryptionContext::for_astation_with(&astation_id, &paths, agent)
            }
        })
        .await
        .map_err(ApiError::from)?;
        if let Some(account) = &self.sync_account
            && *account.get_or_init(|| encryption.data_account.clone()) != encryption.data_account
        {
            return Err(ApiError::Encryption(ACCOUNT_CHANGED.into()));
        }
        Ok(encryption)
    }

    /// The state ops sealed now would be sealed under, and `ops` as they
    /// would be sealed now (`named_ops`; repo_names.json is read only
    /// when some op has a repo pulled as a hash). An op sealed earlier
    /// goes out as sealed only while both are unchanged (`sync::reusable`).
    pub async fn seal_state(
        &self,
        ops: Vec<PendingOp>,
    ) -> Result<(SealState, Vec<PendingOp>), ApiError> {
        let encryption = self.encryption().await?;
        self.seal_state_in(&encryption, ops)
    }

    /// The context a push group's steps share (`seal_state_in`,
    /// `seal_ops_in`): one per group, not one per step.
    pub async fn context(&self) -> Result<EncryptionContext, ApiError> {
        self.encryption().await
    }

    /// [`KnowledgeClient::seal_state`] under `encryption`.
    pub fn seal_state_in(
        &self,
        encryption: &EncryptionContext,
        ops: Vec<PendingOp>,
    ) -> Result<(SealState, Vec<PendingOp>), ApiError> {
        let named = named_ops(encryption, ops)?;
        Ok((SealState::of(encryption), named))
    }

    /// `ops` in their wire form, sealed, and the state they were sealed
    /// under; each wire beside the op it was sealed from (`named_ops`: a
    /// repo hash named since under its name). Ops planned with `seal_cost`
    /// to fit one batch are one `Crypt` request a kind.
    pub async fn seal_ops(&self, ops: Vec<PendingOp>) -> Result<(SealState, Vec<(PendingOp, Value)>), ApiError> {
        let encryption = self.encryption().await?;
        self.seal_ops_in(&encryption, ops).await
    }

    /// [`KnowledgeClient::seal_ops`] under `encryption`.
    pub async fn seal_ops_in(
        &self,
        encryption: &EncryptionContext,
        ops: Vec<PendingOp>,
    ) -> Result<(SealState, Vec<(PendingOp, Value)>), ApiError> {
        let state = SealState::of(encryption);
        let sealed = encryption.blocking(move |encryption| {
            let ops = named_ops(encryption, ops)?;
            let wire = sealed_ops(encryption, &ops)?;
            Ok(ops.into_iter().zip(wire).collect::<Vec<_>>())
        }).await?;
        Ok((state, sealed))
    }

    /// Before ops sealed by an earlier request are sent: the cred agent is
    /// still unlocked (what counts, read again: one `KeyStatus` on the
    /// shared connection), so a lock stops a push within one POST, as when
    /// each chunk was sealed just before its POST; and the state they were
    /// sealed under (`sealed_under`'s mode and kid) still counts (K rotation
    /// v2): `false` when the current kid or its state moved since, and they
    /// are sealed again, never sent under an older kid.
    pub async fn confirm_sealed(&self, sealed_under: &SealState) -> Result<bool, ApiError> {
        let encryption = self.encryption_as(true).await?;
        encryption
            .confirm_sealed_under(sealed_under.mode, sealed_under.kid.as_deref())
            .map_err(ApiError::from)
    }

    /// POSTs ops in their wire form (`seal_ops`) as one batch.
    pub async fn post_ops(&self, wire: &[Value], memory: bool) -> Result<Vec<OpResult>, ApiError> {
        self.post_batch(memory, wire).await
    }

    /// One batch POST, to `/api/memory/batch` or `/api/skills/batch`.
    /// Whatever its outcome, nothing is sent again in another format.
    async fn post_batch(&self, memory: bool, ops: &[Value]) -> Result<Vec<OpResult>, ApiError> {
        let kind = if memory { "memory" } else { "skills" };
        let url = format!("{}/api/{kind}/batch?id={}", base_trim(&self.base), enc(&self.client_id));
        let resp: BatchResponse = self.finish(self.http.post(&url).json(&Batch { ops })).await?
            .json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(resp.results)
    }

    /// Seals `ops` and POSTs them as one batch.
    #[cfg(test)]
    pub async fn push(&self, ops: &[&PendingOp], memory: bool) -> Result<Vec<OpResult>, ApiError> {
        let (_, sealed) = self.seal_ops(ops.iter().map(|op| (*op).clone()).collect()).await?;
        let wire: Vec<Value> = sealed.into_iter().map(|(_, wire)| wire).collect();
        self.post_ops(&wire, memory).await
    }

    /// The page of memory rows after `since`, as the relay sent it.
    pub async fn fetch_memories(&self, since: i64) -> Result<Vec<WireMemory>, ApiError> {
        let req = memory_pull_request(&self.base, &self.client_id, since, PULL_LIMIT);
        let page: MemoryPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(page.memories)
    }

    /// A pulled page's memory rows opened (`EncryptionContext::open_memories`):
    /// a repo hash this Atem can't name stays as it is.
    pub async fn open_memories(&self, rows: Vec<WireMemory>) -> Result<Vec<Memory>, ApiError> {
        let encryption = self.encryption().await?;
        encryption.blocking(move |encryption| encryption.open_memories(rows, true)).await.map_err(ApiError::from)
    }

    #[cfg(test)]
    pub async fn pull_memories(&self, since: i64) -> Result<Vec<Memory>, ApiError> {
        let rows = self.fetch_memories(since).await?;
        self.open_memories(rows).await
    }

    /// The page of skill rows after `since`, as the relay sent it (a row
    /// that breaks the wire's rules refuses the page).
    pub async fn fetch_skills(&self, since: i64) -> Result<Vec<WireSkill>, ApiError> {
        let req = skills_pull_request(&self.base, &self.client_id, since, PULL_LIMIT);
        let page: SkillPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(page.skills)
    }

    /// A pulled page's skill rows opened (`EncryptionContext::open_skills`):
    /// as `open_memories`, and a row whose files don't open is held, not the
    /// page.
    pub async fn open_skills(&self, rows: Vec<WireSkill>) -> Result<Vec<PulledSkill>, ApiError> {
        let encryption = self.encryption().await?;
        encryption.blocking(move |encryption| encryption.open_skills(rows, true)).await.map_err(ApiError::from)
    }

    /// A page's rows opened; one that would be held is an error here.
    #[cfg(test)]
    pub async fn pull_skills(&self, since: i64) -> Result<Vec<Skill>, ApiError> {
        let rows = self.fetch_skills(since).await?;
        self.open_skills(rows).await?.into_iter()
            .map(|row| match row {
                PulledSkill::Row(skill) => Ok(skill),
                PulledSkill::Held(held) => Err(ApiError::Encryption(format!("{} v{} held: {}", held.name, held.version, held.reason))),
            })
            .collect()
    }

    /// One stored version as the Station serves it, not opened: what a
    /// `version_conflict` is checked against (`scope` as sent). None: its
    /// content was purged, or it never existed.
    pub async fn stored_skill(&self, scope: &RowScope, name: &str, version: i64) -> Result<Option<WireSkill>, ApiError> {
        let req = skill_version_request(&self.base, &self.client_id, scope, name, version);
        let sent = match self.send(req).await {
            Err(ApiError::Http(410, _)) => return Ok(None),
            Err(ApiError::Http(404, body)) if is_missing_version(&body) => return Ok(None),
            sent => sent?,
        };
        let page: VersionPage = sent.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(Some(page.skill))
    }

    /// Names what it can of the pulled repo hashes `hashes`, hashing and
    /// recording the repos it knows and those of the directory of repo names
    /// (`known`) first. See `EncryptionContext::learn_repos`.
    pub async fn learn_repos(&self, hashes: Vec<String>, known: Vec<String>) -> Result<RepoNaming, ApiError> {
        let encryption = self.encryption().await?;
        encryption.blocking(move |encryption| encryption.learn_repos(&hashes, &known)).await.map_err(ApiError::from)
    }

    /// Records the label of the checkout a sync runs in.
    pub async fn record_label(&self, label: String) -> Result<(), ApiError> {
        let encryption = self.encryption().await?;
        encryption.blocking(move |encryption| encryption.record_labels(vec![label])).await.map_err(ApiError::from)
    }

    /// The vault client of this client's account and profile, for the
    /// directory of repo names (`repo_directory`).
    pub(crate) fn vault(&self) -> crate::vault_client::VaultClient {
        let vault = crate::vault_client::VaultClient::with_http(
            self.base.clone(),
            self.client_id.clone(),
            self.session_id.clone(),
            self.astation_id.clone(),
            self.http.clone(),
        );
        match &self.encryption_with {
            Some((paths, agent)) => vault.with_encryption(paths.clone(), agent.clone()),
            None => vault,
        }
    }

    /// `scope` as a row carries it.
    async fn row_scope(&self, encryption: &EncryptionContext, scope: &Scope) -> Result<RowScope, ApiError> {
        let scope = scope.clone();
        let row = encryption.blocking(move |encryption| encryption.row_scopes(vec![scope])).await?;
        row.into_iter().next().ok_or_else(|| ApiError::Encryption("a scope is missing".into()))
    }

    /// A skill's history, newest first (no files).
    pub async fn skill_versions(&self, scope: &Scope, name: &str) -> Result<Vec<SkillVersionInfo>, ApiError> {
        let encryption = self.encryption().await?;
        let scope = self.row_scope(&encryption, scope).await?;
        let req = skill_versions_request(&self.base, &self.client_id, &scope, name);
        let page: VersionsPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(page.versions)
    }

    /// One version with its files. 404 unknown (the Station's "no such skill
    /// version"), 410 purged (as `ApiError::Http`).
    pub async fn skill_version(&self, scope: &Scope, name: &str, version: i64) -> Result<Skill, ApiError> {
        let encryption = self.encryption().await?;
        let scope = self.row_scope(&encryption, scope).await?;
        let req = skill_version_request(&self.base, &self.client_id, &scope, name, version);
        let page: VersionPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        encryption.blocking(move |encryption| encryption.open_skill(page.skill)).await.map_err(ApiError::from)
    }

    /// Read every returned historical row back and authenticate its migrated
    /// fields, page by page, each page checked while the next one is fetched.
    /// The rows a pass leaves (not under the kid, under a repo this host
    /// can't name: `left`) are counted, not checked: the count is the
    /// report's `remaining`. A row under the kid whose repo this host
    /// can't name is checked like any other (its content opened, its repo
    /// kept as the hash). A row the pass skipped is skipped here by the same
    /// judgement (`EncryptionContext::unreadable`), never counted.
    pub async fn verify_encryption_migration(&self) -> Result<u64, ApiError> {
        let encryption = self.encryption().await?;
        let kid = encryption.kid.clone().ok_or_else(|| ApiError::Encryption("migration key is missing".into()))?;
        let memories = self.read_back(|since| self.fetch_memories(since), |page| {
            let kid = kid.clone();
            encryption.blocking(move |context| {
                let (left, page) = moved(context, page, &kid)?;
                context.open_memories(page, true)?;
                Ok(left)
            })
        }).await?;
        let skills = self.read_back(|since| self.fetch_skills(since), |page| {
            let kid = kid.clone();
            encryption.blocking(move |context| {
                let (left, page) = moved(context, page, &kid)?;
                context.open_every_skill(page, true)?;
                Ok(left)
            })
        }).await?;
        Ok(memories + skills)
    }

    /// Reads one kind back from the start, checking each page (`check`)
    /// while the next one is fetched (F2); a failed check or request stops
    /// it, and a page that doesn't move the cursor is an error. The sum of
    /// what the checks counted.
    async fn read_back<R, F, FF, C, CF>(&self, fetch: F, check: C) -> Result<u64, ApiError>
    where
        R: WireRow,
        F: Fn(i64) -> FF,
        FF: Future<Output = Result<Vec<R>, ApiError>>,
        C: Fn(Vec<R>) -> CF,
        CF: Future<Output = anyhow::Result<u64>>,
    {
        let mut since = 0;
        let mut counted = 0;
        let mut page = fetch(since).await?;
        loop {
            let count = page.len();
            let next = page.iter().map(R::seq).max().unwrap_or(since);
            if count < PULL_LIMIT as usize {
                return Ok(counted + check(page).await?);
            }
            if next <= since {
                check(page).await?;
                return Err(ApiError::Encryption("migration verification cursor did not advance".into()));
            }
            let (checked, fetched) = tokio::join!(check(page), fetch(next));
            counted += checked?;
            page = fetched?;
            since = next;
        }
    }

    /// Every row of one kind, page by page (`fetch`).
    async fn every_row<R: WireRow, FF: Future<Output = Result<Vec<R>, ApiError>>>(
        &self,
        fetch: impl Fn(i64) -> FF,
    ) -> Result<Vec<R>, ApiError> {
        let mut rows = Vec::new();
        let mut since = 0;
        loop {
            let page = fetch(since).await?;
            since = page.iter().map(R::seq).max().unwrap_or(since);
            let count = page.len();
            rows.extend(page);
            if count < PULL_LIMIT as usize { return Ok(rows); }
        }
    }

    /// Snapshot every historical row before rewriting any of them. Rewrites
    /// allocate fresh sequence values, so interleaving pull and rewrite could
    /// otherwise keep rediscovering our own migration writes.
    ///
    /// Only rows sealed under an older listed kid that isn't retired are
    /// sealed again: one the relay served in plain text, or under a retired
    /// or unlisted kid, is skipped, never read or sealed (`unreadable`), and
    /// one already under the counting kid is left as it is (re-review 2 of
    /// PR B, I-1 (a): a rewrite gets a fresh `seq` every host pulls again). A
    /// row under a repo this host can't name, even after learning
    /// (`learn_names`: the repo keys it knows and the directory's, `known`,
    /// hashed under the rows' kids), is left too, and counted (the read-back
    /// counts them again for the report); one under a listed kid this host
    /// doesn't hold isn't left: it fails the pass (`EncryptionContext::leaves`).
    pub async fn migrate_encryption(&self, known: &[String]) -> Result<Rewritten, ApiError> {
        let encryption = self.encryption().await?;
        let kid = match &encryption.kid {
            Some(kid) if encryption.mode == EncryptionMode::Enabling => kid.clone(),
            _ => return Ok(Rewritten { left: 0, names: encryption.recorded_digest()? }),
        };
        let memories = self.every_row(|since| self.fetch_memories(since)).await?;
        let skills = self.every_row(|since| self.fetch_skills(since)).await?;
        let known = known.to_vec();
        let (memories, skills, left, digest) = encryption.blocking(move |context| {
            let repos = memories.iter().filter(|row| !row.is_under(&kid)).map(|row| row.scope().repo())
                .chain(skills.iter().filter(|row| !row.is_under(&kid)).map(|row| row.scope().repo()));
            let names = context.learn_names(repos, &known)?;
            let (left_memories, memories) = to_move(context, &names, memories, &kid);
            let (left_skills, skills) = to_move(context, &names, skills, &kid);
            // The names as this pass named rows with them: a name recorded
            // after this (a sync's, during the pass) makes the next check run.
            let digest = context.names_digest(&names);
            Ok((memories, skills, left_memories + left_skills, digest))
        }).await?;
        self.rewrite_all(&encryption, memories, Rewrite::Memory, memory_rewrite_cost, rewritten_memories).await?;
        self.rewrite_all(&encryption, skills, Rewrite::Skills, skill_rewrite_cost, rewritten_skills).await?;
        Ok(Rewritten { left, names: digest })
    }

    /// Rewrites `rows` on the relay, `kind.chunk()` rows per POST at most
    /// and as many as fit in `kind.budget()` bytes (one at least), in order;
    /// a POST of several rows the relay refuses as too large goes again
    /// with half the budget, and one of a single row fails the pass naming
    /// it.
    /// The rows are opened and sealed again (`prepare`) in groups of whole
    /// POSTs (`plan_groups`), the next group while the POST before it is in
    /// flight (F2). A POST of rows prepared by an earlier request first
    /// confirms the cred agent is still unlocked, so a lock stops the
    /// migration within one POST, as when each POST was prepared just before
    /// it. Nothing is recorded locally: a failure stops the migration, which
    /// runs again from a new snapshot, and only the read-back says it is done.
    async fn rewrite_all<R: Clone + Send + 'static>(
        &self,
        encryption: &EncryptionContext,
        rows: Vec<R>,
        kind: Rewrite,
        cost: impl Fn(&R) -> Steps,
        prepare: fn(&EncryptionContext, Vec<R>) -> anyhow::Result<Vec<Value>>,
    ) -> Result<(), ApiError> {
        let (chunk, mut budget) = (kind.chunk(), kind.budget());
        let mut groups = plan_groups(&rows, chunk, cost).into_iter();
        let seal = |range: std::ops::Range<usize>| {
            let rows = rows[range].to_vec();
            encryption.blocking(move |encryption| prepare(encryption, rows))
        };
        let mut ready: VecDeque<Value> = VecDeque::new();
        let mut sent = 0;
        while sent < rows.len() {
            let end = (sent + chunk).min(rows.len());
            // The first chunk, or the read-ahead fell behind: this POST's rows first.
            let mut prepared_now = false;
            while sent + ready.len() < end {
                let Some(range) = groups.next() else { break };
                ready.extend(seal(range).await?);
                prepared_now = true;
            }
            if sent + ready.len() < end {
                return Err(ApiError::Encryption("a migration batch lost rows".into()));
            }
            if !prepared_now {
                encryption
                    .blocking(|encryption| encryption.confirm_current())
                    .await?;
            }
            let take = fitting(ready.iter().take(end - sent), budget);
            let ops: Vec<Value> = ready.drain(..take).collect();
            // Prepare the next group while this POST is in flight, once what is
            // ready no longer covers the next POST.
            let next = if ready.len() < chunk { groups.next() } else { None };
            let (posted, prepared) = match next {
                Some(range) => {
                    let (posted, prepared) = tokio::join!(self.post_batch(kind.memory(), &ops), seal(range));
                    (posted, Some(prepared))
                }
                None => (self.post_batch(kind.memory(), &ops).await, None),
            };
            let results = match posted {
                // Alone in its POST, a row can't be cut further: name it.
                Err(ApiError::Http(413, body)) if ops.len() == 1 => {
                    let bytes = json_len(&json!({ "ops": ops }));
                    return Err(ApiError::Http(
                        413,
                        format!(
                            "{} is too large for the relay to re-seal ({bytes} bytes alone in one POST); the migration stops there: {body}",
                            kind.row(&ops[0])
                        ),
                    ));
                }
                // The route takes less than the budget assumes (a Station
                // with a smaller cap): these rows go again, half the bytes
                // at a time, and so does the rest of the pass.
                Err(ApiError::Http(413, _)) => {
                    budget = json_len(&json!({ "ops": ops })) / 2;
                    for op in ops.into_iter().rev() {
                        ready.push_front(op);
                    }
                    if let Some(prepared) = prepared {
                        ready.extend(prepared?);
                    }
                    continue;
                }
                posted => posted?,
            };
            if results.len() != ops.len() || results.iter().any(|result| !result.ok) {
                return Err(ApiError::Encryption(kind.refused().into()));
            }
            if let Some(prepared) = prepared {
                ready.extend(prepared?);
            }
            sent += take;
        }
        Ok(())
    }
}

/// How many of `ops`, in order, one batch POST (`{"ops":[…]}`) takes
/// within `budget` bytes of JSON: one at least, however large.
fn fitting<'a>(ops: impl Iterator<Item = &'a Value>, budget: usize) -> usize {
    let mut bytes = json_len(&json!({"ops": []}));
    let mut count = 0;
    for op in ops {
        let size = json_len(op) + usize::from(count > 0);
        if count > 0 && bytes + size > budget {
            break;
        }
        bytes += size;
        count += 1;
    }
    count
}

/// The rows of a snapshot a migration to `kid` moves, and how many it
/// leaves under a repo this host can't name (`migrate_encryption`).
fn to_move<R: WireRow>(
    context: &EncryptionContext,
    names: &crate::memory::repo_names::RepoNames,
    rows: Vec<R>,
    kid: &str,
) -> (u64, Vec<R>) {
    let mut rows = context.without_unreadable(rows, R::WHAT, |context, row| context.unreadable(names, row));
    rows.retain(|row| !row.is_under(kid));
    let count = rows.len();
    rows.retain(|row| !context.leaves(names, row.scope()));
    ((count - rows.len()) as u64, rows)
}

/// A read-back page's rows without those the migration to `kid` skipped or
/// left (how many it left), each checked to be under `kid`.
fn moved<R: WireRow>(context: &EncryptionContext, page: Vec<R>, kid: &str) -> anyhow::Result<(u64, Vec<R>)> {
    let names = context.repo_names()?;
    let mut page: Vec<R> = page.into_iter().filter(|row| context.unreadable(&names, row).is_none()).collect();
    let count = page.len();
    page.retain(|row| row.is_under(kid) || !context.leaves(&names, row.scope()));
    for row in &page {
        for (value, prefix) in row.fields() {
            crate::memory::migration::verify_field(value, prefix, context.mode, kid)?;
        }
    }
    Ok(((count - page.len()) as u64, page))
}

/// The migration's rewrite ops for memory rows: opened, then sealed again
/// under the counting `enabling` state's kid. `raw` and what opens pair by
/// position, so they must be as many (the caller dropped what doesn't
/// open): a mismatch would write one row's content under another's id.
fn rewritten_memories(encryption: &EncryptionContext, raw: Vec<WireMemory>) -> anyhow::Result<Vec<Value>> {
    anyhow::ensure!(encryption.mode == EncryptionMode::Enabling, "a migration seals only under `enabling`");
    let plain = encryption.open_memories(raw.clone(), false)?;
    anyhow::ensure!(plain.len() == raw.len(), "a migration batch lost rows");
    Ok(encryption.seal_memories(plain)?.iter().map(|row| reseal::fact_body(&reseal::FactRow {
        id: &row.id,
        scope: &row.scope,
        content: &row.content,
        content_hash: &row.content_hash,
    })).collect())
}

/// The migration's rewrite ops for skill rows: opened, then sealed again
/// under the counting `enabling` state's kid. `raw` and what opens pair by
/// position (see `rewritten_memories`).
fn rewritten_skills(encryption: &EncryptionContext, raw: Vec<WireSkill>) -> anyhow::Result<Vec<Value>> {
    anyhow::ensure!(encryption.mode == EncryptionMode::Enabling, "a migration seals only under `enabling`");
    let plain = encryption.open_every_skill(raw.clone(), false)?;
    anyhow::ensure!(plain.len() == raw.len(), "a migration batch lost rows");
    let sealed = encryption.seal_skills(plain)?;
    raw.iter().zip(sealed).map(|(old, row)| Ok(reseal::skill_body(old.scope.repo(), &reseal::SkillRow {
        scope: &row.scope,
        name: &row.name,
        version: u64::try_from(row.version)?,
        files: &row.files,
        content_hash: &row.content_hash,
    }))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::fake_astation::{ASTATION_ID, UnlockedDevice};
    use crate::memory::model::{content_hash, skill_hash, Scope};
    use crate::memory::test_rows;
    use serde_json::json;
    use std::collections::BTreeMap;

    #[test]
    fn a_batch_takes_the_ops_that_fit_and_one_at_least() {
        let op = |len: usize| json!({"op": "rewrite", "content": "x".repeat(len)});
        let ops: Vec<Value> = (0..10).map(|_| op(100)).collect();
        let one = json_len(&ops[0]);
        let batch = |n: usize| json_len(&json!({"ops": ops[..n]}));
        assert_eq!(batch(1), json_len(&json!({"ops": []})) + one);
        // Exactly at the budget, then one byte short of it.
        assert_eq!(fitting(ops.iter(), batch(4)), 4);
        assert_eq!(fitting(ops.iter(), batch(4) - 1), 3);
        assert_eq!(fitting(ops.iter(), usize::MAX), 10);
        // One op over the budget goes alone.
        let large = [op(5000), op(100)];
        assert_eq!(fitting(large.iter(), 1000), 1);
        assert_eq!(fitting(std::iter::empty(), 1000), 0);
        assert_eq!(
            json_len(&ops[0]),
            serde_json::to_vec(&ops[0]).unwrap().len()
        );
    }

    #[test]
    fn an_encryption_error_keeps_its_cause() {
        let error = anyhow::anyhow!("the cred agent closed the connection").context("sealing a memory");
        assert_eq!(
            ApiError::from(error).to_string(),
            "end-to-end encryption: sealing a memory: the cred agent closed the connection"
        );
    }

    /// `ops` as they go out, sealed under `test_rows`' key.
    fn wire(ops: &[PendingOp]) -> Vec<Value> {
        let dir = tempfile::tempdir().unwrap();
        let mut device = UnlockedDevice::new(dir.path());
        device.set_key(EncryptionMode::On, test_rows::KID, test_rows::KEY);
        let context = EncryptionContext::for_astation_with(ASTATION_ID, &device.paths, device.agent.clone()).unwrap();
        sealed_ops(&context, ops).unwrap()
    }

    const REPO: &str = "github.com/acme/dialf";
    const PROJECT: &str = "3f2b1c9e-8a4d-4f6b-9c1e-2d3a4b5c6d7e";

    /// Each scope with the fields its rows and ops carry.
    fn scopes() -> [(Scope, Value); 4] {
        let hash = test_rows::repo_hash(REPO);
        [
            (Scope::Global, json!({"scope": "global", "host": "", "project": "", "repo": ""})),
            (Scope::Host("m1".into()), json!({"scope": "host", "host": "m1", "project": "", "repo": ""})),
            (Scope::Project(PROJECT.into()), json!({"scope": "project", "host": "", "project": PROJECT, "repo": ""})),
            (Scope::Repo(REPO.into()), json!({"scope": "repo", "host": "", "project": "", "repo": hash})),
        ]
    }

    /// The scope fields of `row`.
    fn fields(row: &Value) -> Value {
        json!({"scope": row["scope"], "host": row["host"], "project": row["project"], "repo": row["repo"]})
    }

    #[test]
    fn memory_ops_carry_the_scope_fields_and_sealed_text() {
        let fact = |scope: Scope| Memory {
            id: "mem_1".into(), scope, content: "DialF uses TCP 8765".into(), content_hash: content_hash("DialF uses TCP 8765"),
            confidence: "high".into(), source_agent: "claude".into(), source_machine: "nixps-0001".into(),
            created_at: 1700000000, valid_at: Some(1690000000), ..Default::default()
        };
        for (scope, carried) in scopes() {
            let add = wire(&[PendingOp::AddMemory { memory: fact(scope) }]).remove(0);
            let row = &add["memory"];
            assert_eq!((&add["op"], fields(row)), (&json!("add"), carried));
            assert_eq!((&row["id"], &row["valid_at"], &row["source_machine"]), (&json!("mem_1"), &json!(1690000000), &json!("nixps-0001")));
            assert!(row["content"].as_str().unwrap().starts_with("e1.0123abcd."));
            assert!(row["content_hash"].as_str().unwrap().starts_with("h1.0123abcd."));
        }
        let invalidate = PendingOp::InvalidateMemory { id: "mem_old".into(), invalid_at: 1790000000, superseded_by: Some("mem_new".into()) };
        let bare = PendingOp::InvalidateMemory { id: "mem_old".into(), invalid_at: 5, superseded_by: None };
        assert_eq!(wire(&[invalidate, bare, PendingOp::DeleteMemory { id: "mem_x".into() }]), [
            json!({"op": "invalidate", "id": "mem_old", "invalid_at": 1790000000, "superseded_by": "mem_new"}),
            json!({"op": "invalidate", "id": "mem_old", "invalid_at": 5, "superseded_by": null}),
            json!({"op": "delete", "id": "mem_x"}),
        ]);
    }

    #[test]
    fn skill_ops_carry_the_scope_fields_and_sealed_files() {
        let files = BTreeMap::from([("SKILL.md".to_string(), b"hello".to_vec())]);
        for (scope, carried) in scopes() {
            let skill = Skill {
                scope: scope.clone(), name: "demo".into(), version: 2,
                content_hash: skill_hash(&files), files: files.clone(),
                source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 0,
            };
            let ops = wire(&[
                PendingOp::PushSkill { skill, base_version: 1 },
                PendingOp::DeleteSkill { scope: scope.clone(), name: "demo".into() },
                PendingOp::PurgeSkill { scope: scope.clone(), name: "demo".into(), versions: None },
                PendingOp::PurgeSkill { scope, name: "demo".into(), versions: Some(vec![2]) },
            ]);
            let row = &ops[0]["skill"];
            assert_eq!((&ops[0]["op"], &ops[0]["base_version"], fields(row)), (&json!("push"), &json!(1), carried.clone()));
            assert_eq!(row["files_encoding"], "e1-text");
            assert!(row["files"].as_object().unwrap().iter().all(|(path, file)| {
                path.starts_with("e1.0123abcd.") && file.as_str().unwrap().starts_with("e1.0123abcd.")
            }));
            let with = |rest: Value| {
                let mut op = carried.clone();
                op.as_object_mut().unwrap().extend(rest.as_object().unwrap().clone());
                op
            };
            assert_eq!(ops[1], with(json!({"op": "delete", "name": "demo"})));
            assert_eq!(ops[2], with(json!({"op": "purge", "name": "demo", "versions": null})));
            assert_eq!(ops[3], with(json!({"op": "purge", "name": "demo", "versions": [2]})));
        }
    }

    #[test]
    fn pull_request_urls() {
        let r = memory_pull_request("https://relay.example/", "inst 1", 42, 200);
        assert_eq!(r.method, "GET");
        assert_eq!(r.url, "https://relay.example/api/memory?id=inst%201&since=42&limit=200");
        assert!(r.body.is_none());
        assert_eq!(skills_pull_request("https://relay.example", "i", 0, 5).url, "https://relay.example/api/skills?id=i&since=0&limit=5");
    }

    #[test]
    fn op_result_defaults() {
        let r: OpResult = serde_json::from_value(json!({"ok": true})).unwrap();
        assert!(r.ok && r.canonical_id.is_none());
    }

    #[test]
    fn sends_session_authorization() {
        assert_eq!(auth_header("sess_abc123"), "session sess_abc123");
    }

    #[test]
    fn api_error_display() {
        assert!(ApiError::Offline("x".into()).to_string().contains("unreachable"));
        assert!(ApiError::Http(403, "no".into()).to_string().contains("403"));
    }

    #[test]
    fn skill_history_request_urls() {
        let r = skill_versions_request("https://relay.example/", "inst 1", &RowScope::for_host("m1").unwrap(), "deploy check");
        assert_eq!(r.method, "GET");
        assert_eq!(r.url, "https://relay.example/api/skills/versions?id=inst%201&scope=host&host=m1&project=&repo=&name=deploy%20check");
        assert!(r.body.is_none());
        let repo = test_rows::repo_hash(REPO);
        let scope = test_rows::row_scope(&Scope::Repo(REPO.into()));
        assert_eq!(
            skill_version_request("https://relay.example", "i", &scope, "demo", 4).url,
            format!("https://relay.example/api/skills/version?id=i&scope=repo&host=&project=&repo={repo}&name=demo&version=4")
        );
        let info: SkillVersionInfo = serde_json::from_value(json!({"version": 2, "created_at": 5})).unwrap();
        assert_eq!((info.file_count, info.deleted, info.purged, info.source_agent.as_str()), (0, false, false, ""));
    }
}
