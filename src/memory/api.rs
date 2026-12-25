//! Relay client for /api/memory and /api/skills (skill rows in the skill
//! file transport, `skill_wire`). Request building is pure (unit-tested);
//! `KnowledgeClient` only sends. Auth = the Astation pairing session: the
//! paired Astation is the account, so any machine paired with it (and
//! approved by it) can sync.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::future::Future;
use crate::memory::model::{Memory, PulledSkill, Scope, Skill};
use crate::memory::skill_wire::{self, WireSkill};
use crate::memory::store::PendingOp;
use crate::memory::crypto::{
    memory_open_cost, memory_seal_cost, plan_groups, project_hash_cost, skill_open_cost, skill_seal_cost, Cost,
    EncryptionContext, EncryptionMode, ProjectNaming, Steps,
};

pub const PULL_LIMIT: u32 = 200;

/// What a migration's rewrite did (`KnowledgeClient::migrate_encryption`):
/// the rows it left under projects this host can't name, and the digest of
/// the project names it named rows with (`EncryptionContext::names_digest`).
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

pub fn op_to_wire(op: &PendingOp) -> Value {
    match op {
        PendingOp::AddMemory { memory } => json!({"op": "add", "memory": memory}),
        PendingOp::DeleteMemory { id } => json!({"op": "delete", "id": id}),
        PendingOp::InvalidateMemory { id, invalid_at, superseded_by } => json!({"op": "invalidate", "id": id, "invalid_at": invalid_at, "superseded_by": superseded_by}),
        // Plain: the tests' plain baseline only (no production context is
        // `off`; `encrypted_ops` seals every push).
        PendingOp::PushSkill { skill, base_version } => json!({"op": "push", "skill": skill_wire::plain_skill(skill), "base_version": base_version}),
        PendingOp::DeleteSkill { scope, project, name } => json!({"op": "delete", "scope": scope, "project": project, "name": name}),
        PendingOp::PurgeSkill { scope, project, name, versions } => json!({"op": "purge", "scope": scope, "project": project, "name": name, "versions": versions}),
    }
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

fn skill_key_query(scope: Scope, project: &str, name: &str) -> String {
    format!("scope={}&project={}&name={}", scope.as_str(), enc(project), enc(name))
}

pub fn skill_versions_request(base: &str, client_id: &str, scope: Scope, project: &str, name: &str) -> ApiRequest {
    ApiRequest {
        method: "GET",
        url: format!("{}/api/skills/versions?id={}&{}", base_trim(base), enc(client_id), skill_key_query(scope, project, name)),
        body: None,
    }
}

pub fn skill_version_request(base: &str, client_id: &str, scope: Scope, project: &str, name: &str, version: i64) -> ApiRequest {
    ApiRequest {
        method: "GET",
        url: format!("{}/api/skills/version?id={}&{}&version={}", base_trim(base), enc(client_id), skill_key_query(scope, project, name), version),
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
    pub superseded_concurrent: bool,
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
    /// Not judged (its batch's wire wasn't at hand): for now.
    #[default]
    NotJudged,
    /// Sealed: the account's mode or key on the Station isn't the one Atem
    /// sealed under (a rotation, a migration racing the push). For now.
    Changing,
    /// The op's own value can never pass while the state lasts (a project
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
    memories: Vec<Memory>,
}
#[derive(Deserialize)]
struct SkillPage {
    skills: Vec<WireSkill>,
}

/// A skill row as a `Skill`, or the page's refusal.
fn skill_of(row: WireSkill) -> Result<Skill, ApiError> {
    row.into_skill().map_err(|e| ApiError::Decode(format!("{e:#}")))
}

/// One stored skill version (`KnowledgeClient::stored_skill`).
#[derive(Debug)]
pub enum StoredVersion {
    Row(Skill),
    /// 410 `skill version purged`: its content is gone.
    Purged,
    /// 404 `no such skill version`: it never existed.
    Missing,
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
    /// Set for one sync (`for_sync`), shared by its clones.
    sync_floor: Option<std::sync::Arc<std::sync::Mutex<SyncFloor>>>,
    /// The tests' plain baseline (`plain_for_test`).
    #[cfg(test)]
    plain_for_test: Option<crate::paths::CredPaths>,
}

/// Why a sync that started encrypted stops when the account's state would
/// have it send or accept plain text.
pub const NO_PLAIN_AFTER_SEALED: &str = "this sync started end-to-end encrypted, and the account's encryption state changed during it (encryption turned off, this device's verification removed, or another data account), so nothing more is sent or accepted in plain text this sync; the rest stays queued. Check `atem status`, then sync again.";

/// What one sync has seen of the account's encryption (`for_sync`): the
/// data account it encrypted for, once it read an encrypting state (at its
/// start, or at any seal or open since).
#[derive(Debug, Default)]
struct SyncFloor {
    encrypted_for: Option<String>,
}

impl SyncFloor {
    /// Admits a state just read (whether it encrypts, and its data account),
    /// or refuses one that would switch the sync to plain text: not
    /// encrypting (only the tests' plain baseline: an unverified device gets
    /// no context at all), or another data account. A state with no signed account state never gets here (it is
    /// an error already).
    fn admit(&mut self, encrypts: bool, data_account: &str) -> Result<(), ApiError> {
        match &self.encrypted_for {
            Some(account) if !encrypts || account != data_account => {
                Err(ApiError::Encryption(NO_PLAIN_AFTER_SEALED.into()))
            }
            Some(_) => Ok(()),
            None => {
                if encrypts {
                    self.encrypted_for = Some(data_account.to_string());
                }
                Ok(())
            }
        }
    }
}

/// `ops` with every project pulled as a hash this Atem has named since put
/// back under its name (`EncryptionContext::name_hashes`): a replacement
/// queued while its fact was unresolved goes out like any other once the
/// name is known, never with a stale hash. What `seal_ops` seals, and what
/// an op sealed ahead is compared with before its POST (`seal_state`).
fn named_ops(encryption: &EncryptionContext, mut ops: Vec<PendingOp>) -> anyhow::Result<Vec<PendingOp>> {
    encryption.name_hashes(ops.iter_mut().filter_map(|op| match op {
        PendingOp::AddMemory { memory } => Some(&mut memory.project),
        PendingOp::PushSkill { skill, .. } => Some(&mut skill.project),
        PendingOp::DeleteSkill { project, .. } | PendingOp::PurgeSkill { project, .. } => Some(project),
        PendingOp::DeleteMemory { .. } | PendingOp::InvalidateMemory { .. } => None,
    }))?;
    Ok(ops)
}

/// The wire form of `ops` (as `named_ops` made them), encrypted when the
/// account is: every memory, skill and project hash of the batch in a few
/// cred-agent round trips.
fn encrypted_ops(encryption: &EncryptionContext, ops: &[PendingOp]) -> anyhow::Result<Vec<Value>> {
    if !encryption.should_encrypt() {
        return Ok(ops.iter().map(op_to_wire).collect());
    }
    let memories = encryption.encrypt_memories(ops.iter().filter_map(|op| match op {
        PendingOp::AddMemory { memory } => Some(memory.clone()),
        _ => None,
    }).collect())?;
    // Deleted and purged skills' project hashes ride in the pushed skills'
    // first request.
    let (skills, projects) = encryption.encrypt_skills_with_projects(ops.iter().filter_map(|op| match op {
        PendingOp::PushSkill { skill, .. } => Some(skill.clone()),
        _ => None,
    }).collect(), &ops.iter().filter_map(|op| match op {
        PendingOp::DeleteSkill { project, .. } | PendingOp::PurgeSkill { project, .. } => Some(project.clone()),
        _ => None,
    }).collect::<Vec<_>>())?;
    let (mut memories, mut skills, mut projects) = (memories.into_iter(), skills.into_iter(), projects.into_iter());
    let missing = || anyhow::anyhow!("an encrypted field of the batch is missing");
    ops.iter().map(|op| Ok(match op {
        PendingOp::AddMemory { .. } => json!({"op": "add", "memory": memories.next().ok_or_else(missing)?}),
        PendingOp::PushSkill { base_version, .. } => json!({"op": "push", "skill": skill_wire::sealed_skill(&skills.next().ok_or_else(missing)?)?, "base_version": base_version}),
        PendingOp::DeleteSkill { scope, name, .. } => json!({"op": "delete", "scope": scope, "project": projects.next().ok_or_else(missing)?, "name": name}),
        PendingOp::PurgeSkill { scope, name, versions, .. } => json!({"op": "purge", "scope": scope, "project": projects.next().ok_or_else(missing)?, "name": name, "versions": versions}),
        // Listed, not a catch-all: a new op with a secret field must be
        // encrypted above, never sent as it is by default.
        PendingOp::DeleteMemory { .. } | PendingOp::InvalidateMemory { .. } => op_to_wire(op),
    })).collect()
}

/// What `encrypted_ops` asks the cred agent for `op`, per dependent step
/// (memory: one; skills: paths and hashes, then files), for `Planner`. A
/// project this Atem can't name costs nothing (it goes out as it came);
/// `Planner` prices ops as queued, so one named since (`named_ops`) costs a
/// keyed hash more when sealed: an estimate, never a result (`Cost`).
pub(crate) fn seal_cost(op: &PendingOp) -> Steps {
    let none = Cost::default();
    match op {
        PendingOp::AddMemory { memory } => [memory_seal_cost(memory), none, none],
        PendingOp::PushSkill { skill, .. } => {
            let [paths, files] = skill_seal_cost(skill);
            [paths, files, none]
        }
        PendingOp::DeleteSkill { project, .. } | PendingOp::PurgeSkill { project, .. } => [project_hash_cost(project), none, none],
        PendingOp::DeleteMemory { .. } | PendingOp::InvalidateMemory { .. } => [none; 3],
    }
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
    verified: bool,
}

impl SealState {
    fn of(encryption: &EncryptionContext) -> Self {
        Self {
            mode: encryption.mode,
            kid: encryption.kid.clone(),
            data_account: encryption.data_account.clone(),
            verified: encryption.verified(),
        }
    }

    /// Whether ops are sealed under this state (the account encrypts): only
    /// then does sealing an op with a protected field ask the cred agent.
    pub fn encrypts(&self) -> bool {
        matches!(self.mode, EncryptionMode::Enabling | EncryptionMode::On)
    }

    /// The state as one string (mode, key, data account, verification), to
    /// tell whether two refusals for now came under the same state
    /// (`sync::apply_batch`).
    pub fn fingerprint(&self) -> String {
        format!(
            "{:?}:{}:{}:{}",
            self.mode,
            self.kid.as_deref().unwrap_or_default(),
            self.data_account,
            if self.verified { "verified" } else { "unverified" }
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(mode: EncryptionMode, kid: Option<&str>, verified: bool) -> Self {
        Self { mode, kid: kid.map(str::to_string), data_account: "acct-1".into(), verified }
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
            sync_floor: None,
            #[cfg(test)]
            plain_for_test: None,
        }
    }

    /// The tests' plain baseline: every context `off`
    /// (`EncryptionContext::plain_for_test`); an unverified device gets none.
    #[cfg(test)]
    pub(crate) fn plain_for_test(mut self, paths: crate::paths::CredPaths) -> Self {
        self.plain_for_test = Some(paths);
        self
    }

    /// The one gate for relay data (`crypto::require_verified`) for this
    /// client's profile: an unverified device syncs nothing.
    pub fn require_verified(&self) -> anyhow::Result<()> {
        #[cfg(test)]
        if self.plain_for_test.is_some() {
            return Ok(());
        }
        let paths = match &self.encryption_with {
            Some((paths, _)) => paths.clone(),
            None => crate::paths::CredPaths::default_paths(),
        };
        crate::memory::crypto::require_verified(&paths, &self.astation_id)
    }

    /// This client for one sync, which never switches from sealed to plain
    /// text: once the sync has read the account's state as encrypting (`on`
    /// or `enabling`: at its start, here, or at any seal or open since),
    /// every later read of a state that would send or accept plain text (the
    /// tests' plain baseline, or another data account) fails with
    /// `NO_PLAIN_AFTER_SEALED`, so nothing more is sealed, sent, opened or
    /// acked; this device's verification removed fails every read with
    /// `NOT_VERIFIED`. The state is read again at each chunk and page as
    /// before (a new key is followed).
    pub async fn for_sync(&self) -> Self {
        let client = Self { sync_floor: Some(Default::default()), ..self.clone() };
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
    /// thread (the agent's socket); during a sync, admitted by its
    /// `SyncFloor` first.
    async fn encryption(&self) -> Result<EncryptionContext, ApiError> {
        self.encryption_as(false).await
    }

    /// [`KnowledgeClient::encryption`] with `live`: what counts asked of the
    /// agent now, never the memo (the check before a POST of ops sealed
    /// ahead).
    async fn encryption_as(&self, live: bool) -> Result<EncryptionContext, ApiError> {
        let astation_id = self.astation_id.clone();
        let with = self.encryption_with.clone();
        #[cfg(test)]
        let plain = self.plain_for_test.clone();
        let encryption = crate::memory::cred_agent::blocking(move || {
            #[cfg(test)]
            if let Some(paths) = plain {
                return Ok(EncryptionContext::plain_for_test(&astation_id, &paths));
            }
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
        if let Some(floor) = &self.sync_floor {
            floor.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
                .admit(encryption.should_encrypt(), &encryption.data_account)?;
        }
        Ok(encryption)
    }

    /// The state ops sealed now would be sealed under, and `ops` as they
    /// would be sealed now (`named_ops`; project_names.json is read only
    /// when some op has a project pulled as a hash). An op sealed earlier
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

    /// `ops` in their wire form, sealed while the account is encrypted, and
    /// the state they were sealed under; each wire beside the op it was
    /// sealed from (`named_ops`: a project hash named since under its name).
    /// Ops planned with `seal_cost` to fit one batch are one `Crypt` request
    /// per step.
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
            let wire = encrypted_ops(encryption, &ops)?;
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
    /// are sealed again, never sent under an older kid. Nothing to confirm
    /// while the account isn't encrypting.
    pub async fn confirm_sealed(&self, sealed_under: &SealState) -> Result<bool, ApiError> {
        let encryption = self.encryption_as(true).await?;
        if !encryption.should_encrypt() {
            return Ok(true);
        }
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
    pub async fn fetch_memories(&self, since: i64) -> Result<Vec<Memory>, ApiError> {
        let req = memory_pull_request(&self.base, &self.client_id, since, PULL_LIMIT);
        let page: MemoryPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(page.memories)
    }

    /// A pulled page's memory rows opened (`decrypt_pulled_memories`):
    /// plain text is refused while encryption is on, and a well-formed
    /// project hash this Atem can't name stays as it is (unresolved).
    pub async fn open_memories(&self, rows: Vec<Memory>) -> Result<Vec<Memory>, ApiError> {
        let encryption = self.encryption().await?;
        encryption.blocking(move |encryption| encryption.decrypt_pulled_memories(rows)).await.map_err(ApiError::from)
    }

    #[cfg(test)]
    pub async fn pull_memories(&self, since: i64) -> Result<Vec<Memory>, ApiError> {
        let rows = self.fetch_memories(since).await?;
        self.open_memories(rows).await
    }

    /// The page of skill rows after `since`, as the relay sent it (a row
    /// that breaks the skill file transport's rules refuses the page).
    pub async fn fetch_skills(&self, since: i64) -> Result<Vec<Skill>, ApiError> {
        let req = skills_pull_request(&self.base, &self.client_id, since, PULL_LIMIT);
        let page: SkillPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        page.skills.into_iter().map(skill_of).collect()
    }

    /// A pulled page's skill rows opened (`open_pulled_skills`): as
    /// `open_memories`, and a row whose files don't open here is held, not
    /// the page. `names`: project_names.json, read once for the pull.
    pub async fn open_skills(&self, rows: Vec<Skill>, names: std::sync::Arc<std::sync::OnceLock<crate::memory::project_names::ProjectNames>>) -> Result<Vec<PulledSkill>, ApiError> {
        let encryption = self.encryption().await?;
        encryption.blocking(move |encryption| encryption.open_pulled_skills(rows, &names)).await.map_err(ApiError::from)
    }

    /// A page's rows opened; one that would be held is an error here.
    #[cfg(test)]
    pub async fn pull_skills(&self, since: i64) -> Result<Vec<Skill>, ApiError> {
        let rows = self.fetch_skills(since).await?;
        self.open_skills(rows, Default::default()).await?.into_iter()
            .map(|row| match row {
                PulledSkill::Row(skill) => Ok(skill),
                PulledSkill::Held(held) => Err(ApiError::Encryption(format!("{} v{} held: {}", held.name, held.version, held.reason))),
            })
            .collect()
    }

    /// One stored version as the Station serves it, not opened: what a
    /// `version_conflict` is checked against (`project` as sent).
    pub async fn stored_skill(&self, scope: Scope, project: &str, name: &str, version: i64) -> Result<StoredVersion, ApiError> {
        let req = skill_version_request(&self.base, &self.client_id, scope, project, name, version);
        let sent = match self.send(req).await {
            Err(ApiError::Http(410, _)) => return Ok(StoredVersion::Purged),
            Err(ApiError::Http(404, body)) if is_missing_version(&body) => return Ok(StoredVersion::Missing),
            sent => sent?,
        };
        let page: VersionPage = sent.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        skill_of(page.skill).map(StoredVersion::Row)
    }

    /// Names what it can of the pulled project hashes `hashes`, hashing and
    /// recording `current` (the checkout a sync runs in), the projects it
    /// knows and those of the project-name directory (`known`) first. See
    /// `EncryptionContext::learn_project_names`.
    pub async fn learn_project_names(&self, hashes: Vec<String>, current: Option<String>, known: Vec<String>) -> Result<ProjectNaming, ApiError> {
        let encryption = self.encryption().await?;
        encryption.blocking(move |encryption| encryption.learn_project_names(&hashes, current.as_deref(), &known)).await.map_err(ApiError::from)
    }

    /// The vault client of this client's account and profile, for the
    /// project-name directory (`project_directory`); none for the tests'
    /// plain baseline.
    pub(crate) fn vault(&self) -> Option<crate::vault_client::VaultClient> {
        #[cfg(test)]
        if self.plain_for_test.is_some() {
            return None;
        }
        let vault = crate::vault_client::VaultClient::with_http(
            self.base.clone(),
            self.client_id.clone(),
            self.session_id.clone(),
            self.astation_id.clone(),
            self.http.clone(),
        );
        Some(match &self.encryption_with {
            Some((paths, agent)) => vault.with_encryption(paths.clone(), agent.clone()),
            None => vault,
        })
    }

    /// A skill's history, newest first (no files).
    pub async fn skill_versions(&self, scope: Scope, project: &str, name: &str) -> Result<Vec<SkillVersionInfo>, ApiError> {
        let encryption = self.encryption().await?;
        let project = project.to_string();
        let project = encryption.blocking(move |encryption| encryption.wire_project(&project)).await.map_err(ApiError::from)?;
        let req = skill_versions_request(&self.base, &self.client_id, scope, &project, name);
        let page: VersionsPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        Ok(page.versions)
    }

    /// One version with its files. 404 unknown (the Station's "no such skill
    /// version"), 410 purged (as `ApiError::Http`).
    pub async fn skill_version(&self, scope: Scope, project: &str, name: &str, version: i64) -> Result<Skill, ApiError> {
        let encryption = self.encryption().await?;
        let project = project.to_string();
        let project = encryption.blocking(move |encryption| encryption.wire_project(&project)).await.map_err(ApiError::from)?;
        let req = skill_version_request(&self.base, &self.client_id, scope, &project, name, version);
        let page: VersionPage = self.send(req).await?.json().await.map_err(|e| ApiError::Decode(e.to_string()))?;
        let skill = skill_of(page.skill)?;
        encryption.blocking(move |encryption| encryption.decrypt_skill(skill)).await.map_err(ApiError::from)
    }

    /// Read every returned historical row back and authenticate its migrated
    /// fields, page by page, each page checked while the next one is fetched.
    /// The rows a pass leaves (not under the kid, under a project this host
    /// can't name: `left`) are counted, not checked: the count is the
    /// report's `remaining`. A row under the kid whose project this host
    /// can't name is checked like any other (its content opened, its project
    /// kept as the hash). A row the pass skipped is skipped here by the same
    /// judgement (`EncryptionContext::skips_memory`), never counted.
    pub async fn verify_encryption_migration(&self) -> Result<u64, ApiError> {
        let encryption = self.encryption().await?;
        let kid = encryption.kid.clone().ok_or_else(|| ApiError::Encryption("migration key is missing".into()))?;
        let encryption = &encryption;
        let memories = self.read_back(|since| self.fetch_memories(since), |row: &Memory| row.seq, |page: Vec<Memory>| {
            let kid = kid.clone();
            encryption.blocking(move |context| {
                // A row the relay served in plain text, or under a retired
                // or unlisted kid (its content, or a project hash this host
                // can't name), is never read (the migration skipped it) nor
                // counted. The same names judge it, then what is left.
                let names = context.project_names()?;
                let page: Vec<Memory> = page.into_iter().filter(|row| !context.skips_memory(&names, row)).collect();
                let (left, page): (Vec<Memory>, Vec<Memory>) = page.into_iter().partition(|row| {
                    !crate::memory::crypto::memory_under_kid(row, &kid) && context.leaves(&names, &row.project)
                });
                for row in &page {
                    for (value, prefix) in [(&row.content, "e1"), (&row.project, "h1"), (&row.content_hash, "h1")] {
                        crate::memory::migration::verify_field(value, prefix, context.mode, &kid)?;
                    }
                }
                context.decrypt_pulled_memories(page)?;
                Ok(left.len() as u64)
            })
        }).await?;
        let skills = self.read_back(|since| self.fetch_skills(since), |row: &Skill| row.seq, |page: Vec<Skill>| {
            let kid = kid.clone();
            encryption.blocking(move |context| {
                let names = context.project_names()?;
                let page: Vec<Skill> = page.into_iter().filter(|row| !context.skips_skill(&names, row)).collect();
                let (left, page): (Vec<Skill>, Vec<Skill>) = page.into_iter().partition(|row| {
                    !crate::memory::crypto::skill_under_kid(row, &kid) && context.leaves(&names, &row.project)
                });
                for row in &page {
                    for value in [&row.project, &row.content_hash] {
                        crate::memory::migration::verify_field(value, "h1", context.mode, &kid)?;
                    }
                    for (path, content) in &row.files {
                        crate::memory::migration::verify_field(path, "e1", context.mode, &kid)?;
                        crate::memory::migration::verify_field(std::str::from_utf8(content)?, "e1", context.mode, &kid)?;
                    }
                }
                context.decrypt_pulled_skills(page)?;
                Ok(left.len() as u64)
            })
        }).await?;
        Ok(memories + skills)
    }

    /// Reads one kind back from the start, checking each page (`check`)
    /// while the next one is fetched (F2); a failed check or request stops
    /// it, and a page that doesn't move the cursor is an error. The sum of
    /// what the checks counted.
    async fn read_back<R, F, FF, C, CF>(&self, fetch: F, seq: fn(&R) -> i64, check: C) -> Result<u64, ApiError>
    where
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
            let next = page.iter().map(seq).max().unwrap_or(since);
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

    /// Snapshot every historical row before rewriting any of them. Rewrites
    /// allocate fresh sequence values, so interleaving pull and rewrite could
    /// otherwise keep rediscovering our own migration writes. A row under a
    /// project this host can't name, even after learning (`learn_names`:
    /// the project keys it knows hashed under the row's kid), is left as it
    /// is, never rewritten or dropped: the rows left, counted (the
    /// read-back counts them again for the report). `known`: the
    /// project-name directory's names, hashed under the rows' kids too. A
    /// row under a listed kid this host doesn't hold isn't left: it fails the
    /// pass (`EncryptionContext::leaves`). Nor is one whose project hash it
    /// can't name under a retired or unlisted kid: it is skipped, never
    /// counted (`EncryptionContext::drops_project`).
    pub async fn migrate_encryption(&self, known: &[String]) -> Result<Rewritten, ApiError> {
        let encryption = self.encryption().await?;
        if encryption.mode != EncryptionMode::Enabling {
            let names = encryption.names_digest(&encryption.project_names()?);
            return Ok(Rewritten { left: 0, names });
        }

        let mut memories = Vec::new();
        let mut since = 0;
        loop {
            let page = self.fetch_memories(since).await?;
            if page.is_empty() { break; }
            since = page.iter().map(|row| row.seq).max().unwrap_or(since);
            let count = page.len();
            memories.extend(page);
            if count < PULL_LIMIT as usize { break; }
        }

        let mut skills = Vec::new();
        since = 0;
        loop {
            let page = self.fetch_skills(since).await?;
            if page.is_empty() { break; }
            since = page.iter().map(|row| row.seq).max().unwrap_or(since);
            let count = page.len();
            skills.extend(page);
            if count < PULL_LIMIT as usize { break; }
        }
        // Only rows sealed under an older listed kid that isn't retired are
        // sealed again: a row the relay served in plain text, or under a
        // retired or unlisted kid, is skipped, never read or sealed
        // (encryption is the only mode), and one already under the counting
        // kid is left as it is (re-review 2 of PR B, I-1 (a): a rewrite gets
        // a fresh `seq` every host pulls again). The read-back checks the
        // sealed ones.
        let mut memories = encryption.without_unreadable(
            memories,
            "memory rows",
            EncryptionContext::unreadable_memory,
        );
        let mut skills = encryption.without_unreadable(
            skills,
            "skill versions",
            EncryptionContext::unreadable_skill,
        );
        if let Some(kid) = encryption.kid.as_deref() {
            memories.retain(|row| !crate::memory::crypto::memory_under_kid(row, kid));
            skills.retain(|row| !crate::memory::crypto::skill_under_kid(row, kid));
        }
        // The rows under a project this host can't name stay as they are,
        // but for those whose hash is under a retired or unlisted kid: this
        // host can never learn that name (names are a lookup in
        // project_names.json, which keeps every kid's hashes, so a host that
        // recorded the name moves them), and they are skipped, never
        // counted (`drops_project`), as the read-back and a pull skip them.
        let known = known.to_vec();
        let (memories, skills, left, digest) = encryption.blocking(move |context| {
            let projects = memories.iter().map(|row| row.project.as_str())
                .chain(skills.iter().map(|row| row.project.as_str()));
            let names = context.learn_names(projects, &known)?;
            let memories = context.without_unreadable(memories, "memory rows", |context, row| {
                context.unreadable_memory_named(&names, row)
            });
            let skills = context.without_unreadable(skills, "skill versions", |context, row| {
                context.unreadable_skill_named(&names, row)
            });
            let (left_memories, memories): (Vec<Memory>, Vec<Memory>) =
                memories.into_iter().partition(|row| context.leaves(&names, &row.project));
            let (left_skills, skills): (Vec<Skill>, Vec<Skill>) =
                skills.into_iter().partition(|row| context.leaves(&names, &row.project));
            // The names as this pass named rows with them: a name recorded
            // after this (a sync's, during the pass) makes the next check run.
            let digest = context.names_digest(&names);
            Ok((memories, skills, (left_memories.len() + left_skills.len()) as u64, digest))
        }).await?;

        let none = Cost::default();
        self.rewrite_all(&encryption, memories, Rewrite::Memory,
            |row| [memory_open_cost(row), memory_seal_cost(row), none],
            rewritten_memories).await?;
        self.rewrite_all(&encryption, skills, Rewrite::Skills,
            |row| {
                let [paths, files] = skill_seal_cost(row);
                [skill_open_cost(row), paths, files]
            },
            rewritten_skills,
        )
        .await?;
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

/// The migration's rewrite ops for memory rows: opened, then sealed again
/// under the counting `enabling` state's kid. `raw` and what opens pair by
/// position, so they must be as many (the caller dropped what doesn't
/// open): a mismatch would write one row's content under another's id.
fn rewritten_memories(encryption: &EncryptionContext, raw: Vec<Memory>) -> anyhow::Result<Vec<Value>> {
    anyhow::ensure!(encryption.mode == EncryptionMode::Enabling, "a migration seals only under `enabling`");
    let plain = encryption.decrypt_memories(raw.clone())?;
    anyhow::ensure!(plain.len() == raw.len(), "a migration batch lost rows");
    let desired = encryption.encrypt_memories(plain)?;
    anyhow::ensure!(desired.len() == raw.len(), "a migration batch lost rows");
    Ok(raw.iter().zip(desired).map(|(old, desired)| json!({
        "op": "rewrite",
        "id": old.id,
        "project": desired.project,
        "content": desired.content,
        "content_hash": desired.content_hash,
    })).collect())
}

/// The migration's rewrite ops for skill rows: opened, then sealed again
/// under the counting `enabling` state's kid (`e1-text`). `raw` and what
/// opens pair by position (see `rewritten_memories`).
fn rewritten_skills(encryption: &EncryptionContext, raw: Vec<Skill>) -> anyhow::Result<Vec<Value>> {
    anyhow::ensure!(
        encryption.mode == EncryptionMode::Enabling,
        "a migration seals only under `enabling`"
    );
    let plain = encryption.decrypt_skills(raw.clone())?;
    anyhow::ensure!(plain.len() == raw.len(), "a migration batch lost rows");
    let desired = encryption.encrypt_skills(plain)?;
    anyhow::ensure!(desired.len() == raw.len(), "a migration batch lost rows");
    raw.iter().zip(desired).map(|(old, desired)| {
        let (encoding, files) =
            (skill_wire::FilesEncoding::E1Text, skill_wire::sealed_files(&desired.files)?);
        Ok(json!({
            "op": "rewrite",
            "scope": desired.scope,
            "old_project": old.project,
            "name": desired.name,
            "version": desired.version,
            "project": desired.project,
            "files_encoding": encoding.as_str(),
            "files": files,
            "content_hash": desired.content_hash,
        }))
    }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::model::{content_hash, skill_hash, Scope};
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

    #[test]
    fn invalidate_wire() {
        let op = PendingOp::InvalidateMemory { id: "mem_old".into(), invalid_at: 1790000000, superseded_by: Some("mem_new".into()) };
        assert_eq!(op_to_wire(&op), json!({"op": "invalidate", "id": "mem_old", "invalid_at": 1790000000, "superseded_by": "mem_new"}));
        let bare = PendingOp::InvalidateMemory { id: "mem_old".into(), invalid_at: 5, superseded_by: None };
        assert_eq!(op_to_wire(&bare)["superseded_by"], serde_json::Value::Null);
        // A replace's add carries valid_at to the relay.
        let mut m = sample();
        m.valid_at = Some(1690000000);
        assert_eq!(op_to_wire(&PendingOp::AddMemory { memory: m })["memory"]["valid_at"], 1690000000);
    }

    fn sample() -> Memory {
        Memory {
            id: "mem_1".into(), scope: Scope::Project, project: "github.com/acme/dialf".into(), machine: String::new(),
            content: "DialF uses TCP 8765".into(), content_hash: content_hash("DialF uses TCP 8765"),
            confidence: "high".into(), source_agent: "claude".into(), source_machine: "nixps-0001".into(),
            created_at: 1700000000, seq: 0, ..Default::default()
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
    fn memory_ops_wire() {
        let add = op_to_wire(&PendingOp::AddMemory { memory: sample() });
        assert_eq!(add["op"], "add");
        assert_eq!(add["memory"]["id"], "mem_1");
        assert_eq!(add["memory"]["scope"], "project");
        let del = op_to_wire(&PendingOp::DeleteMemory { id: "mem_x".into() });
        assert_eq!(del, json!({"op": "delete", "id": "mem_x"}));
    }

    #[test]
    fn skill_ops_wire() {
        let mut files = BTreeMap::new();
        files.insert("SKILL.md".to_string(), b"hello".to_vec());
        let skill = Skill {
            scope: Scope::Global, project: String::new(), name: "demo".into(), version: 2,
            content_hash: skill_hash(&files), files,
            source_agent: "cli".into(), source_machine: "m".into(), created_at: 1, deleted: false, seq: 0,
        };
        let push = op_to_wire(&PendingOp::PushSkill { skill, base_version: 1 });
        assert_eq!(push["op"], "push");
        assert_eq!(push["base_version"], 1);
        // Plain (the account's mode permits it): base64, said so.
        assert_eq!(push["skill"]["files_encoding"], "base64");
        assert_eq!(push["skill"]["files"]["SKILL.md"], "aGVsbG8=");
        let del = op_to_wire(&PendingOp::DeleteSkill { scope: Scope::Global, project: String::new(), name: "demo".into() });
        assert_eq!(del, json!({"op": "delete", "scope": "global", "project": "", "name": "demo"}));
        let purge_all = op_to_wire(&PendingOp::PurgeSkill { scope: Scope::Global, project: String::new(), name: "demo".into(), versions: None });
        assert_eq!(purge_all["versions"], serde_json::Value::Null);
        let purge_one = op_to_wire(&PendingOp::PurgeSkill { scope: Scope::Global, project: String::new(), name: "demo".into(), versions: Some(vec![2]) });
        assert_eq!(purge_one["versions"], json!([2]));
    }

    /// Once a sync read an encrypting state, a state that isn't (the tests'
    /// plain baseline) or names another data account is refused; a
    /// new key under the same account is not a switch. Before that, a sync
    /// that started off goes on as it did.
    #[test]
    fn a_sync_never_switches_from_sealed_to_plain_text() {
        let refused = |floor: &mut SyncFloor, encrypts, account| match floor.admit(encrypts, account) {
            Err(ApiError::Encryption(note)) => note == NO_PLAIN_AFTER_SEALED,
            _ => false,
        };
        let mut floor = SyncFloor::default();
        assert!(floor.admit(false, "acct-1").is_ok());
        assert!(floor.admit(false, "acct-1").is_ok());
        assert!(floor.admit(true, "acct-1").is_ok());
        assert!(floor.admit(true, "acct-1").is_ok());
        assert!(refused(&mut floor, false, "acct-1"));
        assert!(refused(&mut floor, true, "acct-2"));
        assert!(refused(&mut floor, false, "astation-id-when-unverified"));
        // Still refused later: the floor never lowers.
        assert!(refused(&mut floor, false, "acct-1"));
        assert!(floor.admit(true, "acct-1").is_ok());
    }

    #[test]
    fn op_result_defaults() {
        let r: OpResult = serde_json::from_value(json!({"ok": true})).unwrap();
        assert!(r.ok && r.canonical_id.is_none() && !r.superseded_concurrent);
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
        let r = skill_versions_request("https://relay.example/", "inst 1", Scope::Project, "github.com/a/b", "deploy check");
        assert_eq!(r.method, "GET");
        assert_eq!(r.url, "https://relay.example/api/skills/versions?id=inst%201&scope=project&project=github.com%2Fa%2Fb&name=deploy%20check");
        assert!(r.body.is_none());
        assert_eq!(
            skill_version_request("https://relay.example", "i", Scope::Global, "", "demo", 4).url,
            "https://relay.example/api/skills/version?id=i&scope=global&project=&name=demo&version=4"
        );
        let info: SkillVersionInfo = serde_json::from_value(json!({"version": 2, "created_at": 5})).unwrap();
        assert_eq!((info.file_count, info.deleted, info.purged, info.source_agent.as_str()), (0, false, false, ""));
    }
}
