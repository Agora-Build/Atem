//! The cred agent: this device's unlocked keys, in memory only, like
//! ssh-agent. It never talks to the network: the runtime carries its
//! requests to the custodians and the Station, and their answers back (unlock
//! custody, `custody.rs`, `custody_grant.rs`; v1's unlock through the home
//! Astation and its storage-key escrow are retired at the cutover). Keys are
//! wiped on `Lock` and when the process exits. See designs/e2e-encryption.md
//! "Keys on disk (atem)" and "Unlock custody (#234)".
use anyhow::{Result, anyhow, bail};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::memory::account_keys::{AccountKeys, CryptOp, CryptOut, SignedModes};
use crate::memory::cred_keys::{
    CREDS_VERSION, Coded, CredHmacs, CredKeyring, CredNameRow, CredScope, Holder,
    LIST_UNAVAILABLE,
};
use crate::memory::crypto::EncryptionMode;
use crate::memory::custody;
use crate::memory::custody_grant;
use crate::memory::device_keys::{DeviceKeys, UnlockAuthKey, decode32};
use crate::memory::grant::{GrantWire, open_grant as open_sealed_grant};
use crate::memory::statements::{SignedWire, UnlockRequest};
use crate::memory::storage_key::{
    SealedDeviceKeys, StorageKey, UnlockGrantWire, new_storage_key, new_storage_kid,
};
use crate::memory::trust::TrustStore;
use crate::memory::verification::{
    NewestStates, effective_state, effective_state_with, newest_states,
};
use crate::paths::CredPaths;

/// Every request carries `"v": PROTOCOL_VERSION`; the agent answers any
/// other version with an error, so an old agent and a newer CLI fail clearly.
/// v2 (build step 2b): `K` stays in the agent (`InstallGrant`, `Crypt`).
pub const PROTOCOL_VERSION: u64 = 2;

pub const LOCKED: &str = "this device's keys are locked; run `atem cred unlock`";

/// What to do about an unlocked agent started by an older atem build.
pub const OLDER_BUILD: &str = "The cred agent was started by another atem build; run `atem cred lock`, then `atem cred unlock` to use this one.";
/// The same when Atem's runtime, which starts the agent for `atem cred
/// unlock`, is another build too: unlocking again would start that build.
pub const OLDER_RUNTIME: &str = "The cred agent was started by another atem build, and Atem's runtime is another build too; run `atem runtime restart`, then `atem cred lock` and `atem cred unlock` to use this one.";

/// The warning for an unlocked agent of another build: `OLDER_RUNTIME`
/// when Atem's runtime is another build too, else `OLDER_BUILD`.
pub fn older_build_warning(runtime_differs: bool) -> &'static str {
    if runtime_differs {
        OLDER_RUNTIME
    } else {
        OLDER_BUILD
    }
}

/// Whether a running `atem runtime` is another build than this one (a
/// passive look within `client::LOOK_TIMEOUT`; never inside the runtime).
pub fn runtime_differs() -> bool {
    if crate::runtime::in_runtime() {
        return false;
    }
    match crate::runtime::client::look(
        &crate::runtime::client::Locator::default_paths(),
        crate::runtime::client::LOOK_TIMEOUT,
    ) {
        crate::runtime::client::Look::Running { welcome, .. } => welcome.build != build_id(),
        _ => false,
    }
}

/// This build's identity: the version plus the size and modification time
/// of the executable as it was when this process started. A rebuild (or an
/// upgrade) rewrites the executable, so an agent left running from before
/// it reports another value, while the version alone stays the same across
/// dev builds. Stat'ing the file is cheap on every CLI run, unlike hashing
/// it, and needs no build script. On Linux `/proc/self/exe` is the file this
/// process runs even after it was replaced on disk.
pub fn build_id() -> &'static str {
    static BUILD: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    BUILD.get_or_init(|| {
        if let Some(build) = crate::runtime::test_hooks::build() {
            return build;
        }
        #[cfg(target_os = "linux")]
        let exe = std::fs::metadata("/proc/self/exe");
        #[cfg(not(target_os = "linux"))]
        let exe = std::env::current_exe().and_then(std::fs::metadata);
        let version = env!("CARGO_PKG_VERSION");
        match exe {
            Ok(meta) => {
                use std::os::unix::fs::MetadataExt;
                format!(
                    "{version}+{}.{:09}-{}",
                    meta.mtime(),
                    meta.mtime_nsec(),
                    meta.size()
                )
            }
            Err(_) => version.to_string(),
        }
    })
}

/// Appended to key-file errors, which never stop the agent (it starts locked).
pub const RESET: &str = "To set this device up again: run `atem unpair`, then `atem pair`. The new pairing draws fresh device keys and sets these key files aside as <name>.retired-<stamp> (keep them a while: they hold older memory keys, which older data may need); Astation grants the current memory key again.";

/// What the agent serves. Only the same user can reach it (agent_socket.rs).
/// Fields that carry secrets are `Zeroizing`.
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
#[allow(
    clippy::large_enum_variant,
    reason = "one short-lived request per call; boxing the grant would only add an allocation"
)]
pub enum Request {
    Status,
    PublicKeys,
    CredentialProjects {
        astation_id: String,
        current_project: Option<String>,
    },
    /// Keys handed over at a verification (same-user socket): the agent
    /// holds them unlocked until the first custody rotation seals their
    /// storage key to the custodians.
    LoadUnlocked {
        device_id: String,
        device: Zeroizing<String>,
        device_sign: Zeroizing<String>,
        unlock_auth: Zeroizing<String>,
        storage_kid: String,
        storage_key: Zeroizing<String>,
    },
    /// Opens a `K` grant from a verified Astation and stores `K` in the
    /// sealed file (it is never handed back). The grant must name the kid
    /// of the account's newest signed state in cred/state.json (across
    /// every verified Astation naming the account).
    InstallGrant {
        astation_id: String,
        grant: GrantWire,
    },
    /// Field operations with the account's `K` (account_keys.rs), in order.
    Crypt {
        astation_id: String,
        ops: Vec<CryptOp>,
    },
    /// The current kid held for `astation_id`'s account, once the keys a
    /// newer signed state retired are dropped.
    HeldKid {
        astation_id: String,
    },
    MigrationComplete {
        astation_id: String,
        state_epoch: u64,
        mode: String,
        kid: String,
    },
    /// Account Credentials (e2e-encryption.md "Reading" step 3; #236
    /// question 6): `scope_hmac` of each scope and, in each, `name_hmac` of
    /// each name, under the index grant `grant` (verified here for this
    /// device against the committed device list, opened with the device
    /// key; cred_keys.rs). No reply carries a key.
    CredHmacs {
        grant: GrantWire,
        scopes: Vec<CredScope>,
        #[serde(default)]
        names: Vec<String>,
    },
    /// "Reading" step 7: the value of `row`, whose value's `c1.` text is
    /// `value`, under the scope grant `grant`; only the asking command gets
    /// it, on this same-user socket.
    CredOpen {
        grant: GrantWire,
        row: SignedWire,
        value: String,
    },
    /// `atem cred list`: the display names of `rows` under the scope grant
    /// `grant` (display-name-only: no value is read).
    CredNames {
        grant: GrantWire,
        rows: Vec<CredNameRow>,
    },
    /// Unlock custody (custody.rs; e2e-encryption.md "Unlock custody
    /// (#234)"): a rotation, its copies sealed to the custodians at the
    /// committed head this agent reads itself. `created_at` is a reading of
    /// the delegated clock `D` (it is in each seal's `info`).
    CustodyBegin {
        created_at: u64,
        reason: custody::Reason,
        /// Abandon this generation's running rotation first (the runtime's
        /// driver, for one that can't complete: plan row 9's R53 ruling).
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        supersede: bool,
    },
    /// The running rotation's copy for one custodian at the committed head:
    /// the one sealed already, or one for a custodian that joined.
    CustodySealFor {
        device_id: String,
    },
    /// A Station answer to the running rotation's put for `device_id`: its
    /// `outcome` and `stored` object (its exact text, when it carries one).
    CustodyAnswer {
        device_id: String,
        epoch: u64,
        storage_kid: String,
        outcome: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stored: Option<String>,
    },
    /// The promotion, once every custodian at the committed head is done;
    /// `excused`: custodians the Station refused `not_a_custodian` after a
    /// fresh fetch.
    CustodyComplete {
        #[serde(default)]
        excused: Vec<String>,
    },
    /// Custody's state, read only.
    CustodyStatus,
    /// Unlock custody's unlock (custody_grant.rs; plan row 10): a request's
    /// single-use key `E` for the newest sealed file's kid, a new unlock;
    /// with `retry_kid`, the unlock's one retry for a kid a custodian named
    /// as held that a file carries.
    CustodyUnlockBegin {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_kid: Option<String>,
    },
    /// A custodian's `atem-unlock-grant-v2` for `request` (the host's own
    /// statement, base64), judged at the committed device list and opened
    /// with that request's `E`, kept until a grant's key opens the file.
    CustodyUnlockFinish {
        request: String,
        grant: UnlockGrantWire,
    },
    /// The unlock these requests (the host's own statements, base64) belong
    /// to ended otherwise (denied, expired, cancelled): their `E`s are
    /// dropped before the end is reported, so a grant for one of them after
    /// it finds no unlock in flight (custody_grant.rs; the custody plan's
    /// row 13).
    CustodyUnlockEnd {
        requests: Vec<String>,
    },
    /// Wipes the keys. With `stop` (`atem cred lock`), the agent then stops
    /// listening, lets requests in flight finish (briefly) and exits; an
    /// agent from before the field ignores it and only wipes.
    Lock {
        #[serde(default)]
        stop: bool,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Reply {
    CredentialProjects {
        report: super::credential_projects::ProjectReportWire,
    },
    Status {
        unlocked: bool,
        storage_kid: Option<String>,
        custodian_held: bool,
        /// The agent's `build_id`.
        build: String,
        /// The binary frames the agent reads on this connection
        /// (agent_frame.rs); set by the socket server, absent from an agent
        /// older than them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frames: Option<u32>,
        /// The account Credentials ops the agent serves (`cred_hmacs`,
        /// `cred_open`, `cred_names`: `CREDS_VERSION`); absent from an
        /// agent older than them (#236 question 6).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        creds: Option<u32>,
        /// The unlock custody ops the agent serves (`custody_*`:
        /// `custody::CUSTODY_VERSION`); absent from an agent older than
        /// them, or of a build that doesn't serve them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        custody: Option<u32>,
    },
    PublicKeys {
        device_pub: String,
        device_sign_pub: String,
    },
    GrantInstalled {
        kid: String,
    },
    Crypted {
        results: Vec<CryptOut>,
    },
    HeldKid {
        kid: Option<String>,
    },
    MigrationComplete {
        completion: SignedWire,
    },
    CredHmacs {
        scopes: Vec<CredHmacs>,
    },
    /// A credential's value, base64 (RFC 4648 standard): a JSON string
    /// with no escapes, read straight from the line into a wiped buffer
    /// (agent_socket.rs), never through serde's scratch copy of an escaped
    /// string (a PEM key's newlines, a JSON file's quotes).
    CredValue {
        value_b64: Zeroizing<String>,
    },
    CredNames {
        names: Vec<String>,
    },
    CustodyCopies(custody::Copies),
    CustodyAnswered(custody::Answered),
    CustodyCompleted(custody::Completed),
    CustodyStatus(Box<custody::Status>),
    CustodyChallenge {
        e_pub: String,
        nonce: String,
        storage_kid: String,
        device_id: String,
        account: String,
        file_kids: Vec<String>,
    },
    CustodyUnlocked(custody_grant::Unlocked),
    Done,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStatus {
    pub unlocked: bool,
    /// The storage key the keys are sealed under (the file's, while locked).
    pub storage_kid: Option<String>,
    /// Whether a custodian holds that storage key (the agent unlocked with
    /// a custodian's grant, or completed a custody rotation since: row 8's
    /// R42); false while unlocked from a fresh pairing's keys (custody
    /// pending) and while locked.
    pub custodian_held: bool,
    /// The agent was started by another atem build than this one.
    pub older_build: bool,
    /// The agent's build.
    pub build: String,
    /// It serves account Credentials' ops (`"creds": 1`).
    pub creds: bool,
    /// It serves unlock custody's ops (`"custody": 1`).
    pub custody: bool,
}

struct Unlocked {
    keys: DeviceKeys,
    /// `K` and the keys it replaced, per account, as sealed in the file this
    /// agent holds the storage key for.
    accounts: AccountKeys,
    device_id: String,
    storage_kid: String,
    storage_key: StorageKey,
    /// A custodian holds `storage_key` ([`AgentStatus::custodian_held`]).
    custodian_held: bool,
    /// Opened with a `.prev` file custody doesn't record: the current file
    /// may hold keys it lacks, so no rotation until an unlock opens the
    /// current file.
    via_prev: bool,
    /// `accounts` dropped retired keys the sealed file still carries (a
    /// best-effort re-seal failed): the next call writes the file again.
    unsaved: bool,
}

/// What the runtime needs to build and sign an unlock request
/// (`custody_unlock_begin`'s challenge).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockChallenge {
    pub e_pub: [u8; 32],
    pub nonce: [u8; 32],
    pub storage_kid: String,
    pub device_id: String,
    pub account: String,
}

/// The runtime's half: the `atem-unlock-request-v1` statement for
/// `challenge`, signed by the unlock-auth key. Auto-unlock tickets come in
/// build step 7.
pub fn build_unlock_request(
    challenge: &UnlockChallenge,
    boot_id: &str,
    time: u64,
    unlock_auth: &UnlockAuthKey,
) -> SignedWire {
    let statement = UnlockRequest {
        account: challenge.account.clone(),
        device_id: challenge.device_id.clone(),
        boot_id: boot_id.into(),
        ticket: String::new(),
        e_pub: challenge.e_pub,
        nonce: challenge.nonce,
        time,
        storage_kid: challenge.storage_kid.clone(),
    }
    .encode();
    unlock_auth.sign_statement(&statement)
}

pub struct CredAgent {
    paths: CredPaths,
    unlocked: Option<Unlocked>,
    /// Credential keys opened from grants, until a lock (cred_keys.rs).
    creds: CredKeyring,
    /// Unlock custody's running rotation: its storage key lives only here
    /// (custody.rs), until it completes, is abandoned or a lock.
    custody: Option<custody::Live>,
    /// Unlock custody's unlock in flight: each request's `E`
    /// (custody_grant.rs), until a grant opens the file, the unlock ends
    /// otherwise (`custody_unlock_end`), a new unlock or a lock.
    custody_unlock: custody_grant::Unlocking,
    /// Unlock custody: an unlock since the last complete rotation (set at
    /// every unlock, cleared at a completion and a lock; in memory, as a
    /// rotation can't outlive this process): the runtime's driver owes a
    /// rotation exactly while it is set (`custody_status.unlock_owed`).
    unlock_owed: bool,
    /// The last prune failure, so it is logged once, not at every call.
    last_prune_error: Option<String>,
    /// How often a prune failure was logged.
    #[cfg(test)]
    pub(crate) prune_failures_logged: usize,
    /// cred/state.json as last read, kept while the file is unchanged
    /// (`trust_view`). Dropped with the keys.
    trust_cache: Option<TrustCache>,
    /// `RACY_WINDOW`, settable in tests.
    #[cfg(test)]
    racy_window: std::time::Duration,
    /// How often cred/state.json was read and parsed.
    #[cfg(test)]
    trust_loads: usize,
}

/// How long after its last change cred/state.json may be served from the
/// agent's cache. File times have a granularity (a clock tick, or a second
/// on some filesystems), so two writes within it can leave the same size and
/// times, and the same inode number when the first file's was freed and
/// reused. A file changed within this window of the moment it was looked at
/// is read again at every request, until it is older.
pub(crate) const RACY_WINDOW: std::time::Duration = std::time::Duration::from_secs(3);

/// What tells one version of cred/state.json from another without reading
/// it: its device, inode, size, and modification and change times with
/// nanoseconds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StateFileKey {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl StateFileKey {
    /// The key of `path` now; `None` (read the file, keep nothing) when its
    /// metadata can't be read or it changed within `window` of now.
    fn of(path: &std::path::Path, window: std::time::Duration) -> Option<Self> {
        use std::os::unix::fs::MetadataExt;
        // Taken before looking: a change after it gets a later time.
        let now = std::time::SystemTime::now();
        let meta = std::fs::metadata(path).ok()?;
        let key = Self {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        };
        key.settled(now, window).then_some(key)
    }

    /// Whether both times are at least `window` before `now` (a time after
    /// `now`, or a clock before 1970, never is).
    fn settled(&self, now: std::time::SystemTime, window: std::time::Duration) -> bool {
        let Ok(now) = now.duration_since(std::time::UNIX_EPOCH) else {
            return false;
        };
        let nanos = |(secs, nsec): (i64, i64)| i128::from(secs) * 1_000_000_000 + i128::from(nsec);
        let changed = nanos(self.mtime).max(nanos(self.ctime));
        now.as_nanos() as i128 - changed >= window.as_nanos() as i128
    }
}

/// cred/state.json parsed, with the newest signed state of every account it
/// names (`newest_states`; its error, if a stored state doesn't decode).
struct TrustView {
    trust: TrustStore,
    newest: std::result::Result<NewestStates, String>,
}

impl TrustView {
    fn newest(&self) -> Result<&NewestStates> {
        self.newest.as_ref().map_err(|error| anyhow!("{error}"))
    }
}

/// A `TrustView` and the file version it was read from.
struct TrustCache {
    key: StateFileKey,
    view: std::sync::Arc<TrustView>,
}

/// The latest signed mode and kid of every account, from `newest_states`.
fn modes_of(newest: &NewestStates) -> SignedModes {
    newest
        .iter()
        .map(|(account, state)| (account.clone(), state.as_ref().map(|state| (state.mode, state.kid.clone()))))
        .collect()
}

impl CredAgent {
    /// An agent for the key files in `paths`: locked, unless a plain
    /// `device_keys` file is sealed (then unlocked, its storage key not yet
    /// held by a custodian: custody pending).
    /// First it sweeps the temps crashed writers left beside those files.
    /// A migration or key-file error never stops the agent: it starts locked
    /// and logs the error and how to start over.
    pub fn new(paths: CredPaths) -> Result<Self> {
        // Temps a crashed writer left behind can hold key material.
        for path in [
            &paths.trust,
            &paths.cred_floors,
            &paths.device_keys,
            &paths.device_keys_sealed,
            &paths.device_keys_next,
            &paths.device_keys_prev,
            &paths.unlock_auth_key,
            &paths.agent_socket,
            &paths.project_names,
        ] {
            crate::memory::crypto::sweep_stale_temps(path);
        }
        let mut agent = Self {
            paths,
            unlocked: None,
            creds: CredKeyring::default(),
            custody: None,
            custody_unlock: custody_grant::Unlocking::default(),
            unlock_owed: false,
            last_prune_error: None,
            #[cfg(test)]
            prune_failures_logged: 0,
            trust_cache: None,
            #[cfg(test)]
            racy_window: RACY_WINDOW,
            #[cfg(test)]
            trust_loads: 0,
        };
        // A retired plain key file a crash left (unlock custody's fresh
        // keys, plan row 12: its old keys have no pin) is deleted,
        // overwritten first.
        for (file, error) in crate::memory::verification::wipe_retired_plain(&agent.paths) {
            eprintln!("cred agent: {file} couldn't be deleted ({error}); delete it");
        }
        // An unlock's swap of the current file and .prev that a crash cut
        // short is finished or undone first (custody_grant.rs): no file is
        // lost, and nothing reads the key files before it.
        // Its temps too, the same way: never a key file deleted that isn't
        // proven a copy.
        custody_grant::sweep_swap_temps(&agent.paths);
        match custody_grant::recover_swap(&agent.paths) {
            Ok(custody_grant::Recovered::Nothing) => {}
            Ok(custody_grant::Recovered::Finished) => {
                eprintln!("cred agent: an unlock's swap of device_keys.sealed and .prev was cut short: finished")
            }
            Ok(custody_grant::Recovered::Undone) => {
                eprintln!("cred agent: an unlock's swap of device_keys.sealed and .prev was cut short: undone")
            }
            // Logged where it was set aside.
            Ok(custody_grant::Recovered::Kept(_)) => {}
            Err(error) => eprintln!("cred agent: an unlock's swap couldn't be recovered: {error:#}"),
        }
        // A custody completion decided before a crash is finished first: its
        // plain file, if any, goes with it (custody.rs).
        match custody::roll_forward(&agent.paths) {
            Ok(true) => eprintln!("cred agent: settled an unlock custody completion"),
            Ok(false) => {}
            Err(error) => {
                eprintln!("cred agent: an unlock custody completion couldn't finish: {error:#}")
            }
        }
        // One still unfinished keeps the plain-file migration away: it
        // would re-seal device_keys.sealed over the custodians' file.
        if custody::completion_pending(&agent.paths) {
            eprintln!(
                "cred agent: an unlock custody completion is unfinished; device_keys left as it is"
            );
        } else if let Err(error) = agent.migrate_plain_keys() {
            eprintln!("cred agent: {error:#}");
            agent.wipe();
        }
        if agent.unlocked.is_some() {
            agent.prune_retired();
        }
        // Unlocked at its start (a plain file's keys): an unlock custody owes
        // a rotation for.
        agent.unlock_owed = agent.unlocked.is_some();
        Ok(agent)
    }

    /// Serves cred/state.json from the cache once it is `window` old.
    #[cfg(test)]
    pub(crate) fn set_racy_window(&mut self, window: std::time::Duration) {
        self.racy_window = window;
    }

    /// Whether a parsed cred/state.json is kept.
    #[cfg(test)]
    pub(crate) fn trust_cached(&self) -> bool {
        self.trust_cache.is_some()
    }

    /// How often cred/state.json was read and parsed so far.
    #[cfg(test)]
    pub(crate) fn trust_loads(&self) -> usize {
        self.trust_loads
    }

    fn racy_window(&self) -> std::time::Duration {
        #[cfg(test)]
        return self.racy_window;
        #[cfg(not(test))]
        RACY_WINDOW
    }

    /// cred/state.json parsed (with the newest signed states), from the cache
    /// while the file is the version it was read from (`StateFileKey`) and
    /// had settled then (`RACY_WINDOW`). A metadata error reads it again; a
    /// read that fails leaves nothing cached. Read by `Crypt`, `HeldKid` and
    /// the prune of retired keys; requests that install keys, sign over the
    /// trust state or change it read the file themselves.
    fn trust_view(&mut self) -> Result<std::sync::Arc<TrustView>> {
        let key = StateFileKey::of(&self.paths.trust, self.racy_window());
        if let (Some(key), Some(cache)) = (&key, &self.trust_cache)
            && cache.key == *key
        {
            return Ok(cache.view.clone());
        }
        self.trust_cache = None;
        #[cfg(test)]
        {
            self.trust_loads += 1;
        }
        let trust = TrustStore::load_from(&self.paths.trust)?;
        let newest = newest_states(&trust).map_err(|error| format!("{error:#}"));
        let view = std::sync::Arc::new(TrustView { trust, newest });
        if let Some(key) = key {
            self.trust_cache = Some(TrustCache {
                key,
                view: view.clone(),
            });
        }
        Ok(view)
    }

    /// A request, with unlock custody's `unlock_owed` kept around it: set
    /// when a request unlocked the agent, cleared at a custody completion
    /// or a lock, reported in `custody_status`.
    pub fn handle(&mut self, request: Request) -> Result<Reply> {
        let was_locked = self.unlocked.is_none();
        let completion = matches!(request, Request::CustodyComplete { .. });
        let mut reply = self.handle_request(request);
        if self.unlocked.is_none() {
            self.unlock_owed = false;
        } else if was_locked {
            self.unlock_owed = true;
        }
        match &mut reply {
            Ok(Reply::CustodyCompleted(_)) if completion => self.unlock_owed = false,
            Ok(Reply::CustodyStatus(status)) => status.unlock_owed = self.unlock_owed,
            _ => {}
        }
        reply
    }

    fn handle_request(&mut self, request: Request) -> Result<Reply> {
        match request {
            Request::Status => Ok(self.status()),
            Request::CredentialProjects { astation_id, current_project } => {
                let _lock = TrustStore::lock(&self.paths.trust)?;
                let trust = TrustStore::load_from(&self.paths.trust)?;
                if trust.revoked().is_some() { bail!("device verification was revoked"); }
                let entry = trust.verified(&astation_id).ok_or_else(|| anyhow!("Astation is not verified"))?;
                let unlocked = self.unlocked()?;
                if entry.device_id != unlocked.device_id || entry.sign_gen != 1
                    || entry.device_pub != STANDARD.encode(unlocked.keys.device_pub())
                    || entry.device_sign_pub != STANDARD.encode(unlocked.keys.device_sign_pub()) {
                    bail!("project report identity changed");
                }
                if let Some(label) = current_project.as_deref() {
                    super::project_names::remember_label(&self.paths.project_names, &entry.data_account, label)?;
                }
                let names = super::project_names::ProjectNames::load_from(&self.paths.project_names)?;
                let report = super::credential_projects::seal_report(&unlocked.keys, &entry.data_account,
                    &entry.device_id, &*decode32(&entry.astation_enc_pub, "Astation encryption key")?,
                    names.project_labels(&entry.data_account), current_project.as_deref())?;
                Ok(Reply::CredentialProjects { report })
            }
            Request::PublicKeys => {
                let unlocked = self.unlocked()?;
                Ok(Reply::PublicKeys {
                    device_pub: STANDARD.encode(unlocked.keys.device_pub()),
                    device_sign_pub: STANDARD.encode(unlocked.keys.device_sign_pub()),
                })
            }
            Request::LoadUnlocked {
                device_id,
                device,
                device_sign,
                unlock_auth,
                storage_kid,
                storage_key,
            } => self.load_unlocked(
                device_id,
                &device,
                &device_sign,
                &unlock_auth,
                storage_kid,
                &storage_key,
            ),
            Request::InstallGrant { astation_id, grant } => {
                self.install_grant(&astation_id, &grant)
            }
            Request::Crypt { astation_id, ops } => self.crypt(&astation_id, ops),
            Request::HeldKid { astation_id } => self.held_kid(&astation_id),
            Request::MigrationComplete { astation_id, state_epoch, mode, kid } =>
                self.migration_complete(&astation_id, state_epoch, &mode, &kid),
            Request::CredHmacs {
                grant,
                scopes,
                names,
            } => {
                let holder = self.cred_holder()?;
                let scopes = self.creds.hmacs(&holder, &grant, &scopes, &names)?;
                Ok(Reply::CredHmacs { scopes })
            }
            Request::CredOpen { grant, row, value } => {
                let holder = self.cred_holder()?;
                let value = self.creds.open_value(&holder, &grant, &row, &value)?;
                Ok(Reply::CredValue {
                    value_b64: Zeroizing::new(STANDARD.encode(value.as_bytes())),
                })
            }
            Request::CredNames { grant, rows } => {
                let holder = self.cred_holder()?;
                let names = self.creds.open_names(&holder, &grant, &rows)?;
                Ok(Reply::CredNames { names })
            }
            Request::CustodyBegin {
                created_at,
                reason,
                supersede,
            } => {
                let keys = self.unlocked.as_ref().map(custody_keys);
                custody::begin(
                    &self.paths,
                    keys,
                    &mut self.custody,
                    created_at,
                    reason,
                    supersede,
                )
                .map(Reply::CustodyCopies)
            }
            Request::CustodySealFor { device_id } => {
                let keys = self.unlocked.as_ref().map(custody_keys);
                custody::seal_for(&self.paths, keys, &mut self.custody, &device_id)
                    .map(Reply::CustodyCopies)
            }
            Request::CustodyAnswer {
                device_id,
                epoch,
                storage_kid,
                outcome,
                stored,
            } => {
                let keys = self.unlocked.as_ref().map(custody_keys);
                custody::answer(
                    &self.paths,
                    keys,
                    &mut self.custody,
                    custody::StationAnswer {
                        device_id: &device_id,
                        epoch,
                        storage_kid: &storage_kid,
                        outcome: &outcome,
                        stored: stored.as_deref(),
                    },
                )
                .map(Reply::CustodyAnswered)
            }
            Request::CustodyComplete { excused } => {
                let keys = self.unlocked.as_ref().map(custody_keys);
                let (completed, kid, key) =
                    custody::complete(&self.paths, keys, &mut self.custody, &excused)?;
                // The current file is under the new key now, which the
                // custodians hold.
                let unlocked = self
                    .unlocked
                    .as_mut()
                    .expect("custody::complete needs the keys");
                unlocked.storage_kid = kid;
                unlocked.storage_key = key;
                unlocked.custodian_held = true;
                unlocked.via_prev = false;
                Ok(Reply::CustodyCompleted(completed))
            }
            Request::CustodyStatus => {
                let keys = self.unlocked.as_ref().map(custody_keys);
                custody::status(&self.paths, keys, self.custody.as_ref())
                    .map(|status| Reply::CustodyStatus(Box::new(status)))
            }
            Request::CustodyUnlockBegin { retry_kid } => {
                let challenge = custody_grant::begin(
                    &self.paths,
                    &mut self.custody_unlock,
                    self.unlocked.is_none(),
                    retry_kid.as_deref(),
                )?;
                Ok(Reply::CustodyChallenge {
                    e_pub: STANDARD.encode(challenge.e_pub),
                    nonce: STANDARD.encode(challenge.nonce),
                    storage_kid: challenge.storage_kid,
                    device_id: challenge.device_id,
                    account: challenge.account,
                    file_kids: challenge.file_kids,
                })
            }
            Request::CustodyUnlockFinish { request, grant } => {
                let opened = custody_grant::finish(
                    &self.paths,
                    &mut self.custody_unlock,
                    self.unlocked.is_none(),
                    &request,
                    &grant,
                )?;
                self.unlocked = Some(Unlocked {
                    keys: opened.keys,
                    accounts: opened.accounts,
                    device_id: opened.device_id,
                    storage_kid: opened.unlocked.storage_kid.clone(),
                    storage_key: opened.storage_key,
                    // A custodian holds the key it was opened with (R42:
                    // "held outside the host"; no escrow field is written).
                    custodian_held: true,
                    via_prev: opened.unlocked.via_prev,
                    unsaved: false,
                });
                self.prune_retired();
                Ok(Reply::CustodyUnlocked(opened.unlocked))
            }
            Request::CustodyUnlockEnd { requests } => {
                custody_grant::end(&mut self.custody_unlock, &requests);
                Ok(Reply::Done)
            }
            // Always allowed: until a custody rotation completes, the plain
            // device_keys file stays on disk and is re-sealed at the next start.
            Request::Lock { .. } => {
                self.wipe();
                Ok(Reply::Done)
            }
        }
    }

    /// Drops every secret; their types zeroize on drop.
    fn wipe(&mut self) {
        self.unlocked = None;
        self.custody = None;
        self.custody_unlock.clear();
        self.trust_cache = None;
        self.creds = CredKeyring::default();
    }

    /// What a credential op runs with: this device and its key (locked:
    /// `cred_locked`), and the host's committed device list, read now
    /// (none that can judge a signer: `list_unavailable`; a frozen one is
    /// named so, exit 5 either way).
    fn cred_holder(&self) -> Result<Holder> {
        let unlocked = self.unlocked.as_ref().ok_or_else(Coded::locked)?;
        let pairing = crate::paths::ProfilePaths::in_dir(self.paths.profile_dir()).pairing;
        let list = crate::session_protocol::membership::committed_list(&pairing)
            .map_err(|refused| Coded::error(LIST_UNAVAILABLE, refused.text))?;
        Ok(Holder {
            device: atem_client::credentials::Device {
                device_id: unlocked.device_id.clone(),
                device_pub: unlocked.keys.device_pub(),
            },
            secret: Zeroizing::new(unlocked.keys.device_secret_bytes()),
            list,
        })
    }

    /// The credential keys this agent holds (tests).
    #[cfg(test)]
    pub(crate) fn creds_opened(&self) -> usize {
        self.creds.opened()
    }

    /// Its credential key maps' capacities (tests: they never grow).
    #[cfg(test)]
    pub(crate) fn creds_capacities(&self) -> (usize, usize) {
        self.creds.capacities()
    }

    fn unlocked(&self) -> Result<&Unlocked> {
        self.unlocked.as_ref().ok_or_else(|| anyhow!(LOCKED))
    }

    fn status(&self) -> Reply {
        match &self.unlocked {
            Some(unlocked) => Reply::Status {
                unlocked: true,
                storage_kid: Some(unlocked.storage_kid.clone()),
                custodian_held: unlocked.custodian_held,
                build: build_id().to_string(),
                frames: None,
                creds: Some(CREDS_VERSION),
                custody: Some(custody::CUSTODY_VERSION),
            },
            None => Reply::Status {
                unlocked: false,
                // The current file is missing only between a promotion's renames.
                storage_kid: [&self.paths.device_keys_sealed, &self.paths.device_keys_next]
                    .into_iter()
                    .find_map(|path| SealedDeviceKeys::load_from(path).ok().flatten())
                    .map(|sealed| sealed.storage_kid),
                custodian_held: false,
                build: build_id().to_string(),
                frames: None,
                creds: Some(CREDS_VERSION),
                custody: Some(custody::CUSTODY_VERSION),
            },
        }
    }

    fn load_unlocked(
        &mut self,
        device_id: String,
        device: &str,
        device_sign: &str,
        unlock_auth: &str,
        storage_kid: String,
        storage_key: &str,
    ) -> Result<Reply> {
        // A concurrent pairing run must not replace keys another one loaded.
        if self.unlocked.is_some() {
            bail!("the cred agent already holds keys; run `atem cred lock` first");
        }
        if !crate::memory::crypto::valid_kid(&storage_kid) {
            bail!("storage key id must be 8 lowercase hex characters");
        }
        let keys = DeviceKeys::from_secrets(
            *decode32(device, "device key")?,
            *decode32(device_sign, "device signing key")?,
            *decode32(unlock_auth, "unlock-auth key")?,
        );
        let storage_key = decode32(storage_key, "storage key")?;
        self.custody_unlock.clear();
        self.unlocked = Some(Unlocked {
            keys,
            accounts: AccountKeys::default(),
            device_id,
            storage_kid,
            storage_key,
            custodian_held: false,
            via_prev: false,
            unsaved: false,
        });
        Ok(Reply::Done)
    }

    fn install_grant(&mut self, astation_id: &str, grant: &GrantWire) -> Result<Reply> {
        let unlocked = self.unlocked()?;
        let trust = TrustStore::load_from(&self.paths.trust)?;
        let entry = trust
            .verified(astation_id)
            .ok_or_else(|| anyhow!("this device isn't verified with Astation {astation_id}"))?;
        let opened = open_sealed_grant(entry, &unlocked.keys, grant)?;
        if !crate::memory::crypto::valid_kid(&opened.kid) {
            bail!("encryption key id must be 8 lowercase hex characters");
        }
        // The newest signed state of the account (any verified Astation
        // naming it), not just this Astation's: a stale one can't install
        // an older key over the current one.
        let newest = newest_states(&trust)?;
        let state = effective_state_with(&trust, &newest, astation_id)
            .and_then(|(_, state)| state)
            .ok_or_else(|| anyhow!("received an encryption key before the account mode"))?;
        if state.kid.as_deref() != Some(opened.kid.as_str()) {
            bail!("encryption key grant does not match the announced account mode");
        }
        let kid = opened.kid.clone();
        let mut accounts = unlocked.accounts.clone();
        accounts.install(&entry.data_account, &kid, opened.key);
        accounts.reconcile(&modes_of(&newest));
        // Another verified Astation naming this account may have signed a
        // newer state: a key it retires is never reported as installed.
        if accounts.current_kid(&entry.data_account) != Some(kid.as_str()) {
            bail!("a newer signed state retired this key");
        }
        // Saved before it is used: K is in memory only once it is on disk.
        self.persist(&accounts)?;
        let unlocked = self.unlocked.as_mut().expect("unlocked above");
        unlocked.accounts = accounts;
        unlocked.unsaved = false;
        Ok(Reply::GrantInstalled { kid })
    }

    fn crypt(&mut self, astation_id: &str, ops: Vec<CryptOp>) -> Result<Reply> {
        self.unlocked()?;
        self.prune_retired();
        let view = self.trust_view()?;
        // Unverified first, as before the cache: even when a stored state
        // doesn't decode (which still fails a verified Astation's request).
        if view.trust.verified(astation_id).is_none() {
            bail!("this device isn't verified with Astation {astation_id}");
        }
        let (account, state) = effective_state_with(&view.trust, view.newest()?, astation_id)
            .ok_or_else(|| anyhow!("this device isn't verified with Astation {astation_id}"))?;
        let state = state.ok_or_else(|| {
            anyhow!("waiting for Astation's signed encryption state; reconnect to Astation")
        })?;
        let results =
            self.unlocked()?
                .accounts
                .crypt(&account, state.mode, state.kid.as_deref(), ops)?;
        Ok(Reply::Crypted { results })
    }

    fn held_kid(&mut self, astation_id: &str) -> Result<Reply> {
        self.unlocked()?;
        self.prune_retired();
        let view = self.trust_view()?;
        let kid = view.trust.verified(astation_id).and_then(|entry| {
            self.unlocked
                .as_ref()?
                .accounts
                .current_kid(&entry.data_account)
                .map(str::to_string)
        });
        Ok(Reply::HeldKid { kid })
    }

    fn migration_complete(&self, astation_id: &str, epoch: u64, target: &str, kid: &str) -> Result<Reply> {
        let unlocked = self.unlocked()?;
        let trust = TrustStore::load_from(&self.paths.trust)?;
        let entry = trust.verified(astation_id).ok_or_else(|| anyhow!("device is unverified"))?;
        let (account, state) = effective_state(&trust, astation_id)?.ok_or_else(|| anyhow!("device is unverified"))?;
        let state = state.ok_or_else(|| anyhow!("the signed encryption state is missing"))?;
        let pending = match target { "on" => EncryptionMode::Enabling, "off" => EncryptionMode::Disabling,
            _ => bail!("invalid migration target") };
        if state.mode != pending || state.epoch != epoch || state.kid.as_deref() != Some(kid)
            || entry.device_id != unlocked.device_id
            || entry.device_sign_pub != STANDARD.encode(unlocked.keys.device_sign_pub()) {
            bail!("the approved migration or verified device changed; retry migration");
        }
        let mut statement = crate::memory::migration::proof_input(&account, state.sign_gen, &unlocked.device_id, target, kid, epoch);
        let proof = unlocked.accounts.migration_proof(&account, kid, &statement)?;
        statement.extend(crate::memory::encoding::enc(&[&proof]));
        Ok(Reply::MigrationComplete { completion: unlocked.keys.sign_statement(&statement) })
    }

    /// The latest signed state of every account a verified Astation names
    /// (the highest epoch when two name one account).
    fn signed_modes(&mut self) -> Result<SignedModes> {
        Ok(modes_of(self.trust_view()?.newest()?))
    }

    /// Drops the account keys the signed states retired (`off`, or previous
    /// keys once `on` names the current kid). Best effort: they go from
    /// memory at once (the signed state already forbids them), and a failed
    /// re-seal is retried at the next call, never failing it. A failure is
    /// logged once: not again at every retry of an unsaved re-seal, nor
    /// while the same error repeats.
    fn prune_retired(&mut self) {
        let was_unsaved = self
            .unlocked
            .as_ref()
            .is_some_and(|unlocked| unlocked.unsaved);
        match self.try_prune() {
            Ok(()) => self.last_prune_error = None,
            Err(error) => {
                let message = format!("{error:#}");
                let retry = was_unsaved && self.last_prune_error.is_some();
                if !retry && self.last_prune_error.as_deref() != Some(message.as_str()) {
                    eprintln!("cred agent: could not prune the account keys: {message}");
                    #[cfg(test)]
                    {
                        self.prune_failures_logged += 1;
                    }
                }
                self.last_prune_error = Some(message);
            }
        }
    }

    fn try_prune(&mut self) -> Result<()> {
        let modes = self.signed_modes()?;
        let unlocked = self.unlocked.as_mut().ok_or_else(|| anyhow!(LOCKED))?;
        if unlocked.accounts.reconcile(&modes) {
            unlocked.unsaved = true;
        }
        if !unlocked.unsaved {
            return Ok(());
        }
        let unlocked = self.unlocked()?;
        self.persist(&unlocked.accounts)?;
        self.unlocked.as_mut().expect("unlocked above").unsaved = false;
        Ok(())
    }

    /// Writes the sealed file this agent holds the storage key for (and a
    /// running custody rotation's `.next`) again, with `accounts`, under the
    /// storage keys they already use (temp file, fsync, rename). Only a file whose
    /// header names the storage kid the agent holds is ever rewritten:
    /// another kid there means another run changed it, and that file is
    /// left alone. A crash leaves the old or the new file, both opened by
    /// the same storage key; at worst a newly installed `K` is missing, and
    /// atem asks Astation for it again (a `K` always comes as a signed grant).
    fn persist(&self, accounts: &AccountKeys) -> Result<()> {
        let unlocked = self.unlocked()?;
        let held = if unlocked.via_prev {
            &self.paths.device_keys_prev
        } else {
            &self.paths.device_keys_sealed
        };
        let on_disk = SealedDeviceKeys::load_from(held)?.ok_or_else(|| {
            anyhow!(
                "{} is missing; the account keys can't be stored",
                held.display()
            )
        })?;
        if on_disk.device_id != unlocked.device_id || on_disk.storage_kid != unlocked.storage_kid {
            bail!(
                "{} is under storage key {}, not the one this agent holds ({}); run `atem cred lock`, then `atem cred unlock`",
                held.display(),
                on_disk.storage_kid,
                unlocked.storage_kid
            );
        }
        // Unlock custody's running rotation promotes .next: it must carry
        // the same keys. Written first, so a failure leaves the current
        // file as it was.
        if let Some(live) = &self.custody {
            if let Some(next) = SealedDeviceKeys::load_from(&self.paths.device_keys_next)?
                && (next.device_id != unlocked.device_id || next.storage_kid != live.storage_kid())
            {
                bail!(
                    "device_keys.sealed.next is under storage key {}, not the custody rotation's ({})",
                    next.storage_kid,
                    live.storage_kid()
                );
            }
            SealedDeviceKeys::seal_with(
                &unlocked.keys,
                accounts,
                &unlocked.device_id,
                live.storage_kid(),
                live.storage_key(),
            )?
            .save_to(&self.paths.device_keys_next)?;
        }
        SealedDeviceKeys::seal_with(
            &unlocked.keys,
            accounts,
            &unlocked.device_id,
            &unlocked.storage_kid,
            &unlocked.storage_key,
        )?
        .save_to(held)?;
        Ok(())
    }

    /// A plain `device_keys` file (a fresh pairing's, before its first
    /// custody rotation completes, ruling O15) is authoritative whenever it
    /// exists: it stays until a custody rotation seals the storage key to
    /// the custodians (`custody::complete` deletes it). Seal it under a new
    /// storage key (overwriting any earlier sealed file, e.g. from an agent
    /// that stopped before that rotation), split out the unlock-auth key,
    /// record the home Astation. The keys stay unlocked here until the
    /// runtime's first custody rotation completes.
    fn migrate_plain_keys(&mut self) -> Result<()> {
        self.migrate_inner()
            .map_err(|error| anyhow!("{error:#}. {RESET}"))
    }

    fn migrate_inner(&mut self) -> Result<()> {
        let Some(keys) = DeviceKeys::load_from(&self.paths.device_keys)? else {
            return Ok(());
        };
        // The whole migration reads and writes cred/state.json under its lock.
        let _trust_lock = TrustStore::lock(&self.paths.trust)?;
        let mut trust = TrustStore::load_from(&self.paths.trust)?;
        let Some(home) = trust.home_or_first_verified() else {
            if trust.home_is_set() {
                eprintln!(
                    "cred agent: the home Astation is no longer verified; device_keys left as it is"
                );
            } else {
                eprintln!("cred agent: device_keys belongs to no verified Astation; left as it is");
            }
            return Ok(());
        };
        let entry = trust
            .verified(&home)
            .cloned()
            .expect("home_or_first_verified names a verified Astation");
        if entry.device_pub != STANDARD.encode(keys.device_pub())
            || entry.device_sign_pub != STANDARD.encode(keys.device_sign_pub())
            || entry.unlock_auth_pub != STANDARD.encode(keys.unlock_auth_pub())
        {
            bail!("device_keys doesn't hold the keys pinned for Astation {home}");
        }
        let storage_key = new_storage_key();
        // The sealed file this overwrites may be from an earlier start whose
        // key went to a custodian unsettled: never reuse its kid.
        let earlier = SealedDeviceKeys::load_from(&self.paths.device_keys_sealed)
            .ok()
            .flatten()
            .map(|sealed| sealed.storage_kid)
            .unwrap_or_default();
        // Nor a kid custody's records name (an older generation's file
        // would be read as this one: the custody plan's row 12, I2).
        let recorded = custody::recorded_kids(&self.paths);
        let storage_kid = trust
            .pick_storage_kid_avoiding(&earlier, &recorded, new_storage_kid)
            .ok_or_else(|| anyhow!("no free storage key id was drawn"))?;
        // The sealed file this overwrites can't be opened (its storage key
        // went with the agent that wrote it): any `K` in it is asked for
        // again (a `K` always comes as a signed grant), so none is sealed.
        let accounts = AccountKeys::default();
        SealedDeviceKeys::seal_with(
            &keys,
            &accounts,
            &entry.device_id,
            &storage_kid,
            &storage_key,
        )?
        .save_to(&self.paths.device_keys_sealed)?;
        keys.unlock_auth_key()
            .save_to(&self.paths.unlock_auth_key)?;
        trust.set_home(&home);
        trust.save_to(&self.paths.trust)?;
        // The plain file stays until the first custody rotation completes.
        eprintln!(
            "cred agent: sealed device_keys under storage key {storage_kid} (Astation {home}); the runtime's first custody rotation seals it to the custodians"
        );
        self.unlocked = Some(Unlocked {
            keys,
            accounts,
            device_id: entry.device_id,
            storage_kid,
            storage_key,
            custodian_held: false,
            via_prev: false,
            unsaved: false,
        });
        Ok(())
    }
}

/// The unlocked keys as unlock custody takes them.
fn custody_keys(unlocked: &Unlocked) -> custody::Keys<'_> {
    custody::Keys {
        device: &unlocked.keys,
        accounts: &unlocked.accounts,
        device_id: &unlocked.device_id,
        storage_kid: &unlocked.storage_kid,
        storage_key: &unlocked.storage_key,
        via_prev: unlocked.via_prev,
    }
}

#[cfg(test)]
impl CredAgent {
    /// As if the keys had been opened from `.prev` (custody tests).
    pub(crate) fn set_via_prev(&mut self) {
        self.unlocked.as_mut().expect("unlocked").via_prev = true;
    }

    /// A running custody rotation as a test sets it up (custody tests).
    pub(crate) fn set_custody_live(&mut self, live: custody::Live) {
        self.custody = Some(live);
    }

    /// A custody unlock request in flight with a known `E` (the custody
    /// vectors' `grant_checks`).
    pub(crate) fn set_custody_unlock(
        &mut self,
        e_secret: [u8; 32],
        nonce: [u8; 32],
        storage_kid: &str,
        account: &str,
        device_id: &str,
    ) {
        self.custody_unlock.clear();
        self.custody_unlock
            .insert_for_test(e_secret, nonce, storage_kid, account, device_id);
    }

    /// How many custody unlock requests hold an `E` (custody tests).
    pub(crate) fn custody_unlocks(&self) -> usize {
        self.custody_unlock.len()
    }
}

/// How callers talk to the agent: over its socket (`CredAgentClient`), or
/// in process (`Mutex<CredAgent>`, used by tests and by the socket server).
pub trait CredAgentApi: Send + Sync {
    fn call(&self, request: Request) -> Result<Reply>;

    fn credential_projects(&self, astation_id: &str, current_project: Option<String>) -> Result<super::credential_projects::ProjectReportWire> {
        match self.call(Request::CredentialProjects { astation_id: astation_id.into(), current_project })? {
            Reply::CredentialProjects { report } => Ok(report),
            _ => unexpected(),
        }
    }

    fn migration_completion(&self, astation_id: &str, state_epoch: u64, mode: &str, kid: &str) -> Result<SignedWire> {
        match self.call(Request::MigrationComplete { astation_id: astation_id.into(), state_epoch,
            mode: mode.into(), kid: kid.into() })? {
            Reply::MigrationComplete { completion } => Ok(completion),
            _ => unexpected(),
        }
    }

    fn status(&self) -> Result<AgentStatus> {
        match self.call(Request::Status)? {
            Reply::Status {
                unlocked,
                storage_kid,
                custodian_held,
                build,
                creds,
                custody,
                ..
            } => Ok(AgentStatus {
                unlocked,
                storage_kid,
                custodian_held,
                older_build: build != build_id(),
                build,
                creds: creds == Some(CREDS_VERSION),
                custody: custody == Some(custody::CUSTODY_VERSION),
            }),
            _ => unexpected(),
        }
    }

    /// Account Credentials: `cred_hmacs` (cred_keys.rs), each scope's
    /// hmacs in the order asked.
    fn cred_hmacs(
        &self,
        grant: &GrantWire,
        scopes: Vec<CredScope>,
        names: Vec<String>,
    ) -> Result<Vec<CredHmacs>> {
        match self.call(Request::CredHmacs {
            grant: grant.clone(),
            scopes,
            names,
        })? {
            Reply::CredHmacs { scopes } => Ok(scopes),
            _ => unexpected(),
        }
    }

    /// Account Credentials: `cred_open`, a value under its scope grant.
    fn cred_open(
        &self,
        grant: &GrantWire,
        row: &SignedWire,
        value: &str,
    ) -> Result<Zeroizing<String>> {
        match self.call(Request::CredOpen {
            grant: grant.clone(),
            row: row.clone(),
            value: value.into(),
        })? {
            Reply::CredValue { value_b64 } => decode_value(&value_b64),
            _ => unexpected(),
        }
    }

    /// Account Credentials: `cred_names`, display names under a scope
    /// grant, in the order of `rows`.
    fn cred_names(&self, grant: &GrantWire, rows: Vec<CredNameRow>) -> Result<Vec<String>> {
        match self.call(Request::CredNames {
            grant: grant.clone(),
            rows,
        })? {
            Reply::CredNames { names } => Ok(names),
            _ => unexpected(),
        }
    }

    /// The device key and device signing key (public halves).
    fn public_keys(&self) -> Result<([u8; 32], [u8; 32])> {
        match self.call(Request::PublicKeys)? {
            Reply::PublicKeys {
                device_pub,
                device_sign_pub,
            } => Ok((
                *decode32(&device_pub, "device key")?,
                *decode32(&device_sign_pub, "device signing key")?,
            )),
            _ => unexpected(),
        }
    }

    fn load_unlocked(
        &self,
        device_id: &str,
        keys: &DeviceKeys,
        storage_kid: &str,
        storage_key: &[u8; 32],
    ) -> Result<()> {
        let (device, device_sign, unlock_auth) = keys.secret_parts();
        let request = Request::LoadUnlocked {
            device_id: device_id.into(),
            device: Zeroizing::new(STANDARD.encode(&device[..])),
            device_sign: Zeroizing::new(STANDARD.encode(&device_sign[..])),
            unlock_auth: Zeroizing::new(STANDARD.encode(&unlock_auth[..])),
            storage_kid: storage_kid.into(),
            storage_key: Zeroizing::new(STANDARD.encode(storage_key)),
        };
        match self.call(request)? {
            Reply::Done => Ok(()),
            _ => unexpected(),
        }
    }

    /// Installs a granted `K` in the agent; returns its kid.
    fn install_grant(&self, astation_id: &str, grant: &GrantWire) -> Result<String> {
        match self.call(Request::InstallGrant {
            astation_id: astation_id.into(),
            grant: grant.clone(),
        })? {
            Reply::GrantInstalled { kid } => Ok(kid),
            _ => unexpected(),
        }
    }

    /// Runs field operations with `astation_id`'s `K`, results in order.
    fn crypt(&self, astation_id: &str, ops: Vec<CryptOp>) -> Result<Vec<CryptOut>> {
        let count = ops.len();
        match self.call(Request::Crypt {
            astation_id: astation_id.into(),
            ops,
        })? {
            Reply::Crypted { results } if results.len() == count => Ok(results),
            Reply::Crypted { .. } => {
                bail!("the cred agent answered a different number of operations")
            }
            _ => unexpected(),
        }
    }

    /// The current kid held for `astation_id`'s account.
    fn held_kid(&self, astation_id: &str) -> Result<Option<String>> {
        match self.call(Request::HeldKid {
            astation_id: astation_id.into(),
        })? {
            Reply::HeldKid { kid } => Ok(kid),
            _ => unexpected(),
        }
    }

    /// Unlock custody: a rotation's copies, to sign and put (custody.rs).
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the rotation driver (plan row 9) calls it")
    )]
    fn custody_begin(&self, created_at: u64, reason: custody::Reason) -> Result<custody::Copies> {
        match self.call(Request::CustodyBegin {
            created_at,
            reason,
            supersede: false,
        })? {
            Reply::CustodyCopies(copies) => Ok(copies),
            _ => unexpected(),
        }
    }

    /// Unlock custody: a rotation that abandons this generation's running
    /// one first (one that can't complete).
    fn custody_supersede(
        &self,
        created_at: u64,
        reason: custody::Reason,
    ) -> Result<custody::Copies> {
        match self.call(Request::CustodyBegin {
            created_at,
            reason,
            supersede: true,
        })? {
            Reply::CustodyCopies(copies) => Ok(copies),
            _ => unexpected(),
        }
    }

    /// Unlock custody: the running rotation's copy for `device_id`.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the rotation driver (plan row 9) calls it")
    )]
    fn custody_seal_for(&self, device_id: &str) -> Result<custody::Copies> {
        match self.call(Request::CustodySealFor {
            device_id: device_id.into(),
        })? {
            Reply::CustodyCopies(copies) => Ok(copies),
            _ => unexpected(),
        }
    }

    /// Unlock custody: a Station answer to the put of the running rotation's
    /// copy for `device_id` (`epoch`, `storage_kid`: the rotation's).
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the rotation driver (plan row 9) calls it")
    )]
    fn custody_answer(
        &self,
        device_id: &str,
        epoch: u64,
        storage_kid: &str,
        outcome: &str,
        stored: Option<&str>,
    ) -> Result<custody::Answered> {
        match self.call(Request::CustodyAnswer {
            device_id: device_id.into(),
            epoch,
            storage_kid: storage_kid.into(),
            outcome: outcome.into(),
            stored: stored.map(str::to_string),
        })? {
            Reply::CustodyAnswered(answered) => Ok(answered),
            _ => unexpected(),
        }
    }

    /// Unlock custody: the running rotation's promotion.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the rotation driver (plan row 9) calls it")
    )]
    fn custody_complete(&self, excused: Vec<String>) -> Result<custody::Completed> {
        match self.call(Request::CustodyComplete { excused })? {
            Reply::CustodyCompleted(completed) => Ok(completed),
            _ => unexpected(),
        }
    }

    /// Unlock custody's state.
    #[cfg_attr(
        not(test),
        allow(dead_code, reason = "the rotation driver (plan row 9) calls it")
    )]
    fn custody_status(&self) -> Result<custody::Status> {
        match self.call(Request::CustodyStatus)? {
            Reply::CustodyStatus(status) => Ok(*status),
            _ => unexpected(),
        }
    }

    /// Unlock custody: a request's challenge (custody_grant.rs), for a new
    /// unlock, or with `retry_kid` its one retry; and the kids every sealed
    /// file carries.
    fn custody_unlock_begin(
        &self,
        retry_kid: Option<&str>,
    ) -> Result<(UnlockChallenge, Vec<String>)> {
        match self.call(Request::CustodyUnlockBegin {
            retry_kid: retry_kid.map(str::to_string),
        })? {
            Reply::CustodyChallenge {
                e_pub,
                nonce,
                storage_kid,
                device_id,
                account,
                file_kids,
            } => Ok((
                UnlockChallenge {
                    e_pub: *decode32(&e_pub, "unlock key")?,
                    nonce: *decode32(&nonce, "unlock nonce")?,
                    storage_kid,
                    device_id,
                    account,
                },
                file_kids,
            )),
            _ => unexpected(),
        }
    }

    /// Unlock custody: a custodian's grant for `request` (the statement
    /// sent, base64); its refusals are coded (`cred_keys::Coded`).
    fn custody_unlock_finish(
        &self,
        request: &str,
        grant: &UnlockGrantWire,
    ) -> Result<custody_grant::Unlocked> {
        match self.call(Request::CustodyUnlockFinish {
            request: request.into(),
            grant: grant.clone(),
        })? {
            Reply::CustodyUnlocked(unlocked) => Ok(unlocked),
            _ => unexpected(),
        }
    }

    /// Unlock custody: the unlock `requests` (statements sent, base64)
    /// belong to ended otherwise; their `E`s go (custody_grant.rs).
    fn custody_unlock_end(&self, requests: &[String]) -> Result<()> {
        match self.call(Request::CustodyUnlockEnd {
            requests: requests.to_vec(),
        })? {
            Reply::Done => Ok(()),
            _ => unexpected(),
        }
    }

    /// Wipes the unlocked keys. (Not `lock`: `Mutex::lock` would shadow it.)
    fn lock_keys(&self) -> Result<()> {
        match self.call(Request::Lock { stop: false })? {
            Reply::Done => Ok(()),
            _ => unexpected(),
        }
    }

    /// `atem cred lock`: wipes the unlocked keys and asks the agent to exit.
    /// `Ok(true)` once it has stopped; `Ok(false)` when it is still there
    /// (an agent from an older atem only wipes). In process, wiping is all
    /// there is to it.
    fn lock_and_stop(&self) -> Result<bool> {
        match self.call(Request::Lock { stop: true })? {
            Reply::Done => Ok(true),
            _ => unexpected(),
        }
    }
}

/// A `cred_value` reply's value: its base64 decoded into a wiped buffer
/// sized for it, then taken as UTF-8 without a copy.
fn decode_value(value_b64: &str) -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(value_b64.len() / 4 * 3));
    STANDARD
        .decode_vec(value_b64, &mut bytes)
        .map_err(|_| anyhow!("the cred agent sent a value that isn't base64"))?;
    let text = String::from_utf8(std::mem::take(&mut *bytes))
        .map_err(|e| {
            // The buffer it gives back is wiped as it drops.
            drop(Zeroizing::new(e.into_bytes()));
            anyhow!("the cred agent sent a value that isn't UTF-8")
        })?;
    Ok(Zeroizing::new(text))
}

fn unexpected<T>() -> Result<T> {
    bail!("the cred agent sent an unexpected reply")
}

impl CredAgentApi for std::sync::Mutex<CredAgent> {
    fn call(&self, request: Request) -> Result<Reply> {
        self.lock()
            .map_err(|_| anyhow!("the cred agent's state is poisoned"))?
            .handle(request)
    }
}

/// A shared agent (`EncryptionContext` holds an `Arc<dyn CredAgentApi>`).
impl<T: CredAgentApi + ?Sized> CredAgentApi for std::sync::Arc<T> {
    fn call(&self, request: Request) -> Result<Reply> {
        (**self).call(request)
    }

    fn lock_and_stop(&self) -> Result<bool> {
        (**self).lock_and_stop()
    }
}

/// This user's agent, started on first use (lazily: nothing connects until
/// a request is made): the process-wide client, so every caller in a
/// process shares one connection and one build check per connection.
pub fn default_agent() -> std::sync::Arc<dyn CredAgentApi> {
    // Tests never reach the user's cred agent (src/test_profile.rs).
    #[cfg(test)]
    return crate::test_profile::agent();
    #[cfg(all(unix, not(test)))]
    {
        crate::memory::agent_socket::shared(
            crate::memory::agent_socket::CredAgentClient::autostart(),
        )
    }
    #[cfg(not(unix))]
    {
        std::sync::Arc::new(NoAgent)
    }
}

/// Runs agent work from async code on a blocking thread: the client's
/// socket I/O and autostart wait must not stall the runtime (or the TUI).
pub async fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> Result<T> + Send + 'static,
) -> Result<T> {
    // Tests: the injected profile and agent go along (src/test_profile.rs).
    #[cfg(test)]
    let work = {
        let carried = crate::test_profile::carry();
        move || {
            let _scope = carried.enter();
            work()
        }
    };
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| anyhow!("the cred agent call didn't finish: {error}"))?
}

/// What a passive look at the running cred agent found: `None` when none
/// runs, else its status and pid (from its lock), or why it didn't answer.
pub type AgentLook = Option<Result<(AgentStatus, Option<u32>), String>>;

/// Asks the running cred agent for its status within `timeout`: never
/// starts one and never writes (`atem status`, `atem --version`).
pub fn look(paths: &CredPaths, timeout: std::time::Duration) -> AgentLook {
    let client = crate::memory::agent_socket::CredAgentClient::for_paths(
        paths,
        std::env::var_os("XDG_RUNTIME_DIR"),
        None,
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        // Only a proven absence is "none running"; an agent that can't be
        // reached is reported as not answering.
        let found = match client.probe() {
            Ok(true) => Some(client.status().map_err(|e| format!("{e:#}"))),
            // Nothing answers: none runs, unless one holds the key files
            // (it may run unlocked; the status names it).
            Ok(false) => client
                .answers()
                .then(|| client.status().map_err(|e| format!("{e:#}"))),
            Err(error) => Some(Err(format!("{error:#}"))),
        };
        let _ = tx.send(found);
    });
    let found = match rx.recv_timeout(timeout) {
        Ok(found) => found?,
        Err(_) => Err("it didn't answer in time".to_string()),
    };
    let pid = (crate::daemon::lock_is_held(&paths.agent_lock) == Some(true))
        .then(|| crate::daemon::read_lock_pid(&paths.agent_lock))
        .flatten();
    Some(found.map(|status| (status, pid)))
}

/// The running agent's own `custody_status` (`atem status`'s `Custody:`
/// line when the runtime gives none), asked within `timeout` of an agent
/// that already runs (never started); `None` when none answers it.
pub fn look_custody(paths: &CredPaths, timeout: std::time::Duration) -> Option<custody::Status> {
    let client = crate::memory::agent_socket::CredAgentClient::for_paths(
        paths,
        std::env::var_os("XDG_RUNTIME_DIR"),
        None,
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let status = match client.probe() {
            Ok(true) => client.custody_status().ok(),
            _ => None,
        };
        let _ = tx.send(status);
    });
    rx.recv_timeout(timeout).ok().flatten()
}

/// The running agent, without starting one.
pub fn running_agent() -> Option<Box<dyn CredAgentApi>> {
    #[cfg(test)]
    {
        Some(Box::new(crate::test_profile::Injected(crate::test_profile::agent())))
    }
    #[cfg(not(test))]
    {
        #[cfg(unix)]
        {
            // The process-wide client that never starts an agent (it has no
            // launcher and runs no build check, like a new `existing()`).
            // `None` only when no agent is proven to run: one that can't be
            // reached is returned, so the caller's request says why (`atem
            // cred lock` must never report a running agent as none).
            let client = crate::memory::agent_socket::shared(
                crate::memory::agent_socket::CredAgentClient::existing(),
            );
            if client.answers() {
                return Some(Box::new(client));
            }
        }
        None
    }
}

#[cfg(not(unix))]
struct NoAgent;

#[cfg(not(unix))]
impl CredAgentApi for NoAgent {
    fn call(&self, _request: Request) -> Result<Reply> {
        bail!("the cred agent needs a Unix system")
    }
}

/// The error text of a result that must fail (works for any `T`, Debug or not).
#[cfg(test)]
pub(crate) fn error_of<T>(result: Result<T>) -> String {
    match result {
        Ok(_) => panic!("expected an error"),
        Err(error) => format!("{error:#}"),
    }
}

/// Whether `agent` holds `K` for `astation_id`'s account: it can seal.
#[cfg(test)]
pub(crate) fn holds_k(agent: &dyn CredAgentApi, astation_id: &str) -> bool {
    agent
        .crypt(astation_id, vec![CryptOp::seal("mem", "content", b"x")])
        .is_ok()
}

/// The one in-process agent over `paths` that tests share.
#[cfg(test)]
pub(crate) fn test_agent(paths: &CredPaths) -> std::sync::Mutex<CredAgent> {
    std::sync::Mutex::new(CredAgent::new(paths.clone()).unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::fake_astation::{ACCOUNT, ASTATION_ID, DEVICE_ID, pin, sealed_device};
    use crate::memory::grant::seal_k_grant;
    use crate::memory::statements::FakeAstation;
    use std::sync::Mutex;

    fn agent(paths: &CredPaths) -> Mutex<CredAgent> {
        test_agent(paths)
    }

    #[test]
    fn a_state_file_is_cached_only_once_both_its_times_have_settled() {
        use std::time::{Duration, UNIX_EPOCH};
        let key = |mtime: i64, ctime: i64| StateFileKey { dev: 1, ino: 2, size: 3, mtime: (mtime, 500), ctime: (ctime, 500) };
        let now = UNIX_EPOCH + Duration::new(1_000, 500);
        let window = Duration::from_secs(3);
        assert!(key(997, 997).settled(now, window));
        assert!(key(990, 996).settled(now, Duration::from_secs(4)));
        // Either time inside the window, or after now (a clock set back).
        assert!(!key(998, 990).settled(now, window));
        assert!(!key(990, 998).settled(now, window));
        assert!(!key(1_001, 990).settled(now, window));
        assert!(!key(990, 990).settled(UNIX_EPOCH - Duration::from_secs(1), window));
        // Nanoseconds count: 2.999999999 s is not 3 s.
        let almost = StateFileKey { mtime: (997, 501), ctime: (990, 0), ..key(0, 0) };
        assert!(!almost.settled(now, window));
        // Every field tells two versions apart.
        let base = key(990, 990);
        for other in [
            StateFileKey { dev: 9, ..base.clone() },
            StateFileKey { ino: 9, ..base.clone() },
            StateFileKey { size: 9, ..base.clone() },
            StateFileKey { mtime: (990, 501), ..base.clone() },
            StateFileKey { ctime: (990, 501), ..base.clone() },
        ] {
            assert_ne!(other, base);
        }
    }

    #[test]
    fn a_starting_agent_sweeps_temps_left_by_a_crashed_writer() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, _keys) = sealed_device(dir.path(), "0a1b2c3d");
        // Left by a writer that died between creating its temp and renaming it.
        let stale: Vec<_> = [
            &paths.device_keys_sealed,
            &paths.device_keys_next,
            &paths.unlock_auth_key,
            &paths.trust,
            &paths.agent_socket,
        ]
        .iter()
        .map(|path| {
            let name = path.file_name().unwrap().to_string_lossy();
            let temp = path.with_file_name(format!(".{name}.999999999.0.0badf00d.tmp"));
            std::fs::write(&temp, b"half a secret").unwrap();
            temp
        })
        .collect();
        let agent = agent(&paths);
        assert!(!agent.status().unwrap().unlocked);
        for temp in stale {
            assert!(!temp.exists(), "{} was left", temp.display());
        }
    }

    #[test]
    fn a_new_agent_is_locked() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        let status = agent.status().unwrap();
        assert!(!status.unlocked);
        assert_eq!(status.storage_kid.as_deref(), Some("0a1b2c3d"));
        assert!(error_of(agent.public_keys()).contains("locked"));
        let grant = seal_k_grant(
            &server.astation,
            ACCOUNT,
            DEVICE_ID,
            keys.device_pub(),
            "0123abcd",
            [42; 32],
        );
        assert!(error_of(agent.install_grant(ASTATION_ID, &grant)).contains("atem cred unlock"));
    }

    #[test]
    fn loaded_keys_install_grants_until_locked() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        agent
            .load_unlocked(
                DEVICE_ID,
                &keys,
                "0a1b2c3d",
                &server.storage_keys["0a1b2c3d"],
            )
            .unwrap();
        let status = agent.status().unwrap();
        assert!(status.unlocked && !status.custodian_held);
        assert_eq!(
            agent.public_keys().unwrap(),
            (keys.device_pub(), keys.device_sign_pub())
        );
        crate::memory::fake_astation::set_state(
            &paths,
            &server.astation,
            crate::memory::crypto::EncryptionMode::On,
            Some("0123abcd"),
            2,
        );
        let grant = seal_k_grant(
            &server.astation,
            ACCOUNT,
            DEVICE_ID,
            keys.device_pub(),
            "0123abcd",
            [42; 32],
        );
        assert_eq!(
            agent.install_grant(ASTATION_ID, &grant).unwrap(),
            "0123abcd"
        );
        assert!(holds_k(&agent, ASTATION_ID));
        agent.lock_keys().unwrap();
        assert!(!agent.status().unwrap().unlocked);
        assert!(error_of(agent.install_grant(ASTATION_ID, &grant)).contains("locked"));
    }

    #[test]
    fn loading_keys_is_refused_while_the_agent_already_holds_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        agent
            .load_unlocked(DEVICE_ID, &keys, "1a2b3c4d", &[9; 32])
            .unwrap();
        // A second pairing run with other fresh keys must not replace them.
        let other = DeviceKeys::generate();
        let error = error_of(agent.load_unlocked(DEVICE_ID, &other, "2a3b4c5d", &[8; 32]));
        assert!(error.contains("atem cred lock"), "{error}");
        assert_eq!(
            agent.public_keys().unwrap(),
            (keys.device_pub(), keys.device_sign_pub())
        );
        assert_eq!(
            agent.status().unwrap().storage_kid.as_deref(),
            Some("1a2b3c4d")
        );
    }

    #[test]
    fn lock_is_always_allowed_even_before_the_first_custody_rotation() {
        // A fresh pairing keeps its plain device_keys file until its first
        // custody rotation, so locking never loses the only copy.
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let keys = DeviceKeys::generate();
        pin(&paths, &FakeAstation::new(), &keys, true);
        let storage_key = new_storage_key();
        SealedDeviceKeys::seal(&keys, DEVICE_ID, "0a1b2c3d", &storage_key)
            .unwrap()
            .save_to(&paths.device_keys_sealed)
            .unwrap();
        let agent = agent(&paths);
        agent
            .load_unlocked(DEVICE_ID, &keys, "0a1b2c3d", &storage_key)
            .unwrap();
        assert!(!agent.status().unwrap().custodian_held);
        agent.lock_keys().unwrap();
        assert!(!agent.status().unwrap().unlocked);
    }

    #[test]
    fn a_grant_from_an_unverified_astation_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        agent
            .load_unlocked(DEVICE_ID, &keys, "0a1b2c3d", &[9; 32])
            .unwrap();
        let grant = seal_k_grant(
            &server.astation,
            ACCOUNT,
            DEVICE_ID,
            keys.device_pub(),
            "0123abcd",
            [42; 32],
        );
        assert!(error_of(agent.install_grant("astation-2", &grant)).contains("isn't verified"));
    }

    #[test]
    fn a_plain_step_one_file_is_sealed_when_the_agent_starts() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let keys = DeviceKeys::generate();
        keys.save_to(&paths.device_keys).unwrap();
        pin(&paths, &FakeAstation::new(), &keys, false);
        let agent = agent(&paths);
        let status = agent.status().unwrap();
        assert!(
            status.unlocked && !status.custodian_held,
            "migrated keys wait for their first custody rotation"
        );
        assert!(
            paths.device_keys.exists(),
            "the plain file stays until the first custody rotation"
        );
        let sealed = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap();
        assert_eq!(sealed.device_id, DEVICE_ID);
        assert_eq!(Some(sealed.storage_kid), status.storage_kid);
        assert_eq!(
            UnlockAuthKey::load_from(&paths.unlock_auth_key)
                .unwrap()
                .unwrap()
                .public(),
            keys.unlock_auth_pub()
        );
        assert_eq!(
            TrustStore::load_from(&paths.trust).unwrap().home(),
            Some(ASTATION_ID)
        );
        assert_eq!(
            agent.public_keys().unwrap(),
            (keys.device_pub(), keys.device_sign_pub())
        );
    }

    #[test]
    fn migration_re_seals_over_a_stale_sealed_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        let keys = DeviceKeys::generate();
        keys.save_to(&paths.device_keys).unwrap();
        pin(&paths, &FakeAstation::new(), &keys, false);
        // A crashed earlier migration left a sealed file under another key.
        SealedDeviceKeys::seal(&keys, DEVICE_ID, "deadbeef", &new_storage_key())
            .unwrap()
            .save_to(&paths.device_keys_sealed)
            .unwrap();
        let agent = agent(&paths);
        let status = agent.status().unwrap();
        assert!(status.unlocked);
        assert!(paths.device_keys.exists());
        let sealed = SealedDeviceKeys::load_from(&paths.device_keys_sealed)
            .unwrap()
            .unwrap();
        assert_ne!(sealed.storage_kid, "deadbeef");
        assert_eq!(Some(sealed.storage_kid.clone()), status.storage_kid);
        // The new file opens with the key the agent holds.
        let held = match agent.lock().unwrap().unlocked.as_ref() {
            Some(unlocked) => *unlocked.storage_key,
            None => panic!("expected unlocked"),
        };
        let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)
            .unwrap()
            .unwrap();
        let opened = sealed.open(&held, unlock_auth).unwrap();
        assert_eq!(opened.device_pub(), keys.device_pub());
    }

    #[test]
    fn migration_refuses_keys_that_are_not_the_pinned_ones() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        DeviceKeys::generate().save_to(&paths.device_keys).unwrap();
        pin(&paths, &FakeAstation::new(), &DeviceKeys::generate(), true);
        // The error doesn't stop the agent: it starts locked and says how to start over.
        let message = error_of(CredAgent::new(paths.clone()).unwrap().migrate_plain_keys());
        assert!(message.contains("pinned"), "{message}");
        assert!(message.contains("atem pair"), "{message}");
        let agent = agent(&paths);
        assert!(!agent.status().unwrap().unlocked);
        assert!(paths.device_keys.exists() && !paths.device_keys_sealed.exists());
    }

    #[test]
    fn an_unreadable_plain_file_leaves_the_agent_locked() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        crate::paths::write_test_file(&paths.device_keys, b"not json");
        let agent = agent(&paths);
        assert!(!agent.status().unwrap().unlocked);
        assert!(paths.device_keys.exists());
    }

    #[test]
    fn an_unverified_plain_file_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let paths = CredPaths::in_dir(dir.path());
        DeviceKeys::generate().save_to(&paths.device_keys).unwrap();
        let agent = agent(&paths);
        assert!(!agent.status().unwrap().unlocked);
        assert!(paths.device_keys.exists());
    }

    #[test]
    fn a_wrong_protocol_helper_input_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        let message = error_of(agent.load_unlocked(DEVICE_ID, &keys, "NOTAKID!", &[9; 32]));
        assert!(message.contains("8 lowercase hex"), "{message}");
        assert!(!agent.status().unwrap().unlocked);
    }

    use crate::memory::fake_astation::{FakeKeyServer, unlock_with};
    use crate::memory::statements::SignedWire;

    /// A custody unlock's request as the runtime builds it (the agent's
    /// challenge, signed by the unlock-auth key).
    fn ask(agent: &Mutex<CredAgent>, paths: &CredPaths) -> SignedWire {
        let (challenge, _) = agent.custody_unlock_begin(None).unwrap();
        let unlock_auth = UnlockAuthKey::load_from(&paths.unlock_auth_key)
            .unwrap()
            .unwrap();
        build_unlock_request(&challenge, "boot-1", 1_760_000_000, &unlock_auth)
    }

    /// The grant the custodian releases for `request`.
    fn grant(server: &FakeKeyServer, request: &SignedWire) -> UnlockGrantWire {
        server.grant_unlock(request).unwrap()
    }

    /// Unlock custody's unlock opens the sealed keys with a custodian's
    /// grant, held by a custodian from then on (`custodian_held`).
    #[test]
    fn a_custodians_grant_unlocks_the_sealed_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        assert_eq!(unlock_with(&agent, &server, &paths).unwrap(), "0a1b2c3d");
        let status = agent.status().unwrap();
        assert!(status.unlocked && status.custodian_held, "{status:?}");
        assert_eq!(
            agent.public_keys().unwrap(),
            (keys.device_pub(), keys.device_sign_pub())
        );
    }

    /// `custody_unlock_end` (the custody plan's row 13; row 11's review,
    /// I1): the run's `E`s go, so a grant for one of its requests after
    /// the end finds no unlock in flight and the keys stay locked; a
    /// request not in flight (said again, or another) is no error.
    #[test]
    fn an_unlock_ended_otherwise_drops_its_single_use_keys() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, server, _) = sealed_device(dir.path(), "0a1b2c3d");
        let agent = agent(&paths);
        let request = ask(&agent, &paths);
        assert_eq!(agent.lock().unwrap().custody_unlocks(), 1);
        agent
            .custody_unlock_end(std::slice::from_ref(&request.statement))
            .unwrap();
        assert_eq!(agent.lock().unwrap().custody_unlocks(), 0);
        let error = agent
            .custody_unlock_finish(&request.statement, &grant(&server, &request))
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<Coded>().map(|c| c.code.as_str()),
            Some(custody_grant::NO_UNLOCK),
            "{error:#}"
        );
        assert!(!agent.status().unwrap().unlocked);
        agent
            .custody_unlock_end(&[request.statement.clone(), "not base64".into()])
            .unwrap();
        // Another unlock's request stays in flight while one it isn't ends.
        let first = ask(&agent, &paths);
        let other = SignedWire {
            statement: STANDARD.encode(b"another request"),
            signature: first.signature.clone(),
        };
        agent.custody_unlock_end(&[other.statement]).unwrap();
        assert_eq!(agent.lock().unwrap().custody_unlocks(), 1);
        agent
            .custody_unlock_finish(&first.statement, &grant(&server, &first))
            .unwrap();
        assert!(agent.status().unwrap().unlocked);
    }

    /// A host paired before custody (the custody plan's row 13: keys and a
    /// verified Astation's pins, no custody state): the agent writes no
    /// copy and asks no unlock for it (`before_custody`, with the text that
    /// says to pair again), and its status says so; while unlocked (a plain
    /// file's keys) it keeps working.
    #[test]
    fn a_host_paired_before_custody_is_refused_custody_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        let (paths, _server, keys) = sealed_device(dir.path(), "0a1b2c3d");
        // As a pairing before the cutover left it: no custody state.
        TrustStore::update(&paths.trust, |trust| {
            trust.clear_custody_for_test();
            Ok(())
        })
        .unwrap();
        assert!(custody::paired_before_custody(&paths));
        let agent = agent(&paths);
        let code = |error: anyhow::Error| {
            error
                .downcast_ref::<Coded>()
                .map(|c| (c.code.clone(), c.text.clone()))
        };
        let refused = code(agent.custody_unlock_begin(None).unwrap_err()).unwrap();
        assert_eq!(
            refused,
            (
                custody::BEFORE_CUSTODY.into(),
                custody::BEFORE_CUSTODY_TEXT.into()
            )
        );
        let status = agent.custody_status().unwrap();
        assert!(status.before_custody && status.pending, "{status:?}");
        // Unlocked from a plain file (it keeps working): no rotation.
        agent
            .load_unlocked(DEVICE_ID, &keys, "0a1b2c3d", &[9; 32])
            .unwrap();
        let refused = code(agent.custody_begin(1, custody::Reason::Unlock).unwrap_err()).unwrap();
        assert_eq!(refused.0, custody::BEFORE_CUSTODY);
        assert!(agent.public_keys().is_ok());
        // A pairing since the cutover starts the custody state: no longer.
        TrustStore::update(&paths.trust, |trust| {
            custody::start_state(trust);
            Ok(())
        })
        .unwrap();
        assert!(!custody::paired_before_custody(&paths));
        assert!(!agent.custody_status().unwrap().before_custody);
    }

    /// Every request but `status` and `custody_status` that v1's unlock and
    /// escrow had is gone (the custody plan's row 13): an agent reads one as
    /// a request it doesn't know.
    #[test]
    fn v1s_unlock_and_escrow_requests_are_gone() {
        for op in [
            "begin_unlock",
            "finish_unlock",
            "begin_rotation",
            "pending_rotation",
            "confirm_rotation",
            "abandon_pending",
            "check_grant",
        ] {
            let line = format!(r#"{{"op":"{op}","v":2,"astation_id":"a"}}"#);
            assert!(serde_json::from_str::<Request>(&line).is_err(), "{op}");
        }
    }
}
