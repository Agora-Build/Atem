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
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroizing;

use atem_client::account_key::{
    GrantStep, HostKeyIdentity, Installed, KGrantWire, KeyBook, KeyMode, KeyStatus,
    MigrationReport, Outcome, SignedStatement, listed_kids,
};
use atem_client::membership::{Head, Membership};
use atem_client::session::keys::ItemResult;

use crate::memory::account_keys::{AccountKeys, MISSING_KEY};
use crate::memory::cred_keys::{
    CREDS_VERSION, Coded, CredHmacs, CredKeyring, CredRow, CredScope, Holder, LIST_UNAVAILABLE,
    Opened, OpenedContent,
};
use crate::memory::custody;
use crate::memory::custody_grant;
use crate::memory::device_keys::{DeviceKeys, UnlockAuthKey, decode32};
use crate::memory::grant::GrantWire;
use crate::memory::row_ops::{CryptOp, CryptOut};
use crate::memory::statements::{SignedWire, UnlockRequest};
use crate::memory::storage_key::{
    SealedDeviceKeys, StorageKey, UnlockGrantWire, new_storage_key, new_storage_kid,
};
use crate::memory::trust::TrustStore;
use crate::paths::CredPaths;
use crate::token::TokenSpec;

/// Every request carries `"v": PROTOCOL_VERSION`; the agent answers any
/// other version with an error, so an old agent and a newer CLI fail clearly.
/// v2 (build step 2b): `K` stays in the agent (`Crypt`; K rotation v2's
/// `KeyStatus`, `KeyReconcile`, `KeyPut` and `MigrationReport` came with no
/// bump, as unlock custody's ops did).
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
    /// K rotation v2 (e2e-encryption.md "K rotation v2 (#234)"): a
    /// manager's `atem-account-state-v2` and `atem-grant-v2`s (`key_put`'s
    /// items, each as its wire JSON), judged at the committed device list
    /// this agent reads itself, in that order (the state first, Atem's
    /// reading R-11); a pending one kept in the key book (cred/state.json),
    /// a granted `K` stored in the sealed file before the answer (it is never
    /// handed back). Served while locked: grants then wait, `locked`.
    KeyPut {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        state: Option<serde_json::Value>,
        #[serde(default)]
        grants: Vec<serde_json::Value>,
    },
    /// What counts on this host at its committed head ([`KeyReport`]).
    /// Served while locked.
    KeyStatus,
    /// [`Request::KeyStatus`] after judging the pending items again at the
    /// committed head and dropping the keys the newest `k_backup` retired
    /// (the runtime asks it when the head moved and after an unlock; any
    /// request does it when it finds the head moved). Served while locked.
    KeyReconcile,
    /// Rows sealed and opened with the account's `K` (row_ops.rs), in order,
    /// under what counts at the committed head (`KeyStatus`). It and its
    /// reply travel as a frame, never as JSON.
    #[serde(skip)]
    Crypt {
        astation_id: String,
        ops: Vec<CryptOp>,
    },
    /// Project `project_id`'s repos document (designs/projects.md §3), opened
    /// from its sealed `e1.` text with the account's `K` under what counts
    /// at the committed head (`KeyStatus::may_open`): its plaintext, which
    /// the caller accepts or refuses. No reply carries `K`.
    ProjectRepos {
        project_id: String,
        text: String,
    },
    /// This host's migration report under the counting `enabling` state of
    /// `kid` (it replaces `atem-migration-complete-v1`), saying the pass
    /// left `remaining` rows (of repos the host can't name): its
    /// proof of `K`, kept in the key book and served in
    /// `key_info.migration`.
    MigrationReport {
        kid: String,
        remaining: u64,
    },
    /// Account Credentials (e2e-encryption.md "Reading" step 3; #236
    /// question 6): `scope_hmac` of each scope and, in each, `name_hmac` of
    /// each name, under the index grant `grant` (verified here for this
    /// device against the committed device list, opened with the device
    /// key; cred_keys.rs). No reply carries a key. It and the row ops name
    /// the session the caller runs in: while the keys are open for some
    /// sessions only, any other caller is refused `cred_locked`.
    CredHmacs {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
        grant: GrantWire,
        scopes: Vec<CredScope>,
        #[serde(default)]
        names: Vec<String>,
    },
    /// "Reading" step 7: what a row gives its reader, by its kind
    /// (`Opened`); only the asking command gets it, on this same-user
    /// socket.
    CredOpen(CredRow),
    /// An Agora token signed with the certificate of the row's connection
    /// (designs/credentials.md "Connections on the host"): the token and
    /// the App ID, never the certificate.
    CredToken {
        credential: CredRow,
        token: TokenSpec,
    },
    /// What a start request carries in place of the row's reference
    /// (`CredKeyring::key`): for Atem's own code, printed by no command.
    CredKey(CredRow),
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
        /// The session the unlock is for; none for the whole host.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session: Option<String>,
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
    /// Session `session` ended: the agent stops serving it. With no other
    /// one left that it was open for, it wipes the keys.
    SessionEnded {
        session: String,
    },
    /// Drops every credential key it opened (this host left a project):
    /// each opens again from the grant a read brings.
    CredForget,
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
    Status {
        /// The agent holds the keys.
        unlocked: bool,
        /// For whom, while it does; absent from an agent older than it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        open: Option<Opening>,
        storage_kid: Option<String>,
        custodian_held: bool,
        /// The agent's `build_id`.
        build: String,
        /// The binary frames the agent reads on this connection
        /// (agent_frame.rs); set by the socket server, absent from an agent
        /// older than them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frames: Option<u32>,
        /// The account Credentials ops the agent serves (`CREDS_VERSION`);
        /// absent from an agent older than
        /// them (#236 question 6).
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
    /// `key_put`'s items' results (each an `ItemResult`'s JSON) and what
    /// counts after them.
    KeyPut(Box<KeyPutWire>),
    /// `key_status` and `key_reconcile`.
    KeyStatus(Box<KeyReportWire>),
    #[serde(skip)]
    Crypted {
        results: Vec<CryptOut>,
    },
    /// A `MigrationReport`'s JSON.
    MigrationReport {
        report: serde_json::Value,
    },
    CredHmacs {
        scopes: Vec<CredHmacs>,
    },
    /// A named value's value, base64 (RFC 4648 standard): a JSON string
    /// with no escapes, read straight from the line into a wiped buffer
    /// (agent_socket.rs), never through serde's scratch copy of an escaped
    /// string (a PEM key's newlines, a JSON file's quotes).
    CredValue {
        value_b64: Zeroizing<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sessions: Vec<String>,
    },
    /// A connection's public fields. Its secret never leaves the agent.
    CredConnection {
        public: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sessions: Vec<String>,
    },
    /// The list of names, as its sealed JSON.
    CredNames {
        list: String,
    },
    /// A token an Agora connection signed, and its App ID.
    CredToken {
        token: String,
        app_id: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sessions: Vec<String>,
    },
    /// An opened repos document's bytes, base64.
    ProjectRepos {
        document: String,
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

/// For whom the agent's keys are open, since when and by whose grant
/// (designs/credentials.md "Lock states").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Opening {
    /// When they were opened, ms on the host's clock.
    pub since: u64,
    /// The custodian whose grant opened them; none for the keys a pairing
    /// handed over.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    /// The sessions served; none: every caller.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sessions: Option<BTreeSet<String>>,
}

impl Opening {
    /// Open now for every caller, with no grant.
    fn everyone() -> Opening {
        Opening {
            since: wall_ms(),
            by: None,
            sessions: None,
        }
    }

    /// Whether a caller in `session` (`None`: outside any) is served.
    pub fn serves(&self, session: Option<&str>) -> bool {
        match &self.sessions {
            None => true,
            Some(served) => session.is_some_and(|id| served.contains(id)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStatus {
    /// The agent holds the keys, for everyone or for some sessions (`open`).
    pub unlocked: bool,
    /// For whom they are open; `None` while locked.
    pub open: Option<Opening>,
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
    /// It serves account Credentials' ops (`CREDS_VERSION`).
    pub creds: bool,
    /// It serves unlock custody's ops (`"custody": 1`).
    pub custody: bool,
}

impl AgentStatus {
    /// Whether a credential op of a caller in `session` is served.
    pub fn serves(&self, session: Option<&str>) -> bool {
        self.open.as_ref().is_some_and(|open| open.serves(session))
    }
}

/// What counts on this host (K rotation v2) on the agent's socket: its
/// [`KeyStatus`] at the committed head, the migration report its key book
/// serves (`key_info.migration`), and this host's identity a grant names
/// (its `device_id`, its pinned `device_pub`, base64).
#[derive(Serialize, Deserialize)]
pub struct KeyReportWire {
    pub status: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_by_on: Vec<String>,
    pub device_id: String,
    pub device_pub: String,
}

/// `key_put`'s answer on the agent's socket: each item's `ItemResult`, the
/// grants in the request's order, and what counts after them.
#[derive(Serialize, Deserialize)]
pub struct KeyPutWire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<serde_json::Value>,
    pub grants: Vec<serde_json::Value>,
    pub report: KeyReportWire,
}

/// What counts on this host (K rotation v2), as read from the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyReport {
    pub status: KeyStatus,
    /// The migration report the key book serves (only while it answers the
    /// counting `enabling` state).
    pub migration: Option<MigrationReport>,
    /// The listed kids an applied `on` retired, as the key book holds them:
    /// `status.retired` without what it retires failing closed (the floor
    /// not reading or rebuilt after damage, no state counting). A pull drops
    /// a row under one of these unread; under any other kid that doesn't
    /// open it stops, as before (`crypto::Reading`).
    pub retired_by_on: Vec<String>,
    /// This host's `atem_device_id` and pinned X25519 device key: what a
    /// grant names.
    pub device_id: String,
    pub device_pub: [u8; 32],
}

impl KeyReport {
    pub(crate) fn to_wire(&self) -> KeyReportWire {
        KeyReportWire {
            status: self.status.to_json(),
            migration: self.migration.as_ref().map(MigrationReport::to_json),
            retired_by_on: self.retired_by_on.clone(),
            device_id: self.device_id.clone(),
            device_pub: STANDARD.encode(self.device_pub),
        }
    }

    fn from_wire(wire: &KeyReportWire) -> Result<KeyReport> {
        let unreadable = || anyhow!("the cred agent sent a key status that doesn't read");
        let status = KeyStatus::from_json(&wire.status).ok_or_else(unreadable)?;
        if !wire
            .retired_by_on
            .iter()
            .all(|kid| status.retired.contains(kid))
        {
            return Err(unreadable());
        }
        Ok(KeyReport {
            retired_by_on: wire.retired_by_on.clone(),
            status,
            migration: wire
                .migration
                .as_ref()
                .map(|m| MigrationReport::from_json(m).ok_or_else(unreadable))
                .transpose()?,
            device_id: wire.device_id.clone(),
            device_pub: *decode32(&wire.device_pub, "device key")?,
        })
    }
}

/// What a `key_put` did: each item's result (the grants in the order put)
/// and what counts after them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyPutDone {
    pub state: Option<ItemResult>,
    pub grants: Vec<ItemResult>,
    pub report: KeyReport,
}

/// The agent's refusal when its key book doesn't read (damaged): `K` stops,
/// nothing else (`atem status` says so).
pub const KEYS_UNREADABLE: &str = "keys_unreadable";

/// The agent's refusal of a migration report for a kid whose `enabling`
/// state doesn't count (another kid is current, `on` came, or none counts):
/// the pass ran under a state that is gone, and reports nothing.
pub const MIGRATION_STALE: &str = "migration_stale";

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
    /// For whom the keys are open.
    open: Opening,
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
/// `challenge`, signed by the unlock-auth key.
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
    /// Unlock custody's unlocks in flight: each request's `E`
    /// (custody_grant.rs), until a grant opens the file, its unlock ends
    /// otherwise (`custody_unlock_end`), a new one begins for the same
    /// session or the whole host, or a lock.
    custody_unlock: custody_grant::Unlocking,
    /// Unlock custody: an unlock since the last complete rotation (set at
    /// every grant that opened the keys, cleared at a completion and a lock; in memory, as a
    /// rotation can't outlive this process): the runtime's driver owes a
    /// rotation exactly while it is set (`custody_status.unlock_owed`).
    unlock_owed: bool,
    /// The last failure to reconcile the account keys and the key book with
    /// the committed list, so it is logged once, not at every call.
    last_prune_error: Option<String>,
    /// How often a reconcile failure was logged.
    #[cfg(test)]
    pub(crate) prune_failures_logged: usize,
    /// cred/state.json as last read, kept while the file is unchanged
    /// (`trust_view`). Dropped with the keys.
    trust_cache: Option<TrustCache>,
    /// The committed device list as last read (`list_view`), kept while its
    /// files are unchanged (membership.json, the freeze marker, the fault
    /// record and its mirror): `Membership::from_stored` verifies every
    /// entry, so only the first request after a commit pays it.
    list_cache: Option<ListCache>,
    /// cred/retired_kids.json as last read (`floor_view`), kept while the
    /// file is unchanged.
    floor_cache: Option<FloorCache>,
    /// The committed head, and whether the agent was locked, at the key
    /// book's last reconcile (`key_now`): a moved head or an unlock
    /// reconciles again.
    reconciled: Option<(Head, bool)>,
    /// How often the committed list was read and verified.
    #[cfg(test)]
    list_loads: usize,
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
pub(crate) struct StateFileKey {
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

/// A version of a file the agent reads: present (its `StateFileKey`) or
/// absent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileVersion {
    Absent,
    Present(StateFileKey),
}

impl FileVersion {
    /// The version of `path` now; `None` (read it again, keep nothing) when
    /// its metadata can't be read or it changed within `window` of now.
    pub(crate) fn of(path: &std::path::Path, window: std::time::Duration) -> Option<Self> {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(Self::Absent),
            Err(_) => None,
            Ok(_) => StateFileKey::of(path, window).map(Self::Present),
        }
    }
}

/// cred/state.json parsed, with K rotation v2's key book read from it
/// (`None`: none stored yet; its error, if the stored one doesn't read).
struct TrustView {
    trust: TrustStore,
    book: std::result::Result<Option<std::sync::Arc<KeyBook>>, String>,
}

/// A `TrustView` and the file version it was read from.
struct TrustCache {
    key: StateFileKey,
    view: std::sync::Arc<TrustView>,
}

/// The committed device list at its last committed head whatever its state
/// (`membership::committed_head`, as unlock custody reads it), or why there
/// is none (no list pinned, a damaged one).
type ListView = std::result::Result<Membership, String>;

/// A `ListView`, the versions of the files it was read from (`None`: one
/// of them had changed within the racy window), and their contents' digest
/// (`files_digest`), which keeps the verified view across the racy window
/// while the bytes are the same.
struct ListCache {
    key: Option<Vec<FileVersion>>,
    digest: [u8; 32],
    view: std::sync::Arc<ListView>,
}

/// SHA-256 over `paths`' contents in order, each as its kind (absent, a
/// symlink, a file) and its length-prefixed bytes; `None` when one can't
/// be read. What tells the committed list's files apart while their
/// versions can't (`RACY_WINDOW`): a commit rewrites membership.json with a
/// new head, so its bytes change.
fn files_digest(paths: &[std::path::PathBuf]) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    for path in paths {
        match std::fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => hash.update([0]),
            Err(_) => return None,
            Ok(meta) if meta.file_type().is_symlink() => hash.update([1]),
            Ok(_) => {
                let bytes = std::fs::read(path).ok()?;
                hash.update([2]);
                hash.update((bytes.len() as u64).to_be_bytes());
                hash.update(&bytes);
            }
        }
    }
    Some(hash.finalize().into())
}

/// cred/retired_kids.json read (`memory::retired_kids`), or why it doesn't.
type FloorView = std::result::Result<
    crate::memory::retired_kids::Retired,
    crate::memory::retired_kids::FloorError,
>;

/// A `FloorView` and the file version it was read from.
struct FloorCache {
    key: FileVersion,
    view: std::sync::Arc<FloorView>,
}

/// What counts now (K rotation v2): cred/state.json, the committed list,
/// this host's identity in it (what a grant must name), its key book, and
/// the retired kids kept outside it.
struct KeyNow {
    trust: std::sync::Arc<TrustView>,
    list: std::sync::Arc<ListView>,
    host: HostKeyIdentity,
    book: std::sync::Arc<KeyBook>,
    floor: std::sync::Arc<FloorView>,
}

impl KeyNow {
    fn list(&self) -> &Membership {
        self.list
            .as_ref()
            .as_ref()
            .expect("key_now checked the list reads")
    }

    /// The kids retired for good (A-M1): the book's and the floor's, the
    /// floor's only while it reads (one that doesn't is rebuilt failing
    /// closed by `key_now`; `status_of` treats it so meanwhile).
    fn retired(&self) -> std::collections::BTreeSet<String> {
        let mut retired = self.book.retired().clone();
        if let Ok(floor) = self.floor.as_ref()
            && let Some(kept) = floor.get(self.list().account_id())
        {
            retired.extend(kept.iter().cloned());
        }
        retired
    }
}

/// This host in the committed list's account: the verified entry of that
/// account (the home's first), its `device_id` and pinned device key.
fn host_identity(trust: &TrustStore, list: &Membership) -> Result<HostKeyIdentity> {
    let mine =
        |entry: &&crate::memory::trust::AstationTrust| entry.data_account == list.account_id();
    let entry = trust
        .home()
        .and_then(|home| trust.verified(home))
        .filter(mine)
        .or_else(|| trust.verified_entries().find(mine))
        .ok_or_else(|| {
            custody_coded(
                custody::NOT_VERIFIED,
                format!(
                    "this device isn't verified in the device list's account {}",
                    list.account_id()
                ),
            )
        })?;
    Ok(HostKeyIdentity {
        account_id: list.account_id().to_owned(),
        device_id: entry.device_id.clone(),
        device_pub: *decode32(&entry.device_pub, "pinned device key")?,
    })
}

fn custody_coded(code: &str, text: String) -> anyhow::Error {
    crate::memory::cred_keys::Coded::error(code, text)
}

/// The host's wall clock, ms (pending items' 24 h).
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// A pending item's name in the agent's log: its statement hash's first 16
/// hex.
fn item_name(id: &atem_client::encoding::Hash32) -> String {
    id.to_hex()[..16].to_string()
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
            &paths.cred_names,
            &paths.cred_defaults,
            &paths.host_lock,
            &paths.device_keys,
            &paths.device_keys_sealed,
            &paths.device_keys_next,
            &paths.device_keys_prev,
            &paths.unlock_auth_key,
            &paths.agent_socket,
            &paths.repo_names,
            &paths.retired_kids,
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
            list_cache: None,
            floor_cache: None,
            reconciled: None,
            #[cfg(test)]
            list_loads: 0,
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
                eprintln!(
                    "cred agent: an unlock's swap of device_keys.sealed and .prev was cut short: finished"
                )
            }
            Ok(custody_grant::Recovered::Undone) => {
                eprintln!(
                    "cred agent: an unlock's swap of device_keys.sealed and .prev was cut short: undone"
                )
            }
            // Logged where it was set aside.
            Ok(custody_grant::Recovered::Kept(_)) => {}
            Err(error) => {
                eprintln!("cred agent: an unlock's swap couldn't be recovered: {error:#}")
            }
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
        } else if custody_grant::held_by_hand(&agent.paths) {
            // Locked by hand before the first custody rotation: no custodian
            // holds a key that opens the sealed file, so the plain one is all
            // there is, and only a new pairing ends the lock.
            eprintln!("cred agent: this host is locked by hand; device_keys left as it is");
        } else if let Err(error) = agent.migrate_plain_keys() {
            eprintln!("cred agent: {error:#}");
            agent.wipe();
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

    /// cred/state.json parsed (with its key book), from the cache while the
    /// file is the version it was read from (`StateFileKey`) and had settled
    /// then (`RACY_WINDOW`). A metadata error reads it again; a read that
    /// fails leaves nothing cached. Read by the key requests and `Crypt`;
    /// requests that sign over the trust state or change it read the file
    /// themselves.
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
        let book = match trust.keys() {
            None => Ok(None),
            Some(value) => KeyBook::from_json(value)
                .map(|book| Some(std::sync::Arc::new(book)))
                .ok_or_else(|| {
                    "the key book in cred/state.json doesn't read; K stops (re-pair this host: atem unpair, then atem pair)".to_string()
                }),
        };
        let view = std::sync::Arc::new(TrustView { trust, book });
        if let Some(key) = key {
            self.trust_cache = Some(TrustCache {
                key,
                view: view.clone(),
            });
        }
        Ok(view)
    }

    /// The committed device list (`membership::committed_head`), from the
    /// cache while its files (membership.json, the freeze marker, the fault
    /// record and its mirror) are the versions it was read from and had
    /// settled then (`RACY_WINDOW`), or, while they haven't settled (a
    /// commit's first seconds), while their bytes are the ones it was read
    /// from (`files_digest`, taken before and after the read; a read the
    /// files changed under keeps nothing): a commit rewrites membership.json,
    /// so a moved head is never served from the cache, and the requests
    /// right after it don't each verify the list again.
    fn list_view(&mut self) -> std::sync::Arc<ListView> {
        let pairing = crate::memory::custody::pairing_of(&self.paths);
        let window = self.racy_window();
        let paths = [
            pairing.membership.clone(),
            pairing.freeze.clone(),
            pairing.fault.clone(),
            crate::session_protocol::membership::journal_of(&pairing).join("membership_fault"),
        ];
        let key: Option<Vec<FileVersion>> = paths
            .iter()
            .map(|path| FileVersion::of(path, window))
            .collect();
        if let (Some(key), Some(cache)) = (&key, &self.list_cache)
            && cache.key.as_ref() == Some(key)
        {
            return cache.view.clone();
        }
        let before = files_digest(&paths);
        if let (Some(digest), Some(cache)) = (&before, &mut self.list_cache)
            && cache.digest == *digest
        {
            cache.key = key;
            return cache.view.clone();
        }
        self.list_cache = None;
        #[cfg(test)]
        {
            self.list_loads += 1;
        }
        let view = std::sync::Arc::new(
            crate::session_protocol::membership::committed_head(&pairing)
                .map(|(list, _)| list)
                .map_err(|refused| refused.text),
        );
        if let Some(digest) = before
            && files_digest(&paths) == Some(digest)
        {
            self.list_cache = Some(ListCache {
                key,
                digest,
                view: view.clone(),
            });
        }
        view
    }

    /// Forgets the cached files (as a lock does), so the next request reads
    /// and verifies them again: `perf_1c`'s cold `KeyStatus`.
    #[cfg(test)]
    pub(crate) fn drop_file_caches(&mut self) {
        self.trust_cache = None;
        self.list_cache = None;
        self.floor_cache = None;
    }

    /// cred/retired_kids.json (`memory::retired_kids::load`), from the
    /// cache while the file is the version it was read from and had settled
    /// then (`RACY_WINDOW`).
    fn floor_view(&mut self) -> std::sync::Arc<FloorView> {
        let path = self.paths.retired_kids.clone();
        let key = FileVersion::of(&path, self.racy_window());
        if let (Some(key), Some(cache)) = (&key, &self.floor_cache)
            && cache.key == *key
        {
            return cache.view.clone();
        }
        self.floor_cache = None;
        let view = std::sync::Arc::new(crate::memory::retired_kids::load(&path));
        if let Some(key) = key {
            self.floor_cache = Some(FloorCache {
                key,
                view: view.clone(),
            });
        }
        view
    }

    /// The retired kids kept outside the book (A-M1), before a book is
    /// saved and whenever the book holds one the floor lacks: the floor
    /// raised to `book`'s (written first, so no book is saved whose retired
    /// kids a rollback of it could forget), a floor that doesn't read
    /// rebuilt failing closed (every listed kid but the current one), then
    /// the retired kids' `K` dropped from `accounts` (the unlocked agent's
    /// copy: true when any was, and the caller persists it). Never lowers
    /// anything.
    fn retire(
        &mut self,
        list: &Membership,
        book: &KeyBook,
        accounts: Option<&mut AccountKeys>,
    ) -> Result<bool> {
        let account = list.account_id();
        let floor = self.floor_view();
        let behind = match floor.as_ref() {
            Ok(kept) => {
                !book.retired().is_empty()
                    && kept
                        .get(account)
                        .is_none_or(|kept| !book.retired().is_subset(kept))
            }
            // Not read (an I/O error): the request fails and is tried
            // again, nothing written or wiped (review 1 of PR B, M1);
            // `status_of` fails closed meanwhile.
            Err(crate::memory::retired_kids::FloorError::Unread(why)) => bail!("{why}"),
            Err(crate::memory::retired_kids::FloorError::Damaged(_)) => true,
        };
        if behind {
            let listed = listed_kids(list).to_vec();
            let fail_closed = listed.iter().skip(1).cloned().collect();
            crate::memory::retired_kids::raise(
                &self.paths,
                account,
                book.retired(),
                &listed,
                &fail_closed,
            )?;
            self.floor_cache = None;
        }
        let Some(accounts) = accounts else {
            return Ok(false);
        };
        let mut retired = book.retired().clone();
        if let Ok(kept) = self.floor_view().as_ref()
            && let Some(kept) = kept.get(account)
        {
            retired.extend(kept.iter().cloned());
        }
        let gone: std::collections::BTreeSet<String> = accounts
            .held(account)
            .intersection(&retired)
            .cloned()
            .collect();
        if gone.is_empty() {
            return Ok(false);
        }
        accounts.forget(account, &gone);
        eprintln!(
            "cred agent: wiped the retired account key(s) {} (an applied `on` retired them for good)",
            gone.iter().cloned().collect::<Vec<_>>().join(", ")
        );
        Ok(true)
    }

    /// How often the committed list was read and verified so far.
    #[cfg(test)]
    pub(crate) fn list_loads(&self) -> usize {
        self.list_loads
    }

    /// What counts now (K rotation v2): the committed list (none:
    /// `list_unavailable`), this host's verified identity in its account
    /// (`not_verified`), the key book (one that doesn't read:
    /// `keys_unreadable`; another account's or none: an empty one). When the
    /// committed head moved, or the agent was unlocked or locked, since the
    /// last reconcile, the pending items are judged again and the keys the
    /// newest `k_backup` retired dropped first (`reconcile_keys`; a failure
    /// is logged once and tried again at the next request).
    fn key_now(&mut self) -> Result<KeyNow> {
        let trust = self.trust_view()?;
        let list = self.list_view();
        let committed = match list.as_ref() {
            Ok(committed) => committed,
            Err(text) => {
                return Err(custody_coded(
                    crate::memory::cred_keys::LIST_UNAVAILABLE,
                    text.clone(),
                ));
            }
        };
        let host = host_identity(&trust.trust, committed)?;
        let book = match &trust.book {
            Err(text) => return Err(custody_coded(KEYS_UNREADABLE, text.clone())),
            Ok(Some(book)) if book.account() == committed.account_id() => book.clone(),
            Ok(_) => std::sync::Arc::new(KeyBook::new(committed.account_id())),
        };
        let at = (committed.head(), self.unlocked.is_none());
        let floor = self.floor_view();
        let mut now = KeyNow {
            trust,
            list,
            host,
            book,
            floor,
        };
        if self.reconciled.as_ref() != Some(&at) {
            match self.reconcile_keys(&now) {
                Ok(book) => {
                    now.book = std::sync::Arc::new(book);
                    self.reconciled = Some(at);
                    self.last_prune_error = None;
                }
                Err(error) => self.log_reconcile_error(&error),
            }
        }
        // A-M1: the floor kept up with the book, and no retired kid's `K`
        // held, whatever brought it back (an unlock of an older file, a
        // floor or book written by another process). Cheap when nothing is
        // to do; a failure is logged and tried at the next request, and
        // `status_of` treats the floor's kids as retired meanwhile.
        if let Err(error) = self.retire_held(&now) {
            self.log_reconcile_error(&error);
        }
        now.floor = self.floor_view();
        Ok(now)
    }

    /// [`CredAgent::retire`] at `now`, the unlocked agent's keys persisted
    /// when a retired kid's `K` went.
    fn retire_held(&mut self, now: &KeyNow) -> Result<()> {
        let list = now.list();
        // Only copy the keys when one of them is to go (review 1 of PR B,
        // N3): the floor is still kept up with the book either way.
        let retired = now.retired();
        let wipes = self.unlocked.as_ref().is_some_and(|u| {
            // A damaged floor is rebuilt by `retire`, which may retire more.
            now.floor.is_err()
                || u.accounts
                    .held(list.account_id())
                    .iter()
                    .any(|kid| retired.contains(kid))
        });
        if !wipes {
            self.retire(list, &now.book, None)?;
            return Ok(());
        }
        let mut accounts = self.unlocked.as_ref().map(|u| u.accounts.clone());
        if self.retire(list, &now.book, accounts.as_mut())? {
            let accounts = accounts.expect("wiped while unlocked");
            self.persist(&accounts)?;
            self.unlocked.as_mut().expect("unlocked").accounts = accounts;
        }
        Ok(())
    }

    /// A reconcile failure, logged once while the same error repeats.
    fn log_reconcile_error(&mut self, error: &anyhow::Error) {
        let message = format!("{error:#}");
        if self.last_prune_error.as_deref() != Some(message.as_str()) {
            eprintln!(
                "cred agent: couldn't reconcile the account keys with the device list: {message}"
            );
            #[cfg(test)]
            {
                self.prune_failures_logged += 1;
            }
        }
        self.last_prune_error = Some(message);
    }

    /// The pending items judged again at the committed head (a grant now
    /// opened and installed, while unlocked), the applied states and keys of
    /// kids the newest `k_backup` no longer lists dropped, every other
    /// account's keys dropped: the account keys written first (the sealed
    /// file: a `K` is durable before its book forgets the grant), then the
    /// book. Nothing is written when nothing changed; on a failure nothing
    /// of the book is (its pending grants stay pending).
    fn reconcile_keys(&mut self, now: &KeyNow) -> Result<KeyBook> {
        let list = now.list();
        let account = list.account_id().to_owned();
        let locked = self.unlocked.is_none();
        let mut book = (*now.book).clone();
        let before = book.to_json();
        let rejudged = book.list_moved(list, &now.host, locked, wall_ms());
        let seq = list.head().seq;
        for (id, outcome) in rejudged.states.iter().chain(&rejudged.grants) {
            match outcome {
                Outcome::Refused(refusal) => eprintln!(
                    "cred agent: a pending key item {} was refused at seq {seq}: {refusal}",
                    item_name(id)
                ),
                other => eprintln!(
                    "cred agent: a pending key item {} was {} at seq {seq}",
                    item_name(id),
                    other.as_str()
                ),
            }
        }
        for id in &rejudged.dropped {
            eprintln!(
                "cred agent: a pending key item {} was dropped (a ninth pending item, or its 24 h ended)",
                item_name(id)
            );
        }
        if let Some(unlocked) = &self.unlocked {
            let mut accounts = unlocked.accounts.clone();
            let secret = Zeroizing::new(unlocked.keys.device_secret_bytes());
            let mut changed = false;
            let mut settled = Vec::new();
            for checked in rejudged.grants_to_open {
                let outcome = match checked.open_with_secret(&secret) {
                    Ok(key) => {
                        let installed =
                            accounts.install(&account, checked.kid(), Zeroizing::new(*key.bytes()));
                        match installed {
                            Installed::New => {
                                changed = true;
                                eprintln!(
                                    "cred agent: installed the key {} a pending grant brought (seq {seq})",
                                    checked.kid()
                                );
                            }
                            Installed::Same => {}
                            Installed::Conflict => eprintln!(
                                "cred agent: a pending grant for {} names another key than the one held: refused (key_conflict)",
                                checked.kid()
                            ),
                        }
                        Outcome::of_installed(installed)
                    }
                    Err(refusal) => {
                        eprintln!(
                            "cred agent: a pending grant for {} was refused at seq {seq}: {refusal}",
                            checked.kid()
                        );
                        Outcome::Refused(refusal)
                    }
                };
                settled.push((checked.wire(), outcome));
            }
            let listed = list.k_backup().map(|_| listed_kids(list));
            changed |= accounts.reconcile(&account, listed);
            changed |= self.retire(list, &book, Some(&mut accounts))?;
            if changed {
                // K is durable before its grant leaves the book (a failure
                // here keeps it pending: nothing is lost).
                self.persist(&accounts)?;
                self.unlocked.as_mut().expect("unlocked above").accounts = accounts;
            }
            for (wire, outcome) in &settled {
                book.settle_grant(wire, outcome);
            }
        } else {
            self.retire(list, &book, None)?;
        }
        if book.to_json() != before {
            self.save_book(&book)?;
        }
        Ok(book)
    }

    /// Writes the key book into cred/state.json (under its lock).
    fn save_book(&mut self, book: &KeyBook) -> Result<()> {
        TrustStore::update(&self.paths.trust, |trust| {
            trust.set_keys(book.to_json());
            Ok(())
        })?;
        self.trust_cache = None;
        Ok(())
    }

    /// What counts at `now`, with the kids this agent holds. Retired too,
    /// failing closed (A-M1): the floor's kids (every listed kid but the
    /// current one while the floor doesn't read), and, while no state
    /// counts (a book fresh, lost or rolled back to before any state), every
    /// listed kid but the current one, until a manager's state counts
    /// again; a current kid retired so needs nothing.
    fn status_of(&self, now: &KeyNow) -> KeyStatus {
        let list = now.list();
        let held = self
            .unlocked
            .as_ref()
            .map(|unlocked| unlocked.accounts.held(list.account_id()))
            .unwrap_or_default();
        let mut status = now
            .book
            .status(list, &held, self.unlocked.is_none(), wall_ms());
        let older = || status.listed.iter().skip(1).cloned();
        let mut retired: std::collections::BTreeSet<String> = match now.floor.as_ref() {
            Ok(_) => now.retired(),
            Err(_) => older().chain(now.book.retired().iter().cloned()).collect(),
        };
        if now.book.counting_state(list).is_none() {
            retired.extend(older());
        }
        status.retired = status
            .listed
            .iter()
            .filter(|kid| retired.contains(*kid))
            .cloned()
            .collect();
        if status
            .current_kid
            .as_ref()
            .is_some_and(|kid| retired.contains(kid))
        {
            status.need = None;
        }
        status
    }

    fn report_of(&self, now: &KeyNow) -> KeyReport {
        let status = self.status_of(now);
        let retired_by_on = status
            .retired
            .iter()
            .filter(|kid| now.book.retired().contains(*kid))
            .cloned()
            .collect();
        KeyReport {
            status,
            retired_by_on,
            migration: now.book.migration(now.list()).cloned(),
            device_id: now.host.device_id.clone(),
            device_pub: now.host.device_pub,
        }
    }

    /// `KeyPut`: the state, then each grant, judged at the committed head
    /// (`KeyBook::offer_state`, `offer_grant`); a grant that passes is
    /// opened with the device key and installed (one kid never names two
    /// keys: `key_conflict`). The account keys are written first, then the
    /// book; a write that fails fails the whole put (nothing of it is kept,
    /// and a resend is judged again).
    fn key_put(
        &mut self,
        state: Option<serde_json::Value>,
        grants: Vec<serde_json::Value>,
    ) -> Result<Reply> {
        let now = self.key_now()?;
        let list = now.list();
        let account = list.account_id().to_owned();
        let locked = self.unlocked.is_none();
        let wall = wall_ms();
        let mut book = (*now.book).clone();
        let before = book.to_json();
        let state = state.map(|value| match SignedStatement::from_json(&value) {
            Ok(signed) => book.offer_state(list, &signed, wall),
            Err(refusal) => Outcome::Refused(refusal),
        });
        let mut accounts = self.unlocked.as_ref().map(|u| u.accounts.clone());
        let mut installed = false;
        let mut opened = Vec::new();
        let mut results = Vec::with_capacity(grants.len());
        for value in grants {
            let wire = match KGrantWire::from_json(&value) {
                Ok(wire) => wire,
                Err(refusal) => {
                    results.push(Outcome::Refused(refusal));
                    continue;
                }
            };
            let outcome = match book.offer_grant(list, &now.host, &wire, locked, wall) {
                GrantStep::Done(outcome) => outcome,
                GrantStep::Open(checked) => {
                    let unlocked = self.unlocked.as_ref().expect("judged unlocked");
                    let secret = Zeroizing::new(unlocked.keys.device_secret_bytes());
                    let outcome = match checked.open_with_secret(&secret) {
                        Err(refusal) => Outcome::Refused(refusal),
                        Ok(key) => {
                            let held = accounts.as_mut().expect("unlocked");
                            let done =
                                held.install(&account, checked.kid(), Zeroizing::new(*key.bytes()));
                            match done {
                                Installed::New => installed = true,
                                Installed::Conflict => eprintln!(
                                    "cred agent: a grant for {} names another key than the one held: refused (key_conflict)",
                                    checked.kid()
                                ),
                                Installed::Same => {}
                            }
                            Outcome::of_installed(done)
                        }
                    };
                    // Settled once the install is durable (below).
                    opened.push((wire.clone(), outcome.clone()));
                    outcome
                }
            };
            results.push(outcome);
        }
        for id in book.take_dropped() {
            eprintln!(
                "cred agent: a pending key item {} was dropped (a ninth pending item, or its 24 h ended)",
                item_name(&id)
            );
        }
        // An `on` applied retires kids: kept outside the book first, their
        // `K` wiped (A-M1).
        let wiped = self.retire(list, &book, accounts.as_mut())?;
        if installed || wiped {
            let accounts = accounts.expect("installed or wiped while unlocked");
            // K is durable in the sealed file before anything says so.
            self.persist(&accounts)?;
            self.unlocked.as_mut().expect("unlocked").accounts = accounts;
        }
        for (wire, outcome) in &opened {
            book.settle_grant(wire, outcome);
        }
        if book.to_json() != before {
            self.save_book(&book)?;
        }
        let now = KeyNow {
            book: std::sync::Arc::new(book),
            ..now
        };
        Ok(Reply::KeyPut(Box::new(KeyPutWire {
            state: state.map(|outcome| ItemResult::of(&outcome).to_json()),
            grants: results
                .iter()
                .map(|outcome| ItemResult::of(outcome).to_json())
                .collect(),
            report: self.report_of(&now).to_wire(),
        })))
    }

    /// `MigrationReport`: this host's report under the counting `enabling`
    /// state of `kid` (its `K` held), saying it left `remaining` rows, kept
    /// in the key book (served in `key_info.migration` until `on` answers
    /// it, a later pass replaces it, or the state stops counting).
    fn migration_report(&mut self, kid: &str, remaining: u64) -> Result<Reply> {
        self.unlocked()?;
        let now = self.key_now()?;
        // Retired failing closed is no migration: a report waits until the
        // floor reads (review of the last round of PR B, I-1).
        if now.floor.is_err() {
            bail!(
                "cred/retired_kids.json doesn't read, so older keys are retired failing closed; the migration reports nothing until it reads"
            );
        }
        let list = now.list();
        let counting = now
            .book
            .counting_state(list)
            .filter(|counting| counting.state.mode == KeyMode::Enabling && counting.state.kid == kid)
            .ok_or_else(|| {
                custody_coded(
                    MIGRATION_STALE,
                    format!("no enabling state of {kid} counts at the committed head; the migration reports nothing"),
                )
            })?;
        let key = self
            .unlocked()?
            .accounts
            .key(list.account_id(), kid)
            .ok_or_else(|| anyhow!(MISSING_KEY))?;
        let report = atem_client::account_key::migration_report(
            &key.key,
            list.account_id(),
            &now.host.device_id,
            kid,
            &counting.state_hash(),
            remaining,
        );
        let mut book = (*now.book).clone();
        book.keep_migration(list, report.clone())
            .map_err(|refusal| custody_coded(MIGRATION_STALE, refusal.reason))?;
        self.save_book(&book)?;
        Ok(Reply::MigrationReport {
            report: report.to_json(),
        })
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
        } else if was_locked || matches!(reply, Ok(Reply::CustodyUnlocked(_))) {
            self.unlock_owed = true;
            // Unlocked: the grants kept pending `locked` are judged again,
            // and the keys the device list retired dropped, now (any later
            // request would; best effort here).
            let _ = self.key_now();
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
            Request::KeyPut { state, grants } => self.key_put(state, grants),
            Request::KeyStatus => {
                let now = self.key_now()?;
                Ok(Reply::KeyStatus(Box::new(self.report_of(&now).to_wire())))
            }
            Request::KeyReconcile => {
                self.reconciled = None;
                let now = self.key_now()?;
                if self.reconciled.is_none() {
                    // Logged by `key_now`; the caller learns it too.
                    bail!(
                        "the account keys couldn't be reconciled with the device list: {}",
                        self.last_prune_error.clone().unwrap_or_default()
                    );
                }
                Ok(Reply::KeyStatus(Box::new(self.report_of(&now).to_wire())))
            }
            Request::Crypt { astation_id, ops } => self.crypt(&astation_id, ops),
            Request::ProjectRepos { project_id, text } => self.project_repos(&project_id, &text),
            Request::MigrationReport { kid, remaining } => self.migration_report(&kid, remaining),
            Request::CredHmacs {
                session,
                grant,
                scopes,
                names,
            } => {
                let holder = self.cred_holder(session.as_deref())?;
                let scopes = self.creds.hmacs(&holder, &grant, &scopes, &names)?;
                Ok(Reply::CredHmacs { scopes })
            }
            Request::CredOpen(row) => {
                let holder = self.cred_holder(row.session.as_deref())?;
                self.creds.open(&holder, &row).map(Reply::from)
            }
            Request::CredToken { credential, token } => {
                let holder = self.cred_holder(credential.session.as_deref())?;
                self.creds
                    .token(&holder, &credential, &token)
                    .map(Reply::from)
            }
            Request::CredKey(row) => {
                let holder = self.cred_holder(row.session.as_deref())?;
                self.creds.key(&holder, &row).map(Reply::from)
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
            Request::CustodyUnlockBegin { session, retry_kid } => {
                let challenge = custody_grant::begin(
                    &self.paths,
                    &mut self.custody_unlock,
                    serves(&self.unlocked),
                    session.as_deref(),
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
                    serves(&self.unlocked),
                    &request,
                    &grant,
                )?;
                let open = Opening {
                    since: wall_ms(),
                    by: Some(opened.unlocked.signer.clone()),
                    sessions: opened.session.map(|session| BTreeSet::from([session])),
                };
                match &mut self.unlocked {
                    // The keys are open for some sessions already: the
                    // agent keeps them, and serves this one too, or
                    // everyone.
                    Some(held) => match (&mut held.open.sessions, open.sessions) {
                        (Some(served), Some(more)) => served.extend(more),
                        (_, sessions) => held.open = Opening { sessions, ..open },
                    },
                    None => {
                        self.unlocked = Some(Unlocked {
                            keys: opened.keys,
                            accounts: opened.accounts,
                            device_id: opened.device_id,
                            storage_kid: opened.unlocked.storage_kid.clone(),
                            storage_key: opened.storage_key,
                            // A custodian holds the key it was opened with
                            // (R42: "held outside the host"; no escrow field
                            // is written).
                            custodian_held: true,
                            via_prev: opened.unlocked.via_prev,
                            open,
                        });
                    }
                }
                Ok(Reply::CustodyUnlocked(opened.unlocked))
            }
            Request::CustodyUnlockEnd { requests } => {
                custody_grant::end(&mut self.custody_unlock, &requests);
                Ok(Reply::Done)
            }
            Request::SessionEnded { session } => {
                self.custody_unlock.end_for(Some(&session));
                let served = self
                    .unlocked
                    .as_mut()
                    .and_then(|unlocked| unlocked.open.sessions.as_mut());
                if let Some(served) = served
                    && served.remove(&session)
                    && served.is_empty()
                {
                    self.drop_keys();
                }
                Ok(Reply::Done)
            }
            Request::CredForget => {
                self.creds = CredKeyring::default();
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
        self.drop_keys();
        self.custody_unlock.clear();
    }

    /// Drops every key the agent holds; unlocks that ask go on.
    fn drop_keys(&mut self) {
        self.unlocked = None;
        self.custody = None;
        self.trust_cache = None;
        self.list_cache = None;
        self.floor_cache = None;
        self.reconciled = None;
        self.creds = CredKeyring::default();
    }

    /// What a credential op of a caller in `session` runs with: this device
    /// and its key (sealed, or not open for that caller: `cred_locked`),
    /// and the host's committed device list, read now (none that can judge
    /// a signer: `list_unavailable`; a frozen one is named so, exit 5 either
    /// way).
    fn cred_holder(&self, session: Option<&str>) -> Result<Holder> {
        let unlocked = self
            .unlocked
            .as_ref()
            .filter(|unlocked| unlocked.open.serves(session))
            .ok_or_else(Coded::locked)?;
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
                open: Some(unlocked.open.clone()),
                storage_kid: Some(unlocked.storage_kid.clone()),
                custodian_held: unlocked.custodian_held,
                build: build_id().to_string(),
                frames: None,
                creds: Some(CREDS_VERSION),
                custody: Some(custody::CUSTODY_VERSION),
            },
            None => Reply::Status {
                unlocked: false,
                open: None,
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
            open: Opening::everyone(),
        });
        Ok(Reply::Done)
    }

    /// `Crypt`: field operations under what counts at the committed head
    /// (`AccountKeys::crypt` with this agent's `KeyStatus`), for an Astation
    /// this device is verified with in the device list's account. Locked
    /// too while the keys are open for some sessions' credentials only.
    fn crypt(&mut self, astation_id: &str, ops: Vec<CryptOp>) -> Result<Reply> {
        if !self.unlocked()?.open.serves(None) {
            bail!(LOCKED);
        }
        let now = self.key_now()?;
        let entry = now
            .trust
            .trust
            .verified(astation_id)
            .ok_or_else(|| anyhow!("this device isn't verified with Astation {astation_id}"))?;
        if entry.data_account != now.list().account_id() {
            bail!(
                "this device's verification with Astation {astation_id} names another account than its device list"
            );
        }
        let status = self.status_of(&now);
        let results = self
            .unlocked()?
            .accounts
            .crypt(now.list().account_id(), &status, ops)?;
        Ok(Reply::Crypted { results })
    }

    /// `ProjectRepos`: the document `text` seals for `project_id`, opened
    /// (`atem_client::project_repos::open`) with the key of its kid while
    /// that may open; `cred_locked`, or the core's refusal by its code.
    fn project_repos(&mut self, project_id: &str, text: &str) -> Result<Reply> {
        if self.unlocked.is_none() {
            return Err(Coded::locked());
        }
        let now = self.key_now()?;
        let status = self.status_of(&now);
        let accounts = &self.unlocked()?.accounts;
        let key_of = |kid: &str| {
            let key = accounts.key(now.list().account_id(), kid)?;
            status.may_open(kid).then_some(&*key.key)
        };
        let document = atem_client::project_repos::open(key_of, project_id, text)
            .map_err(|refusal| Coded::error(refusal.code(), refusal.to_string()))?;
        Ok(Reply::ProjectRepos {
            document: STANDARD.encode(&*document),
        })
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
            open: Opening::everyone(),
        });
        Ok(())
    }
}

/// Whom the agent's keys serve, as unlock custody asks it.
fn serves(unlocked: &Option<Unlocked>) -> custody_grant::Serves<'_> {
    match unlocked.as_ref().map(|unlocked| &unlocked.open.sessions) {
        None => custody_grant::Serves::Nobody,
        Some(None) => custody_grant::Serves::Everyone,
        Some(Some(sessions)) => custody_grant::Serves::Sessions(sessions),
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

    /// Installs `key` under `kid` for `account` and writes the sealed file
    /// (`persist`), with no grant (custody tests: where `K` is sealed).
    pub(crate) fn install_key_for_test(
        &mut self,
        account: &str,
        kid: &str,
        key: [u8; 32],
    ) -> Result<()> {
        let mut accounts = self.unlocked()?.accounts.clone();
        accounts.install(account, kid, Zeroizing::new(key));
        self.persist(&accounts)?;
        self.unlocked.as_mut().expect("unlocked").accounts = accounts;
        Ok(())
    }

    /// How many custody unlock requests hold an `E` (custody tests).
    pub(crate) fn custody_unlocks(&self) -> usize {
        self.custody_unlock.len()
    }
}

impl From<Opened> for Reply {
    fn from(Opened { content, sessions }: Opened) -> Self {
        match content {
            OpenedContent::Value(value) => Reply::CredValue {
                value_b64: Zeroizing::new(STANDARD.encode(value.as_bytes())),
                sessions,
            },
            OpenedContent::Connection(public) => Reply::CredConnection { public, sessions },
            OpenedContent::Names(list) => Reply::CredNames { list },
            OpenedContent::Token { token, app_id } => Reply::CredToken {
                token,
                app_id,
                sessions,
            },
        }
    }
}

/// How callers talk to the agent: over its socket (`CredAgentClient`), or
/// in process (`Mutex<CredAgent>`, used by tests and by the socket server).
pub trait CredAgentApi: Send + Sync {
    fn call(&self, request: Request) -> Result<Reply>;

    /// K rotation v2: a manager's state and grants (`key_put`'s items),
    /// judged at the committed head; each item's result and what counts
    /// after them.
    fn key_put(
        &self,
        state: Option<&SignedStatement>,
        grants: &[KGrantWire],
    ) -> Result<KeyPutDone> {
        self.key_put_json(
            state.map(SignedStatement::to_json),
            grants.iter().map(KGrantWire::to_json).collect(),
        )
    }

    /// [`CredAgentApi::key_put`] of items as their wire JSON (`key_put`'s
    /// on an r9 channel, unread: the agent reads them, a malformed one
    /// `refused`).
    fn key_put_json(
        &self,
        state: Option<serde_json::Value>,
        grants: Vec<serde_json::Value>,
    ) -> Result<KeyPutDone> {
        let count = grants.len();
        let asked_state = state.is_some();
        match self.call(Request::KeyPut { state, grants })? {
            Reply::KeyPut(put)
                if put.grants.len() == count && put.state.is_some() == asked_state =>
            {
                let item = |v: &serde_json::Value| {
                    ItemResult::from_json(v).map_err(|why| {
                        anyhow!("the cred agent sent an item result that doesn't read ({why})")
                    })
                };
                Ok(KeyPutDone {
                    state: put.state.as_ref().map(item).transpose()?,
                    grants: put.grants.iter().map(item).collect::<Result<_>>()?,
                    report: KeyReport::from_wire(&put.report)?,
                })
            }
            Reply::KeyPut(_) => bail!("the cred agent answered a different number of key items"),
            _ => unexpected(),
        }
    }

    /// K rotation v2: what counts on this host at its committed head.
    fn key_status(&self) -> Result<KeyReport> {
        match self.call(Request::KeyStatus)? {
            Reply::KeyStatus(report) => KeyReport::from_wire(&report),
            _ => unexpected(),
        }
    }

    /// [`CredAgentApi::key_status`] after the pending items are judged
    /// again and the retired keys dropped (the committed head moved, or an
    /// unlock).
    fn key_reconcile(&self) -> Result<KeyReport> {
        match self.call(Request::KeyReconcile)? {
            Reply::KeyStatus(report) => KeyReport::from_wire(&report),
            _ => unexpected(),
        }
    }

    /// K rotation v2: this host's migration report under the counting
    /// `enabling` state of `kid`, saying the pass left `remaining` rows,
    /// kept in the key book. A report of another count (an agent of another
    /// build) doesn't read.
    fn migration_report(&self, kid: &str, remaining: u64) -> Result<MigrationReport> {
        match self.call(Request::MigrationReport {
            kid: kid.into(),
            remaining,
        })? {
            Reply::MigrationReport { report } => MigrationReport::from_json(&report)
                .filter(|report| {
                    report.kid == kid
                        && report.remaining
                            == remaining.min(atem_client::account_key::MAX_REMAINING)
                })
                .ok_or_else(|| anyhow!("the cred agent sent a migration report that doesn't read")),
            _ => unexpected(),
        }
    }

    fn status(&self) -> Result<AgentStatus> {
        match self.call(Request::Status)? {
            Reply::Status {
                unlocked,
                open,
                storage_kid,
                custodian_held,
                build,
                creds,
                custody,
                ..
            } => Ok(AgentStatus {
                unlocked,
                open,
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

    /// Account Credentials: `cred_hmacs` (cred_keys.rs) for a caller in
    /// `session`, each scope's hmacs in the order asked.
    fn cred_hmacs(
        &self,
        session: Option<&str>,
        grant: &GrantWire,
        scopes: Vec<CredScope>,
        names: Vec<String>,
    ) -> Result<Vec<CredHmacs>> {
        match self.call(Request::CredHmacs {
            session: session.map(str::to_owned),
            grant: grant.clone(),
            scopes,
            names,
        })? {
            Reply::CredHmacs { scopes } => Ok(scopes),
            _ => unexpected(),
        }
    }

    /// Account Credentials: what `request` (`cred_open`, `cred_token` or
    /// `cred_key`) gives of its row.
    fn cred_row(&self, request: Request) -> Result<Opened> {
        let (content, sessions) = match self.call(request)? {
            Reply::CredValue {
                value_b64,
                sessions,
            } => (OpenedContent::Value(decode_value(&value_b64)?), sessions),
            Reply::CredConnection { public, sessions } => {
                (OpenedContent::Connection(public), sessions)
            }
            Reply::CredNames { list } => (OpenedContent::Names(list), Vec::new()),
            Reply::CredToken {
                token,
                app_id,
                sessions,
            } => (OpenedContent::Token { token, app_id }, sessions),
            _ => return unexpected(),
        };
        Ok(Opened { content, sessions })
    }

    /// Project `project_id`'s repos document, opened from its sealed text
    /// (`Request::ProjectRepos`): its bytes, not yet accepted.
    fn project_repos(&self, project_id: &str, text: &str) -> Result<Vec<u8>> {
        match self.call(Request::ProjectRepos {
            project_id: project_id.into(),
            text: text.into(),
        })? {
            Reply::ProjectRepos { document } => STANDARD
                .decode(document)
                .map_err(|_| anyhow!("the cred agent sent a document that isn't base64")),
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
    /// unlock of `session` or the whole host, or with `retry_kid` its one
    /// retry; and the kids every sealed file carries.
    fn custody_unlock_begin(
        &self,
        session: Option<&str>,
        retry_kid: Option<&str>,
    ) -> Result<(UnlockChallenge, Vec<String>)> {
        match self.call(Request::CustodyUnlockBegin {
            session: session.map(str::to_owned),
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

    /// Session `session` ended: it is served no more (`SessionEnded`).
    fn session_ended(&self, session: &str) -> Result<()> {
        match self.call(Request::SessionEnded {
            session: session.into(),
        })? {
            Reply::Done => Ok(()),
            _ => unexpected(),
        }
    }

    /// Drops the credential keys the agent opened (`CredForget`).
    fn cred_forget(&self) -> Result<()> {
        match self.call(Request::CredForget)? {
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
    let text = String::from_utf8(std::mem::take(&mut *bytes)).map_err(|e| {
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

/// The running agent's own `key_status` (`atem status`'s `Memory key:`
/// when the runtime gives none), asked within `timeout` of an agent that
/// already runs (never started); `None` when none answers it.
pub fn look_keys(
    paths: &CredPaths,
    timeout: std::time::Duration,
) -> Option<Result<KeyReport, String>> {
    let client = crate::memory::agent_socket::CredAgentClient::for_paths(
        paths,
        std::env::var_os("XDG_RUNTIME_DIR"),
        None,
    );
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let report = match client.probe() {
            Ok(true) => Some(client.key_status().map_err(|e| format!("{e:#}"))),
            _ => None,
        };
        let _ = tx.send(report);
    });
    rx.recv_timeout(timeout).ok().flatten()
}

/// The running agent, without starting one.
pub fn running_agent() -> Option<Box<dyn CredAgentApi>> {
    #[cfg(test)]
    {
        Some(Box::new(crate::test_profile::Injected(
            crate::test_profile::agent(),
        )))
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
        .crypt(
            astation_id,
            vec![crate::memory::test_rows::seal_op("v", "x")],
        )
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
    use crate::memory::fake_astation::{ASTATION_ID, DEVICE_ID, pin, sealed_device, signed_grant};
    use crate::memory::statements::FakeAstation;
    use atem_client::account_key::KeyCode;
    use atem_client::session::keys::ItemOutcome;
    use std::sync::Mutex;

    fn agent(paths: &CredPaths) -> Mutex<CredAgent> {
        test_agent(paths)
    }

    #[test]
    fn a_state_file_is_cached_only_once_both_its_times_have_settled() {
        use std::time::{Duration, UNIX_EPOCH};
        let key = |mtime: i64, ctime: i64| StateFileKey {
            dev: 1,
            ino: 2,
            size: 3,
            mtime: (mtime, 500),
            ctime: (ctime, 500),
        };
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
        let almost = StateFileKey {
            mtime: (997, 501),
            ctime: (990, 0),
            ..key(0, 0)
        };
        assert!(!almost.settled(now, window));
        // Every field tells two versions apart.
        let base = key(990, 990);
        for other in [
            StateFileKey {
                dev: 9,
                ..base.clone()
            },
            StateFileKey {
                ino: 9,
                ..base.clone()
            },
            StateFileKey {
                size: 9,
                ..base.clone()
            },
            StateFileKey {
                mtime: (990, 501),
                ..base.clone()
            },
            StateFileKey {
                ctime: (990, 501),
                ..base.clone()
            },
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
        // A grant waits for the unlock (K rotation v2, Atem's reading R-5).
        let grant = signed_grant(
            &paths,
            &server.astation,
            keys.device_pub(),
            "0123abcd",
            [42; 32],
        );
        let done = agent.key_put(None, &[grant]).unwrap();
        assert_eq!(done.grants[0].outcome, ItemOutcome::Pending);
        assert_eq!(done.grants[0].code, Some(KeyCode::Locked));
        assert!(done.report.status.locked);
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
        let grant = signed_grant(
            &paths,
            &server.astation,
            keys.device_pub(),
            "0123abcd",
            [42; 32],
        );
        let done = agent.key_put(None, std::slice::from_ref(&grant)).unwrap();
        assert_eq!(done.grants[0].outcome, ItemOutcome::Applied);
        assert_eq!(done.report.status.held, ["0123abcd"]);
        assert!(holds_k(&agent, ASTATION_ID));
        agent.lock_keys().unwrap();
        assert!(!agent.status().unwrap().unlocked);
        assert!(!holds_k(&agent, ASTATION_ID));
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
        let (challenge, _) = agent.custody_unlock_begin(None, None).unwrap();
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
        let refused = code(agent.custody_unlock_begin(None, None).unwrap_err()).unwrap();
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
