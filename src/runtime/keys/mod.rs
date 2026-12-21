//! K rotation v2 on the runtime (e2e-encryption.md "K rotation v2 (#234)"):
//! the cred agent judges and keeps; the runtime carries.
//!
//! - [`carrier`]: a custodian's `key_get` and `key_put` (`host.keys`, on its
//!   end-to-end channel, which authenticates this host by its
//!   `host_channel_key`) answered by the agent off the pass, and the
//!   runtime's own reads of what counts;
//! - [`need`]: when the host asks the managers for what it lacks (the
//!   `key_needed` push hint's episodes, Atem's reading R-14);
//! - the migration under the counting `enabling` state: run off the pass
//!   once the host holds its key, then the agent's report kept, which the
//!   next hint asks `on` for (`memory::migration::migrate_and_report`).
//!
//! `keys/pass.rs` (`impl HostBridge`) is the glue, each pass after the
//! unlock carrier's: the committed head moved → the agent reconciles; the
//! status read on every change and every [`REFRESH_MS`]; the hints opened
//! and closed; a migration run when due.
pub mod carrier;
pub mod need;

use std::sync::{Arc, mpsc};

use atem_client::account_key::KeyMode;
use atem_client::membership::Head;

use crate::memory::cred_agent::KeyReport;
use crate::memory::crypto::HeldPlain;
use crate::memory::migration::Migrated;
use crate::runtime::custody::jobs::AgentSource;

/// How often the runtime reads what counts with nothing changed (a moved
/// head, a custodian's put and a migration read it at once): an unlock
/// shows within this.
pub const REFRESH_MS: u64 = 15_000;

/// How long after a migration pass that failed the next one is tried.
pub const MIGRATION_RETRY_MS: u64 = 10 * 60_000;

/// What runs this host's migration under the counting `enabling` state
/// (blocking, on a thread of its own): the report kept or the plain rows
/// held without one (`Migrated`), `None` when there was nothing to migrate,
/// or why it failed.
pub trait Migrator: Send + Sync {
    fn migrate(&self) -> Result<Option<Migrated>, String>;
}

/// The runtime's migrator: the profile's relay data through the running
/// cred agent (`memory::migration::migrate_and_report`), on a runtime of
/// its own.
pub struct RelayMigrator {
    pub src: crate::profile::Sources,
    pub source: Arc<dyn AgentSource>,
}

impl Migrator for RelayMigrator {
    fn migrate(&self) -> Result<Option<Migrated>, String> {
        let agent: Arc<dyn crate::memory::cred_agent::CredAgentApi> = self
            .source
            .agent()
            .map(Arc::from)
            .ok_or_else(|| "the cred agent isn't running".to_string())?;
        let paired = crate::auth::pairing_session_in(&self.src)
            .map_err(|_| crate::auth::pairing_gate_message("The key migration"))?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| format!("{error}"))?;
        runtime
            .block_on(crate::memory::migration::migrate_and_report(
                &paired.astation_id,
                &self.src,
                agent,
            ))
            .map_err(|error| format!("{error:#}"))
    }
}

/// No migration (a runtime without a profile, unit tests).
pub struct NoMigrator;

impl Migrator for NoMigrator {
    fn migrate(&self) -> Result<Option<Migrated>, String> {
        Ok(None)
    }
}

/// Where a running pass's answer comes.
type PassAnswer = mpsc::Receiver<Result<Option<Migrated>, String>>;

/// How the last pass that kept no report ended, while no later one kept a
/// report (`atem status`, `key_info.held_plain`).
#[derive(Debug, Clone, PartialEq, Eq)]
enum PassEnd {
    /// It failed (review 2 of PR B, I3): why.
    Failed(String),
    /// It held plain rows with no evidence the account was encrypted before
    /// (re-review of PR B, I-1 (a)): the owner decides.
    Held(HeldPlain),
}

/// The migration's state on the runtime.
pub struct Migration {
    migrator: Arc<dyn Migrator>,
    /// The kid a pass runs under, and its answer when it comes.
    running: Option<(String, PassAnswer)>,
    /// The last pass that ended: its kid, when (host wall ms), whether it
    /// kept a report.
    last: Option<(String, u64, bool)>,
    /// The last pass that failed or held plain rows, while no later one
    /// kept a report: its kid, when (host wall ms) and how it ended.
    ended: Option<(String, u64, PassEnd)>,
}

impl Migration {
    pub fn new(migrator: Arc<dyn Migrator>) -> Migration {
        Migration {
            migrator,
            running: None,
            last: None,
            ended: None,
        }
    }

    /// Another migrator (tests).
    #[cfg(test)]
    pub fn set_migrator(&mut self, migrator: Arc<dyn Migrator>) {
        self.migrator = migrator;
    }

    /// The last failure of a pass under `kid`: when (host wall ms) and why.
    pub fn failure(&self, kid: &str) -> Option<(u64, &str)> {
        match &self.ended {
            Some((ended, at, PassEnd::Failed(why))) if ended == kid => Some((*at, why.as_str())),
            _ => None,
        }
    }

    /// What the last pass under `kid` held without a report: when (host
    /// wall ms) and what.
    pub fn held(&self, kid: &str) -> Option<(u64, HeldPlain)> {
        match &self.ended {
            Some((ended, at, PassEnd::Held(held))) if ended == kid => Some((*at, *held)),
            _ => None,
        }
    }

    /// Forgets the passes' outcomes (a new host identity): a pass running
    /// goes on, its answer the new identity's to read (review of PR B,
    /// N-2).
    pub fn forget(&mut self) {
        self.last = None;
        self.ended = None;
    }

    /// Whether a pass runs now.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Whether a pass is due under `report` at `now`: the counting state
    /// is `enabling` for the current kid, its `K` held, no report served
    /// yet, none running, and none under this kid ended in the last
    /// [`MIGRATION_RETRY_MS`] (a pass that kept a report is never run again
    /// for its kid while the report is served).
    pub fn due(&self, report: &KeyReport, now: u64) -> Option<String> {
        let status = &report.status;
        let kid = status.current_kid.clone()?;
        let ready = status.state == Some(KeyMode::Enabling)
            && !status.locked
            && status.held.contains(&kid)
            && report.migration.is_none()
            && self.running.is_none();
        let recent = self.last.as_ref().is_some_and(|(last, at, _)| {
            *last == kid && now < at.saturating_add(MIGRATION_RETRY_MS)
        });
        (ready && !recent).then_some(kid)
    }

    /// Starts a pass under `kid` on a thread of its own.
    pub fn start(&mut self, kid: String) {
        let (tx, rx) = mpsc::channel();
        let migrator = self.migrator.clone();
        log(&format!("a migration pass under {kid} started"));
        #[cfg(test)]
        let carried = crate::test_profile::carry();
        std::thread::spawn(move || {
            #[cfg(test)]
            let _scope = carried.enter();
            let result =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| migrator.migrate()))
                    .unwrap_or_else(|_| Err("the migration pass failed".into()));
            let _ = tx.send(result);
        });
        self.running = Some((kid, rx));
    }

    /// A pass that ended since the last poll (at `now`): whether it kept a
    /// report (what counts is read again then).
    pub fn poll(&mut self, now: u64) -> Option<bool> {
        let (kid, rx) = self.running.as_ref()?;
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err("the migration pass ended".into()),
        };
        let kid = kid.clone();
        self.running = None;
        let (kept, ended) = match result {
            Ok(Some(Migrated::Reported(report))) => {
                log(&format!(
                    "the migration under {} is read back; its report is kept for the managers",
                    report.kid
                ));
                (true, None)
            }
            Ok(Some(Migrated::Held(held))) => {
                log(&format!(
                    "the migration under {kid} held {} row(s) or field(s) the relay served in plain text, with no evidence the account was encrypted before: no report is kept; the owner decides in Astation; checked again in {} minutes",
                    held.total(),
                    MIGRATION_RETRY_MS / 60_000
                ));
                (false, Some(PassEnd::Held(held)))
            }
            Ok(None) => {
                // Nothing to migrate: what ended before stays as it was.
                log(&format!("no migration under {kid} was due"));
                self.last = Some((kid, now, false));
                return Some(false);
            }
            Err(why) => {
                log(&format!(
                    "the migration pass under {kid} failed ({why}); tried again in {} minutes",
                    MIGRATION_RETRY_MS / 60_000
                ));
                (false, Some(PassEnd::Failed(why)))
            }
        };
        self.ended = ended.map(|end| (kid.clone(), now, end));
        self.last = Some((kid, now, kept));
        Some(kept)
    }

    /// Whether a pass runs now (tests).
    #[cfg(test)]
    pub fn running(&self) -> bool {
        self.running.is_some()
    }
}

/// The runtime's keys state (the module docs).
pub struct Keys {
    pub carrier: carrier::Carrier,
    pub tracker: need::NeedTracker,
    pub migration: Migration,
    /// What counts, as last read from the agent.
    pub report: Option<KeyReport>,
    /// Why the last read failed, if it did.
    pub unreadable: Option<carrier::Unread>,
    /// The committed head the last refresh was asked at: a moved head
    /// reconciles.
    pub read_at: Option<Head>,
    /// When the next refresh is due (host wall ms).
    pub next_refresh: u64,
    /// The custodians hinted in the open episode, by device id (`atem
    /// status`).
    pub asked: Vec<String>,
}

impl Keys {
    /// A new host identity (a re-pin, an unpair): the episodes, the
    /// custodians asked and what counts are the old identity's (review 2 of
    /// PR B, M1).
    pub fn reset_identity(&mut self) {
        self.migration.forget();
        self.carrier.set_held_plain(None);
        self.tracker = need::NeedTracker::new();
        self.asked.clear();
        self.report = None;
        self.unreadable = None;
        self.read_at = None;
        self.next_refresh = 0;
    }

    pub fn new(source: Arc<dyn AgentSource>, migrator: Arc<dyn Migrator>) -> Keys {
        Keys {
            carrier: carrier::Carrier::new(source),
            tracker: need::NeedTracker::new(),
            migration: Migration::new(migrator),
            report: None,
            unreadable: None,
            read_at: None,
            next_refresh: 0,
            asked: Vec::new(),
        }
    }
}

/// The last failure of the runtime's migration pass under the current
/// kid, for `atem status` (review 2 of PR B, I3): how long ago, why, and
/// when it is tried again (ms).
pub struct PassFailure<'a> {
    pub ago_ms: u64,
    pub why: &'a str,
    pub retry_in_ms: u64,
}

/// How the runtime's last migration pass under the current kid ended
/// without a report, for `atem status`.
pub enum PassNote<'a> {
    Failed(PassFailure<'a>),
    /// It held plain rows with no evidence the account was encrypted
    /// before (re-review of PR B, I-1 (a)): how many, and when it checks
    /// again (ms).
    Held {
        rows: usize,
        retry_in_ms: u64,
    },
}

/// The tail every line takes when no runtime says (`atem status` with none
/// running): only the runtime migrates and asks the managers (re-review of
/// PR B, M-2).
pub const NO_RUNTIME: &str =
    "the runtime migrates and asks the managers; start it with `atem runtime start`";

/// `atem status`'s `Memory key:` value (K rotation v2): the account's
/// current key on this host and what it waits for, from what the cred agent
/// says counts (`status`), with the custodians the runtime asked for it in
/// the open episode (`asked`; `None` when no runtime says: then nothing
/// migrates or asks, and the line says so, [`NO_RUNTIME`]), how the
/// migration's last pass ended without a report (`note`), and the items
/// kept pending.
pub fn status_line(
    status: &atem_client::account_key::KeyStatus,
    asked: Option<usize>,
    note: Option<PassNote<'_>>,
) -> String {
    use atem_client::account_key::KeyNeed;
    let asking = |line: String| match asked {
        Some(0) => format!(
            "{line}; no manager asked yet: no custodian is at the head, the link is down, or hints wait (the device list's recovery, a halted journal)"
        ),
        Some(n) => format!("{line}; {n} manager{} asked", if n == 1 { "" } else { "s" }),
        None => format!("{line}; {NO_RUNTIME}"),
    };
    let mut line = match status.current_kid.as_deref() {
        None => "none yet (the account has no K backup; a manager creates the key)".to_string(),
        Some(kid) if status.locked => {
            format!("{kid} (locked: run `atem cred unlock`)")
        }
        Some(kid) if status.retired.iter().any(|retired| retired == kid) => {
            format!("{kid} (retired here: sealed writes wait for a manager's new key)")
        }
        Some(kid) => match status.need {
            Some(KeyNeed::Grant) => format!(
                "waiting for a manager ({})",
                asking(format!("this host lacks key {kid}"))
            ),
            Some(KeyNeed::State) => format!(
                "waiting for a manager's signed state ({})",
                asking(format!("key {kid}"))
            ),
            Some(KeyNeed::On) if asked.is_none() => {
                format!("{kid} (migrated; waiting for a manager's on: {NO_RUNTIME})")
            }
            Some(KeyNeed::On) => {
                format!("{kid} (migrated; waiting for a manager's on)")
            }
            None => match (status.state, note) {
                (Some(KeyMode::On), _) => format!("{kid} (on)"),
                (Some(KeyMode::Enabling), _) if asked.is_none() => {
                    format!("{kid} (a migration to it is due: {NO_RUNTIME})")
                }
                (Some(KeyMode::Enabling), Some(PassNote::Failed(failure))) => format!(
                    "{kid} (migrating to it; the last pass failed {} min ago: {}; tried again in {} min; if it keeps failing, a manager signs on without this host's report, or re-pair it: atem unpair, then atem pair)",
                    failure.ago_ms / 60_000,
                    crate::memory::unlock::shown(failure.why),
                    failure.retry_in_ms.div_ceil(60_000)
                ),
                (Some(KeyMode::Enabling), Some(PassNote::Held { rows, retry_in_ms })) => format!(
                    "{kid} (migrating to it; {rows} item{} the relay served in plain text {} held, never sealed or applied to agents: this host has no sign the account was encrypted before, so they may be its legacy rows, and it keeps no migration report meanwhile; the owner decides in Astation (#130's quarantine); checked again in {} min)",
                    if rows == 1 { "" } else { "s" },
                    if rows == 1 { "is" } else { "are" },
                    retry_in_ms.div_ceil(60_000)
                ),
                (Some(KeyMode::Enabling), None) => format!("{kid} (migrating to it)"),
                (None, _) => format!("{kid} (no state yet)"),
            },
        },
    };
    if status.pending > 0 {
        line.push_str(&format!(
            ", {} item{} pending",
            status.pending,
            if status.pending == 1 { "" } else { "s" }
        ));
    }
    line
}

/// `atem status`'s `Memory key:` value when the cred agent isn't running.
pub const STATUS_NO_AGENT: &str = "unknown (the cred agent isn't running)";

/// `atem status`'s `Memory key:` value when the agent's key book doesn't
/// read (review 2 of PR B, I2): the way out.
pub const STATUS_BOOK_DAMAGED: &str =
    "unknown (the account key book doesn't read: atem unpair, then atem pair)";

/// `atem status`'s `Memory key:` value before the runtime's first read.
pub const STATUS_NOT_READ: &str = "unknown (not read yet)";

/// The `Memory key:` value for a read that failed (`why`).
pub fn unread_line(why: &carrier::Unread) -> String {
    match why {
        carrier::Unread::NoAgent => STATUS_NO_AGENT.to_string(),
        carrier::Unread::BookDamaged => STATUS_BOOK_DAMAGED.to_string(),
        carrier::Unread::Failed(text) => {
            format!("unknown ({})", crate::memory::unlock::shown(text))
        }
    }
}

pub(crate) fn log(line: &str) {
    eprintln!("atem runtime: keys: {line}");
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
