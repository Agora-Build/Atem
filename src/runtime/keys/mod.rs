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

use atem_client::account_key::{KeyMode, MigrationReport};
use atem_client::membership::Head;

use crate::memory::cred_agent::KeyReport;
use crate::runtime::custody::jobs::AgentSource;

/// How often the runtime reads what counts with nothing changed (a moved
/// head, a custodian's put and a migration read it at once): an unlock
/// shows within this.
pub const REFRESH_MS: u64 = 15_000;

/// How long after a migration pass that failed, or left rows under
/// projects this host can't name, the next one is tried.
pub const MIGRATION_RETRY_MS: u64 = 10 * 60_000;

/// What runs this host's migration under the counting `enabling` state
/// (blocking, on a thread of its own): the report kept, `None` when there
/// was nothing to migrate, or why it failed.
pub trait Migrator: Send + Sync {
    fn migrate(&self) -> Result<Option<MigrationReport>, String>;
}

/// The runtime's migrator: the profile's relay data through the running
/// cred agent (`memory::migration::migrate_and_report`), on a runtime of
/// its own.
pub struct RelayMigrator {
    pub src: crate::profile::Sources,
    pub source: Arc<dyn AgentSource>,
}

impl Migrator for RelayMigrator {
    fn migrate(&self) -> Result<Option<MigrationReport>, String> {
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
    fn migrate(&self) -> Result<Option<MigrationReport>, String> {
        Ok(None)
    }
}

/// Where a running pass's answer comes.
type PassAnswer = mpsc::Receiver<Result<Option<MigrationReport>, String>>;

/// The migration's state on the runtime.
pub struct Migration {
    migrator: Arc<dyn Migrator>,
    /// The kid a pass runs under, and its answer when it comes.
    running: Option<(String, PassAnswer)>,
    /// The last pass that ended: its kid, when (host wall ms), whether it
    /// kept a report.
    last: Option<(String, u64, bool)>,
    /// The last pass that failed, while no later one kept a report: its
    /// kid, when (host wall ms) and why (review 2 of PR B, I3: `atem
    /// status` says so).
    failed: Option<(String, u64, String)>,
}

impl Migration {
    pub fn new(migrator: Arc<dyn Migrator>) -> Migration {
        Migration {
            migrator,
            running: None,
            last: None,
            failed: None,
        }
    }

    /// Another migrator (tests).
    #[cfg(test)]
    pub fn set_migrator(&mut self, migrator: Arc<dyn Migrator>) {
        self.migrator = migrator;
    }

    /// The last failure of a pass under `kid`: when (host wall ms) and why.
    pub fn failure(&self, kid: &str) -> Option<(u64, &str)> {
        self.failed
            .as_ref()
            .filter(|(failed, _, _)| failed == kid)
            .map(|(_, at, why)| (*at, why.as_str()))
    }

    /// Forgets the passes' outcomes (a new host identity): a pass running
    /// goes on, its answer the new identity's to read (review of PR B,
    /// N-2).
    pub fn forget(&mut self) {
        self.last = None;
        self.failed = None;
    }

    /// Whether a pass runs now.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Whether a pass is due under `report` at `now`: the counting state
    /// is `enabling` for the current kid, its `K` held, no report served
    /// yet or one that left rows (under projects this host couldn't name:
    /// a later pass names what the host learned since and migrates it),
    /// none running, and none under this kid ended in the last
    /// [`MIGRATION_RETRY_MS`] (a pass whose report left nothing is never run
    /// again for its kid while the report is served).
    pub fn due(&self, report: &KeyReport, now: u64) -> Option<String> {
        let status = &report.status;
        let kid = status.current_kid.clone()?;
        let ready = status.state == Some(KeyMode::Enabling)
            && !status.locked
            && status.held.contains(&kid)
            && report.migration.as_ref().is_none_or(|m| m.remaining > 0)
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
        let failure = result.as_ref().err().cloned();
        let kept = match result {
            Ok(Some(report)) if report.remaining > 0 => {
                log(&format!(
                    "the migration under {} is read back but for {}; its report is kept for the managers; tried again in {} minutes",
                    report.kid,
                    left_rows(report.remaining),
                    MIGRATION_RETRY_MS / 60_000
                ));
                true
            }
            Ok(Some(report)) => {
                log(&format!(
                    "the migration under {} is read back; its report is kept for the managers",
                    report.kid
                ));
                true
            }
            Ok(None) => {
                log(&format!("no migration under {kid} was due"));
                false
            }
            Err(why) => {
                log(&format!(
                    "the migration pass under {kid} failed ({why}); tried again in {} minutes",
                    MIGRATION_RETRY_MS / 60_000
                ));
                false
            }
        };
        self.failed = match failure {
            Some(why) => Some((kid.clone(), now, why)),
            None if kept => None,
            None => self.failed.take(),
        };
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

/// The tail every line takes when no runtime says (`atem status` with none
/// running): only the runtime migrates and asks the managers (re-review of
/// PR B, M-2).
pub const NO_RUNTIME: &str =
    "the runtime migrates and asks the managers; start it with `atem runtime start`";

/// [`NO_RUNTIME`]'s place when a runtime runs but its status carries no
/// key line (its device list doesn't open, a build before K rotation v2,
/// a look that timed out: re-review 2 of PR B, N-4).
pub const RUNTIME_SILENT: &str =
    "the runtime runs but doesn't report the key (see Device list, or run `atem runtime restart`)";

/// The passive `Memory key:` line (`status_line` with no runtime) for a
/// host whose runtime runs but reports no key: [`RUNTIME_SILENT`] in
/// [`NO_RUNTIME`]'s place.
pub fn runtime_silent(line: String) -> String {
    line.replace(NO_RUNTIME, RUNTIME_SILENT)
}

/// The rows a migration left, and why, in words: "N rows under projects
/// this host has never used; a host that used them, or the project-name
/// directory, finishes them".
pub fn left_rows(remaining: u64) -> String {
    format!(
        "{remaining} row{} under projects this host has never used; a host that used them, or the project-name directory, finishes them",
        if remaining == 1 { "" } else { "s" }
    )
}

/// `atem status`'s `Memory key:` value (K rotation v2): the account's
/// current key on this host and what it waits for, from what the cred agent
/// says counts (`status`), with the custodians the runtime asked for it in
/// the open episode (`asked`; `None` when no runtime says: then nothing
/// migrates or asks, and the line says so, [`NO_RUNTIME`]), the
/// migration's last failure (`failure`), the rows its served report left
/// (`left`, its `remaining`), and the items kept pending.
pub fn status_line(
    status: &atem_client::account_key::KeyStatus,
    asked: Option<usize>,
    failure: Option<PassFailure<'_>>,
    left: u64,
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
            Some(KeyNeed::On) if left > 0 && asked.is_none() => format!(
                "{kid} (migrated but for {}; waiting for a manager's on: {NO_RUNTIME})",
                left_rows(left)
            ),
            Some(KeyNeed::On) if left > 0 => format!(
                "{kid} (migrated but for {}; waiting for a manager's on)",
                left_rows(left)
            ),
            Some(KeyNeed::On) if asked.is_none() => {
                format!("{kid} (migrated; waiting for a manager's on: {NO_RUNTIME})")
            }
            Some(KeyNeed::On) => {
                format!("{kid} (migrated; waiting for a manager's on)")
            }
            None => match (status.state, failure) {
                (Some(KeyMode::On), _) => format!("{kid} (on)"),
                (Some(KeyMode::Enabling), _) if asked.is_none() => {
                    format!("{kid} (a migration to it is due: {NO_RUNTIME})")
                }
                (Some(KeyMode::Enabling), Some(failure)) => format!(
                    "{kid} (migrating to it; the last pass failed {} min ago: {}; tried again in {} min; if it keeps failing, a manager signs on without this host's report, or re-pair it: atem unpair, then atem pair)",
                    failure.ago_ms / 60_000,
                    crate::memory::unlock::shown(failure.why),
                    failure.retry_in_ms.div_ceil(60_000)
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
