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

use crate::memory::migration::{Migrated, PassInputs};

use crate::memory::cred_agent::KeyReport;
use crate::runtime::custody::jobs::AgentSource;

/// How often the runtime reads what counts with nothing changed (a moved
/// head, a custodian's put and a migration read it at once): an unlock
/// shows within this.
pub const REFRESH_MS: u64 = 15_000;

/// How long after a migration pass that failed the next one is tried, and
/// how often, while a report left rows, the runtime looks whether a pass
/// could name more (`Migrated::Unchanged` when it couldn't: only the
/// project-name directory is read).
pub const MIGRATION_RETRY_MS: u64 = 10 * 60_000;

/// While a report left rows and nothing a pass names them with changed,
/// a whole pass runs at most this often anyway: a backstop, since each
/// pass reads the whole account.
pub const MIGRATION_BACKSTOP_MS: u64 = 60 * 60_000;

/// What runs this host's migration under the counting `enabling` state
/// (blocking, on a thread of its own), skipped when given the inputs of the
/// last pass that left rows and nothing it could name them with changed
/// (`unchanged`); or why it failed.
pub trait Migrator: Send + Sync {
    fn migrate(&self, unchanged: Option<&PassInputs>) -> Result<Migrated, String>;
}

/// The runtime's migrator: the profile's relay data through the running
/// cred agent (`memory::migration::migrate_and_report`), on a runtime of
/// its own.
pub struct RelayMigrator {
    pub src: crate::profile::Sources,
    pub source: Arc<dyn AgentSource>,
}

impl Migrator for RelayMigrator {
    fn migrate(&self, unchanged: Option<&PassInputs>) -> Result<Migrated, String> {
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
                unchanged,
            ))
            .map_err(|error| format!("{error:#}"))
    }
}

/// No migration (a runtime without a profile, unit tests).
pub struct NoMigrator;

impl Migrator for NoMigrator {
    fn migrate(&self, _: Option<&PassInputs>) -> Result<Migrated, String> {
        Ok(Migrated::Nothing)
    }
}

/// Where a running pass's answer comes.
type PassAnswer = mpsc::Receiver<Result<Migrated, String>>;

/// A pass that is due ([`Migration::due`]): under `kid`, skipped when
/// nothing changed since `unchanged`, at the committed head, with the kids
/// listed there and those the agent holds (what a later pass compares).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    pub kid: String,
    pub unchanged: Option<PassInputs>,
    head: Head,
    listed: Vec<String>,
    held: Vec<String>,
}

/// The last whole pass that left rows: its kid, the head, listed and held
/// kids it ran at, when it ended (host wall ms) and what it named rows
/// with.
struct Left {
    kid: String,
    head: Head,
    listed: Vec<String>,
    held: Vec<String>,
    at: u64,
    inputs: PassInputs,
}

/// The migration's state on the runtime.
pub struct Migration {
    migrator: Arc<dyn Migrator>,
    /// The pass that runs, and its answer when it comes.
    running: Option<(Due, PassAnswer)>,
    /// The last pass that ended: its kid, when (host wall ms), whether it
    /// kept a report.
    last: Option<(String, u64, bool)>,
    /// The last pass that failed, while no later one kept a report: its
    /// kid, when (host wall ms) and why (review 2 of PR B, I3: `atem
    /// status` says so).
    failed: Option<(String, u64, String)>,
    /// The last whole pass whose report left rows.
    left: Option<Left>,
}

impl Migration {
    pub fn new(migrator: Arc<dyn Migrator>) -> Migration {
        Migration {
            migrator,
            running: None,
            last: None,
            failed: None,
            left: None,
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
        self.left = None;
    }

    /// Whether a pass runs now.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// Whether a pass is due under `report` at `now`: the counting state
    /// is `enabling` for the current kid, its `K` held, none running, and
    /// none under this kid ended in the last [`MIGRATION_RETRY_MS`]; and
    /// either no report is served yet, or the one served left rows (under
    /// projects this host couldn't name) and a later pass could make
    /// progress. That is a whole pass when the committed head, the listed
    /// kids or the kids the agent holds moved since the last whole one (a
    /// newly held kid names rows under it), or [`MIGRATION_BACKSTOP_MS`]
    /// after it (or with no record of it, a new runtime's); else one asked
    /// to skip unless the names it names rows with changed (`unchanged`: the
    /// names this host records, the project-name directory's). A report that
    /// left nothing is never run again for its kid while it is served.
    pub fn due(&self, report: &KeyReport, now: u64) -> Option<Due> {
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
        if !ready || recent {
            return None;
        }
        let unchanged = match (&report.migration, &self.left) {
            (Some(_), Some(left))
                if left.kid == kid
                    && left.head == status.head
                    && left.listed == status.listed
                    && left.held == status.held
                    && now < left.at.saturating_add(MIGRATION_BACKSTOP_MS) =>
            {
                Some(left.inputs.clone())
            }
            _ => None,
        };
        Some(Due {
            kid,
            unchanged,
            head: status.head,
            listed: status.listed.clone(),
            held: status.held.clone(),
        })
    }

    /// Starts the pass `due` on a thread of its own.
    pub fn start(&mut self, due: Due) {
        let (tx, rx) = mpsc::channel();
        let migrator = self.migrator.clone();
        if due.unchanged.is_none() {
            log(&format!("a migration pass under {} started", due.kid));
        }
        #[cfg(test)]
        let carried = crate::test_profile::carry();
        let unchanged = due.unchanged.clone();
        std::thread::spawn(move || {
            #[cfg(test)]
            let _scope = carried.enter();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                migrator.migrate(unchanged.as_ref())
            }))
            .unwrap_or_else(|_| Err("the migration pass failed".into()));
            let _ = tx.send(result);
        });
        self.running = Some((due, rx));
    }

    /// A pass that ended since the last poll (at `now`): whether it kept a
    /// report (what counts is read again then).
    pub fn poll(&mut self, now: u64) -> Option<bool> {
        let (due, rx) = self.running.as_ref()?;
        let result = match rx.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err("the migration pass ended".into()),
        };
        let due = due.clone();
        let kid = due.kid.clone();
        self.running = None;
        let failure = result.as_ref().err().cloned();
        let kept = match result {
            Ok(Migrated::Reported { report, inputs }) if report.remaining > 0 => {
                log(&format!(
                    "the migration under {} is read back but for {}; its report is kept, and a pass runs again once this host or the directory knows more names (at most hourly otherwise)",
                    report.kid,
                    left_rows(report.remaining),
                ));
                self.left = Some(Left {
                    kid: kid.clone(),
                    head: due.head,
                    listed: due.listed,
                    held: due.held,
                    at: now,
                    inputs,
                });
                true
            }
            Ok(Migrated::Reported { report, .. }) => {
                log(&format!(
                    "the migration under {} is read back; its report is kept for the managers",
                    report.kid
                ));
                self.left = None;
                true
            }
            // Nothing new to name the rows left with: quiet.
            Ok(Migrated::Unchanged) => false,
            Ok(Migrated::Nothing) => {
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

    /// The listed kids whose `K` the cred agent held at the last read (none
    /// while it is locked or can't be read).
    pub fn held(&self) -> &[String] {
        match &self.report {
            Some(report) if self.unreadable.is_none() => &report.status.held,
            _ => &[],
        }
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
    "the runtime migrates and asks the managers; `atem agent list` starts it";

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
            Some(KeyNeed::On) if asked.is_none() => {
                format!("{kid} (migrated; waiting for a manager's on: {NO_RUNTIME})")
            }
            Some(KeyNeed::On) => {
                format!("{kid} (migrated; waiting for a manager's on)")
            }
            None => match (status.state, failure) {
                (Some(KeyMode::On), _) => format!("{kid} (on)"),
                // A report that left rows: no `on` is asked until none are
                // left (the Station refuses it); a later pass's failure says
                // what to do too.
                (Some(KeyMode::Enabling), _) if left > 0 && asked.is_none() => format!(
                    "{kid} (migrated but for {}; a manager's on waits until none are left: {NO_RUNTIME})",
                    left_rows(left)
                ),
                (Some(KeyMode::Enabling), Some(failure)) if left > 0 => format!(
                    "{kid} (migrated but for {}; a manager's on waits until none are left; the last pass failed {} min ago: {}; tried again in {} min)",
                    left_rows(left),
                    failure.ago_ms / 60_000,
                    crate::memory::unlock::shown(failure.why),
                    failure.retry_in_ms.div_ceil(60_000)
                ),
                (Some(KeyMode::Enabling), None) if left > 0 => format!(
                    "{kid} (migrated but for {}; a manager's on waits until none are left)",
                    left_rows(left)
                ),
                (Some(KeyMode::Enabling), _) if asked.is_none() => {
                    format!("{kid} (a migration to it is due: {NO_RUNTIME})")
                }
                (Some(KeyMode::Enabling), Some(failure)) => format!(
                    "{kid} (migrating to it; the last pass failed {} min ago: {}; tried again in {} min; if it keeps failing, re-pair it: atem unpair, then atem pair)",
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
