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
use crate::memory::crypto::{HeldPlain, RelayHead};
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
/// or why it failed; and, after a pass that held rows for the owner, the
/// read-only check whether the relay moved past where it read
/// (`relay_moved`, re-review 2 of PR B, I-1 (b)).
pub trait Migrator: Send + Sync {
    fn migrate(&self) -> Result<Option<Migrated>, String>;
    fn relay_moved(&self, since: &RelayHead) -> Result<bool, String>;
}

/// The runtime's migrator: the profile's relay data through the running
/// cred agent (`memory::migration::migrate_and_report`), on a runtime of
/// its own.
pub struct RelayMigrator {
    pub src: crate::profile::Sources,
    pub source: Arc<dyn AgentSource>,
}

impl RelayMigrator {
    /// `work` with the running agent and the paired Astation's id, on a
    /// runtime of its own.
    fn run<T>(
        &self,
        work: impl AsyncFnOnce(
            String,
            Arc<dyn crate::memory::cred_agent::CredAgentApi>,
        ) -> anyhow::Result<T>,
    ) -> Result<T, String> {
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
            .block_on(work(paired.astation_id, agent))
            .map_err(|error| format!("{error:#}"))
    }
}

impl Migrator for RelayMigrator {
    fn migrate(&self) -> Result<Option<Migrated>, String> {
        self.run(async |astation_id, agent| {
            crate::memory::migration::migrate_and_report(&astation_id, &self.src, agent).await
        })
    }

    fn relay_moved(&self, since: &RelayHead) -> Result<bool, String> {
        self.run(async |astation_id, agent| {
            crate::memory::migration::relay_moved(&astation_id, &self.src, agent, since).await
        })
    }
}

/// No migration (a runtime without a profile, unit tests).
pub struct NoMigrator;

impl Migrator for NoMigrator {
    fn migrate(&self) -> Result<Option<Migrated>, String> {
        Ok(None)
    }

    fn relay_moved(&self, _since: &RelayHead) -> Result<bool, String> {
        Ok(false)
    }
}

/// What could change a held pass's outcome, as the agent says it (re-review
/// 2 of PR B, I-1 (b)): the committed head (the list, a `k_backup`), the
/// listed and retired kids (the floor, the book), the counting state, the
/// keys held and whether the agent is locked, and what it knows of the
/// account's keys before the current one. Any change runs a full pass again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassInputs {
    head: Head,
    listed: Vec<String>,
    retired: Vec<String>,
    state: Option<KeyMode>,
    held: Vec<String>,
    locked: bool,
    history: crate::memory::cred_agent::KeyHistory,
}

impl PassInputs {
    pub fn of(report: &KeyReport) -> PassInputs {
        let status = &report.status;
        PassInputs {
            head: status.head,
            listed: status.listed.clone(),
            retired: status.retired.clone(),
            state: status.state,
            held: status.held.clone(),
            locked: status.locked,
            history: report.history,
        }
    }
}

/// What is due under the current kid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Due {
    /// A full migration pass.
    Pass(String),
    /// The read-only check whether the relay moved past where the last
    /// (held) pass read.
    Check(String, RelayHead),
}

/// A pass held rows for the owner, while nothing since kept a report.
#[derive(Debug, Clone, PartialEq, Eq)]
struct HeldWait {
    kid: String,
    held: HeldPlain,
    /// Where it read the relay to.
    head: RelayHead,
    /// What counted when it started: a change runs a pass at once.
    inputs: PassInputs,
    /// When the relay was last found where the pass read it (host wall ms).
    checked_at: u64,
    /// A check found the relay moved: a pass is due.
    moved: bool,
}

/// What runs now.
enum Running {
    Pass(mpsc::Receiver<Result<Option<Migrated>, String>>, PassInputs),
    Check(mpsc::Receiver<Result<bool, String>>),
}

/// The migration's state on the runtime.
pub struct Migration {
    migrator: Arc<dyn Migrator>,
    /// The kid a pass or a check runs under, and its answer when it comes.
    running: Option<(String, Running)>,
    /// The last pass that ended with nothing to do: its kid and when (host
    /// wall ms), so another isn't run at once.
    idle: Option<(String, u64)>,
    /// The last pass that failed, while no later one kept a report or held
    /// rows: its kid, when (host wall ms) and why (`atem status`).
    failed: Option<(String, u64, String)>,
    /// The last pass that held rows for the owner, kept beside a later
    /// failure (re-review 2 of PR B, N-1), until a pass reports.
    held: Option<HeldWait>,
}

impl Migration {
    pub fn new(migrator: Arc<dyn Migrator>) -> Migration {
        Migration {
            migrator,
            running: None,
            idle: None,
            failed: None,
            held: None,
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

    /// What the last pass under `kid` held without a report, and when the
    /// relay was last found where it read (host wall ms; the next check is
    /// [`MIGRATION_RETRY_MS`] after).
    pub fn held(&self, kid: &str) -> Option<(u64, HeldPlain)> {
        self.held
            .as_ref()
            .filter(|wait| wait.kid == kid)
            .map(|wait| (wait.checked_at, wait.held))
    }

    /// Forgets the passes' outcomes (a new host identity): a pass running
    /// goes on, its answer the new identity's to read (review of PR B,
    /// N-2).
    pub fn forget(&mut self) {
        self.idle = None;
        self.failed = None;
        self.held = None;
    }

    /// Whether a pass or a check runs now.
    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    /// What is due under `report` at `now`, if the counting state is
    /// `enabling` for the current kid, its `K` held, no report served yet
    /// and nothing running:
    /// - after a failure, a pass once [`MIGRATION_RETRY_MS`] passed;
    /// - after a pass that held rows for the owner (re-review 2 of PR B,
    ///   I-1 (b)), a pass at once when what counts changed since it started
    ///   (`PassInputs`) or a check found the relay moved; else the
    ///   read-only check every [`MIGRATION_RETRY_MS`]; never a full pass on
    ///   the timer alone;
    /// - else a pass, unless one under this kid found nothing to do in the
    ///   last [`MIGRATION_RETRY_MS`].
    ///
    /// A pass that kept a report is never run again for its kid while the
    /// report is served.
    pub fn due(&self, report: &KeyReport, now: u64) -> Option<Due> {
        let status = &report.status;
        let kid = status.current_kid.clone()?;
        let ready = status.state == Some(KeyMode::Enabling)
            && !status.locked
            && status.held.contains(&kid)
            && report.migration.is_none()
            && self.running.is_none();
        if !ready {
            return None;
        }
        let since = |at: u64| now < at.saturating_add(MIGRATION_RETRY_MS);
        if let Some((failed, at, _)) = &self.failed
            && *failed == kid
        {
            return (!since(*at)).then_some(Due::Pass(kid));
        }
        if let Some(wait) = self.held.as_ref().filter(|wait| wait.kid == kid) {
            if wait.moved || wait.inputs != PassInputs::of(report) {
                return Some(Due::Pass(kid));
            }
            return (!since(wait.checked_at)).then_some(Due::Check(kid, wait.head));
        }
        if self
            .idle
            .as_ref()
            .is_some_and(|(idle, at)| *idle == kid && since(*at))
        {
            return None;
        }
        Some(Due::Pass(kid))
    }

    /// Starts what is due, on a thread of its own (`report`: what counts
    /// as it starts).
    pub fn start(&mut self, due: Due, report: &KeyReport) {
        #[cfg(test)]
        let carried = crate::test_profile::carry();
        let migrator = self.migrator.clone();
        let (kid, running) = match due {
            Due::Pass(kid) => {
                let (tx, rx) = mpsc::channel();
                log(&format!("a migration pass under {kid} started"));
                std::thread::spawn(move || {
                    #[cfg(test)]
                    let _scope = carried.enter();
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        migrator.migrate()
                    }))
                    .unwrap_or_else(|_| Err("the migration pass failed".into()));
                    let _ = tx.send(result);
                });
                (kid, Running::Pass(rx, PassInputs::of(report)))
            }
            Due::Check(kid, head) => {
                let (tx, rx) = mpsc::channel();
                std::thread::spawn(move || {
                    #[cfg(test)]
                    let _scope = carried.enter();
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        migrator.relay_moved(&head)
                    }))
                    .unwrap_or_else(|_| Err("the relay check failed".into()));
                    let _ = tx.send(result);
                });
                (kid, Running::Check(rx))
            }
        };
        self.running = Some((kid, running));
    }

    /// A pass or check that ended since the last poll (at `now`): whether
    /// a pass kept a report (what counts is read again then).
    pub fn poll(&mut self, now: u64) -> Option<bool> {
        let (kid, running) = self.running.as_ref()?;
        let kid = kid.clone();
        match running {
            Running::Check(rx) => {
                let result = match rx.try_recv() {
                    Ok(result) => result,
                    Err(mpsc::TryRecvError::Empty) => return None,
                    Err(mpsc::TryRecvError::Disconnected) => Err("the relay check ended".into()),
                };
                self.running = None;
                if let Some(wait) = self.held.as_mut().filter(|wait| wait.kid == kid) {
                    match result {
                        Ok(true) => {
                            log(&format!(
                                "the relay moved past what the held pass under {kid} read: a pass is due"
                            ));
                            wait.moved = true;
                        }
                        Ok(false) => wait.checked_at = now,
                        Err(why) => {
                            log(&format!(
                                "the relay check under {kid} failed ({why}); tried again in {} minutes",
                                MIGRATION_RETRY_MS / 60_000
                            ));
                            wait.checked_at = now;
                        }
                    }
                }
                Some(false)
            }
            Running::Pass(rx, inputs) => {
                let result = match rx.try_recv() {
                    Ok(result) => result,
                    Err(mpsc::TryRecvError::Empty) => return None,
                    Err(mpsc::TryRecvError::Disconnected) => Err("the migration pass ended".into()),
                };
                let inputs = inputs.clone();
                self.running = None;
                Some(self.ended(kid, now, inputs, result))
            }
        }
    }

    /// A pass under `kid` that started under `inputs` ended at `now`.
    fn ended(
        &mut self,
        kid: String,
        now: u64,
        inputs: PassInputs,
        result: Result<Option<Migrated>, String>,
    ) -> bool {
        match result {
            Ok(Some(Migrated::Reported(report))) => {
                log(&format!(
                    "the migration under {} is read back; its report is kept for the managers",
                    report.kid
                ));
                self.failed = None;
                self.held = None;
                true
            }
            Ok(Some(Migrated::Held { held, head })) => {
                log(&format!(
                    "the migration under {kid} held {} row(s) or field(s) the relay served in plain text, with no evidence the account was encrypted before: no report is kept; the owner decides in Astation{}; the relay is checked again in {} minutes, and a pass runs again when it or what counts moves",
                    held.total(),
                    if held.vaults_waiting > 0 {
                        format!(
                            "; {} vault(s) wait whole for a plain summary, {} sealed entr(y/ies) still under the old key (signing on without this host's report would lose them)",
                            held.vaults_waiting, held.waiting_sealed
                        )
                    } else {
                        String::new()
                    },
                    MIGRATION_RETRY_MS / 60_000
                ));
                self.failed = None;
                self.held = Some(HeldWait {
                    kid,
                    held,
                    head,
                    inputs,
                    checked_at: now,
                    moved: false,
                });
                false
            }
            Ok(None) => {
                log(&format!("no migration under {kid} was due"));
                self.idle = Some((kid, now));
                false
            }
            Err(why) => {
                log(&format!(
                    "the migration pass under {kid} failed ({why}); tried again in {} minutes",
                    MIGRATION_RETRY_MS / 60_000
                ));
                self.failed = Some((kid, now, why));
                false
            }
        }
    }

    /// Whether a pass or check runs now (tests).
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
    /// What an earlier pass held for the owner, kept beside the failure
    /// (re-review 2 of PR B, N-1: still said).
    pub held: Option<HeldPlain>,
}

/// How the runtime's last migration pass under the current kid ended
/// without a report, for `atem status`.
pub enum PassNote<'a> {
    Failed(PassFailure<'a>),
    /// It held plain rows with no evidence the account was encrypted
    /// before (re-review of PR B, I-1 (a)): what, and when it checks again
    /// (ms).
    Held {
        held: HeldPlain,
        retry_in_ms: u64,
    },
}

/// What a pass held for the owner, as `atem status` says it: the plain
/// items, and the vaults that wait whole with their sealed entries, which
/// signing `on` without this host's report would lose (re-review 2 of PR B,
/// M-3).
fn held_text(held: &HeldPlain, retry_in_ms: Option<u64>) -> String {
    let rows = held.total();
    let mut text = format!(
        "{rows} item{} the relay served in plain text {} held, never sealed or applied to agents: this host has no sign the account was encrypted before, so they may be its legacy rows, and it keeps no migration report meanwhile; the owner decides in Astation (#130's quarantine)",
        if rows == 1 { "" } else { "s" },
        if rows == 1 { "is" } else { "are" },
    );
    if held.vaults_waiting > 0 {
        text.push_str(&format!(
            "; {} vault{} wait{} whole for a plain summary, so {} sealed entr{} stay{} under the old key until then: a manager signing on without this host's report would lose {}",
            held.vaults_waiting,
            if held.vaults_waiting == 1 { "" } else { "s" },
            if held.vaults_waiting == 1 { "s" } else { "" },
            held.waiting_sealed,
            if held.waiting_sealed == 1 { "y" } else { "ies" },
            if held.waiting_sealed == 1 { "s" } else { "" },
            if held.waiting_sealed == 1 { "it" } else { "them" },
        ));
    }
    if let Some(retry_in_ms) = retry_in_ms {
        text.push_str(&format!(
            "; checked again in {} min",
            retry_in_ms.div_ceil(60_000)
        ));
    }
    text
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
                    "{kid} (migrating to it; the last pass failed {} min ago: {}; tried again in {} min; if it keeps failing, a manager signs on without this host's report, or re-pair it: atem unpair, then atem pair{})",
                    failure.ago_ms / 60_000,
                    crate::memory::unlock::shown(failure.why),
                    failure.retry_in_ms.div_ceil(60_000),
                    failure
                        .held
                        .map(|held| format!("; the pass before it: {}", held_text(&held, None)))
                        .unwrap_or_default()
                ),
                (Some(KeyMode::Enabling), Some(PassNote::Held { held, retry_in_ms })) => {
                    format!(
                        "{kid} (migrating to it; {})",
                        held_text(&held, Some(retry_in_ms))
                    )
                }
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
