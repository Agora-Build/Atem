//! The host's lock state, the `cred` its native members read
//! (designs/credentials.md "Lock states", "Unlock", "A removed host"): the
//! one place that holds it, and the only one that changes it.
//!
//! Whether the keys are open, and for whom, is the cred agent's answer. What
//! keeps them shut over a restart is `cred/host_lock.json`
//! (`memory::host_lock`). A [`Turn`] brings the two together off the
//! runtime's pass, one at a time: it applies the lock statements given to
//! the holder, locks the agent when its keys may not be open, ends what it
//! serves for sessions that ended, and says what is so then. One runs every
//! [`LOOK_EVERY`], and at once when something is asked of the holder.
//!
//! The keys may not be open:
//! - while the newest lock statement has `locked` set;
//! - after `atem cred lock`, until a grant for the whole host;
//! - on a host that was removed, and once when Station refuses it;
//! - for some sessions only, once the runtime starts: a restart ends them.
//!
//! Keys open for the whole host stay open over a restart of the runtime
//! alone: the cred agent outlives it.
//!
//! A host that was removed also deletes what `memory::removed_host` says,
//! until that succeeded once since the runtime started.
use super::custody::jobs::AgentSource;
use crate::creds::{names, tools};
use crate::memory::cred_agent::Opening;
use crate::memory::host_lock::{self, Applied, InForce, KeptLock};
use crate::paths::CredPaths;
use atem_client::account_key::SignedStatement;
use atem_client::credentials::{RefusalClass, verify_host_lock_for_host};
use atem_client::membership::Membership;
use atem_client::session::creds::{
    CredCause, CredState, DefaultScope, HostDefault, HostTools, LockState,
};
use std::collections::BTreeSet;
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

/// How often the cred agent is looked at when nothing asks for it.
pub const LOOK_EVERY: Duration = Duration::from_secs(1);

fn log(line: &str) {
    eprintln!("atem runtime: lock state: {line}");
}

/// Who gave a lock statement and waits for its answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// A channel's request, by its `id`.
    Channel { attachment: String, re: String },
    /// A client of the runtime: a read that found one at the Station.
    Client(u64),
}

/// What became of a lock statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// The counter of the newest one applied: this one's, or a newer one's.
    Counter(u64),
    /// The shared core's refusal, in words.
    Refused(String),
    /// It couldn't be written to this host's disk. With `locked` set the
    /// keys are locked all the same.
    NotKept,
}

/// What the holder judges by at one pass.
pub struct Facts<'a> {
    /// The committed device list.
    pub list: &'a Membership,
    pub host_id: &'a str,
    /// This host was removed by its own `remove_host`.
    pub removed: bool,
    /// Whether a session runs.
    pub runs: &'a dyn Fn(&str) -> bool,
    /// The host's clock, ms.
    pub now: u64,
    pub at: Instant,
}

/// What a finished turn changed, for the runtime to act on.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Passed {
    pub answers: Vec<(Caller, Answer)>,
    /// The keys were open and aren't now: the sessions' key proxies drop
    /// what they hold.
    pub shut: bool,
    /// A manager, the removal or Station's refusal locked the host: no
    /// unlock that was open goes on. The copy of a lock by command ends none.
    pub ends_unlocks: bool,
    /// The host starts, Locked: the runtime did, or the cred agent lost its
    /// keys.
    pub started: bool,
}

/// The state and what began it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Standing {
    state: LockState,
    since: u64,
    cause: CredCause,
    by: Option<String>,
}

impl Standing {
    fn locked(cause: CredCause, since: u64) -> Standing {
        Standing {
            state: LockState::Locked,
            since,
            cause,
            by: None,
        }
    }

    fn of(kept: InForce) -> Standing {
        match kept {
            InForce::Command { since } => Standing::locked(CredCause::Command, since),
            InForce::Manager { since, by } => Standing {
                by: Some(by),
                ..Standing::locked(CredCause::Manager, since)
            },
        }
    }

    fn open(open: &Opening) -> Standing {
        Standing {
            state: match &open.sessions {
                None => LockState::Unlocked,
                Some(ids) => LockState::Session {
                    sessions: ids.iter().cloned().collect(),
                },
            },
            since: open.since,
            cause: CredCause::Grant,
            by: open.by.clone(),
        }
    }

    fn is_open(&self) -> bool {
        self.state != LockState::Locked
    }
}

/// What was asked of the holder and no turn has done yet.
#[derive(Debug, Clone, Copy, Default)]
struct Wants {
    /// Station refused this host.
    refused: bool,
    /// The credential keys opened here go.
    forget: bool,
}

/// The holder (see the module docs).
pub struct Holder {
    source: Arc<dyn AgentSource>,
    paths: Option<CredPaths>,
    standing: Standing,
    /// What the last turn found in `cred/host_lock.json`.
    kept: KeptLock,
    defaults: Vec<names::HostDefault>,
    tools: HostTools,
    /// No turn has finished since the runtime started.
    starting: bool,
    /// What a removed host deletes is deleted, since the runtime started.
    deleted: bool,
    statements: Vec<(SignedStatement, Option<Caller>)>,
    /// One was given, and no turn has judged them all and looked since:
    /// `kept` may not have it.
    judging: bool,
    /// Of statements judged: given once the cred agent is known to hold
    /// what they allow.
    answers: Vec<(Caller, Answer)>,
    wants: Wants,
    /// The turn under way, and what it was given of `wants`.
    turn: Option<(mpsc::Receiver<Turned>, Wants)>,
    due: Instant,
    /// The last failure said in runtime.log (once while it lasts).
    failed: Option<String>,
}

impl Holder {
    /// A host that starts is Locked, since `now` (the host's clock, ms) or
    /// by the lock it keeps.
    pub fn new(source: Arc<dyn AgentSource>, paths: Option<CredPaths>, now: u64) -> Holder {
        let kept = paths.as_ref().map(host_lock::load).unwrap_or_default();
        let start = || Standing::locked(CredCause::Start, now);
        Holder {
            source,
            paths,
            standing: kept.in_force().map_or_else(start, Standing::of),
            kept,
            defaults: Vec::new(),
            tools: HostTools::default(),
            starting: true,
            deleted: false,
            statements: Vec::new(),
            judging: false,
            answers: Vec::new(),
            wants: Wants::default(),
            turn: None,
            due: Instant::now(),
            failed: None,
        }
    }

    /// A lock statement for this host, over a channel (`from`) or as
    /// Station keeps it.
    pub fn statement(&mut self, signed: SignedStatement, from: Option<Caller>) {
        self.statements.push((signed, from));
        self.judging = true;
        self.look_now();
    }

    /// Station refused this host.
    pub fn refused(&mut self) {
        self.wants.refused = true;
        self.look_now();
    }

    /// The credential keys opened here go: this host left a group, or a
    /// session ended.
    pub fn forget(&mut self) {
        self.wants.forget = true;
        self.look_now();
    }

    /// Something changed what a turn would find.
    pub fn look_now(&mut self) {
        self.due = Instant::now();
    }

    /// The keys are open for everyone.
    pub fn unlocked(&self) -> bool {
        self.standing.state == LockState::Unlocked
    }

    /// The host may ask for its unlock by itself (designs/credentials.md
    /// "Unlock", "Automatic unlock"): it is Locked since it started, known
    /// from a look at the cred agent, and no lock forbids it, nor may a
    /// statement that is being judged.
    pub fn may_ask(&self) -> bool {
        !self.starting
            && !self.judging
            && self.standing.state == LockState::Locked
            && self.standing.cause == CredCause::Start
            && self.auto()
    }

    /// Every statement given was judged, and [`Holder::locked_by_manager`]
    /// says what they came to.
    pub fn judged(&self) -> bool {
        !self.judging
    }

    /// The newest statement applied has `locked` set.
    pub fn locked_by_manager(&self) -> bool {
        self.kept.locked_by().is_some()
    }

    /// No lock by hand, nor the off switch, keeps the host from asking for
    /// its unlock by itself.
    pub fn auto(&self) -> bool {
        self.kept.auto()
    }

    /// The state as a native member reads it; a default of a session that
    /// doesn't run is left out.
    pub fn cred(&self, runs: &dyn Fn(&str) -> bool) -> CredState {
        let mut defaults: Vec<HostDefault> = self
            .defaults
            .iter()
            .filter(|d| d.session_id.as_deref().is_none_or(runs))
            .map(|d| HostDefault {
                service: d.service.clone(),
                reference: d.reference.clone(),
                scope: match d.target() {
                    names::Target::Host => DefaultScope::Host,
                    names::Target::Group(group_id) => DefaultScope::Group { group_id },
                    names::Target::Session(session_id) => DefaultScope::Session { session_id },
                },
            })
            .collect();
        defaults.sort_by_cached_key(|d| {
            let id = match &d.scope {
                DefaultScope::Host => String::new(),
                DefaultScope::Group { group_id: id } | DefaultScope::Session { session_id: id } => {
                    id.clone()
                }
            };
            (d.service.to_ascii_lowercase(), id)
        });
        let state = |defaults| CredState {
            state: self.standing.state.clone(),
            since: self.standing.since,
            cause: self.standing.cause,
            by: self.standing.by.clone(),
            lock: self
                .kept
                .counter()
                .min(atem_client::canonical::MAX_SAFE_INTEGER),
            defaults,
            tools: Some(self.tools.clone()),
        };
        // Defaults the reader's rules refuse (a file edited by hand, or too
        // many for the state's bound) never keep the state from being told.
        CredState::new(state(defaults)).unwrap_or_else(|_| state(Vec::new()))
    }

    /// One pass: what the finished turn found, then the next one when due.
    pub fn pass(&mut self, facts: &Facts<'_>) -> Passed {
        let mut passed = Passed::default();
        if let Some((turn, given)) = &self.turn {
            let given = *given;
            match turn.try_recv() {
                Ok(turned) => {
                    self.turn = None;
                    self.finished(turned, given, facts.now, &mut passed);
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.turn = None;
                    self.again(given, "a look at the cred agent ended early".into());
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        // Paired again: the next removal deletes again.
        self.deleted &= facts.removed;
        if self.turn.is_none() && facts.at >= self.due {
            self.due = facts.at + LOOK_EVERY;
            self.begin(facts);
        }
        passed
    }

    fn begin(&mut self, facts: &Facts<'_>) {
        let statements = std::mem::take(&mut self.statements);
        let wants = std::mem::take(&mut self.wants);
        let ended = match &self.standing.state {
            LockState::Session { sessions } => sessions
                .iter()
                .filter(|id| !(facts.runs)(id))
                .cloned()
                .collect(),
            _ => BTreeSet::new(),
        };
        let turn = Turn {
            source: self.source.clone(),
            paths: self.paths.clone(),
            account: facts.list.account_id().to_string(),
            list: (!statements.is_empty()).then(|| facts.list.clone()),
            host_id: facts.host_id.to_string(),
            statements,
            command_since: self.kept.command_since,
            starting: self.starting,
            removed: facts.removed,
            delete: facts.removed && !self.deleted,
            wants,
            ended,
        };
        let (tx, rx) = mpsc::channel();
        self.turn = Some((rx, wants));
        std::thread::spawn(move || {
            let _ = tx.send(turn.run());
        });
    }

    /// `given` wasn't done: the next turn does it.
    fn again(&mut self, given: Wants, why: String) {
        self.wants.refused |= given.refused;
        self.wants.forget |= given.forget;
        self.failing(Some(why));
    }

    /// What fails at the last turn, if anything.
    fn failing(&mut self, why: Option<String>) {
        if let Some(why) = why
            .as_ref()
            .filter(|why| self.failed.as_ref() != Some(*why))
        {
            log(why);
        }
        self.failed = why;
    }

    fn finished(&mut self, turned: Turned, given: Wants, now: u64, passed: &mut Passed) {
        self.answers.extend(turned.answers);
        let found = match turned.found {
            Ok(found) => found,
            Err(why) => return self.again(given, why),
        };
        passed.answers = std::mem::take(&mut self.answers);
        // Another statement than the last turn's locks this host.
        let locks = found.kept.locked_by().is_some() && found.kept.counter() != self.kept.counter();
        // While `atem cred lock` holds the host and no statement does, it is
        // that lock's copy, which a manager's app signs by itself: the unlock
        // asked for since goes on. A manager's own lock then looks the same;
        // no grant opens the keys before a newer statement clears it.
        let copy = self.standing.cause == CredCause::Command && self.kept.locked_by().is_none();
        passed.ends_unlocks = (locks && !copy) || found.out;
        let next = self.after(&found, locks, now);
        passed.shut = !next.is_open() && (self.standing.is_open() || found.locked);
        passed.started = !next.is_open()
            && next.cause == CredCause::Start
            && (self.starting || self.standing.is_open());
        self.starting = false;
        self.judging = !self.statements.is_empty();
        self.kept = found.kept;
        self.defaults = found.defaults;
        self.tools = found.tools;
        self.deleted |= matches!(found.deletion, Some(Ok(())));
        self.failing(found.deletion.and_then(Result::err));
        if next != self.standing {
            log(&line(&next));
            self.standing = next;
        }
    }

    /// The state after a turn that found `found`; `locks`: a manager locked
    /// this host since the turn before.
    fn after(&self, found: &Found, locks: bool, now: u64) -> Standing {
        let was = &self.standing;
        if let Some(open) = &found.open {
            return Standing::open(open);
        }
        if found.out {
            return match was.cause {
                CredCause::Removed => was.clone(),
                _ => Standing::locked(CredCause::Removed, now),
            };
        }
        // A lock by command stays one when a manager's app signs a
        // statement for it.
        if let Some(lock) = found.kept.by_manager()
            && locks
            && was.cause != CredCause::Command
        {
            return Standing::of(lock);
        }
        let command = found.kept.command_since;
        if let Some(since) = command
            && (command != self.kept.command_since || (was.is_open() && found.locked))
        {
            return Standing::of(InForce::Command { since });
        }
        match (was.is_open(), found.session_end) {
            (true, true) => Standing::locked(CredCause::SessionEnd, now),
            // The agent went away with its keys.
            (true, false) => Standing::locked(CredCause::Start, now),
            (false, _) => was.clone(),
        }
    }
}

/// A state in one line, for runtime.log.
fn line(standing: &Standing) -> String {
    let what = match &standing.state {
        LockState::Locked => "locked".to_string(),
        LockState::Unlocked => "unlocked".to_string(),
        LockState::Session { sessions } => format!("open for session {}", sessions.join(", ")),
    };
    let by = standing.by.as_ref().map(|by| format!(" by {by}"));
    format!(
        "{what} (cause: {}{})",
        standing.cause.as_str(),
        by.unwrap_or_default()
    )
}

/// One turn's work (see the module docs), off the pass.
struct Turn {
    source: Arc<dyn AgentSource>,
    paths: Option<CredPaths>,
    account: String,
    /// The committed list the statements are judged at.
    list: Option<Membership>,
    host_id: String,
    statements: Vec<(SignedStatement, Option<Caller>)>,
    /// The lock by command the last turn found.
    command_since: Option<u64>,
    starting: bool,
    removed: bool,
    /// What a removed host deletes is still to be deleted.
    delete: bool,
    wants: Wants,
    /// Sessions the agent serves that ended.
    ended: BTreeSet<String>,
}

struct Turned {
    answers: Vec<(Caller, Answer)>,
    found: Result<Found, String>,
}

struct Found {
    open: Option<Opening>,
    kept: KeptLock,
    defaults: Vec<names::HostDefault>,
    tools: HostTools,
    /// This turn locked keys that were open.
    locked: bool,
    /// The last session the keys were open for ended.
    session_end: bool,
    /// This host was removed, or Station refused it.
    out: bool,
    /// What became of a removed host's deletion, when it was to be done.
    deletion: Option<Result<(), String>>,
}

impl Turn {
    fn run(mut self) -> Turned {
        let mut kept = self.paths.as_ref().map(host_lock::load).unwrap_or_default();
        let mut answers = Vec::new();
        for (signed, from) in std::mem::take(&mut self.statements) {
            let answer = self.apply(signed, &mut kept);
            match from {
                Some(caller) => answers.push((caller, answer)),
                None => {
                    if let Answer::Refused(why) = answer {
                        log(&format!("Station's lock statement is refused: {why}"));
                    }
                }
            }
        }
        Turned {
            answers,
            found: self.look(kept),
        }
    }

    /// Judges one statement at the committed list and keeps it.
    fn apply(&self, signed: SignedStatement, kept: &mut KeptLock) -> Answer {
        let Some(list) = &self.list else {
            return Answer::Refused("no device list".into());
        };
        let judged = verify_host_lock_for_host(
            list,
            &signed.statement,
            &signed.signature,
            &self.host_id,
            kept.counter(),
        );
        let statement = match judged {
            Ok(statement) => statement,
            Err(refusal) if refusal.class == RefusalClass::CounterRefused => {
                return Answer::Counter(kept.counter());
            }
            Err(refusal) => return Answer::Refused(refusal.reason),
        };
        let counter = statement.counter;
        kept.applied = Some(Applied {
            statement,
            signed,
            at: crate::session_protocol::membership::host_now().wall_ms,
        });
        let Some(paths) = &self.paths else {
            return Answer::Counter(counter);
        };
        let applied = kept.applied.clone();
        match host_lock::update(paths, |file| file.applied = applied) {
            Ok(now) => {
                *kept = now;
                Answer::Counter(counter)
            }
            Err(error) => {
                log(&format!("a lock statement couldn't be kept: {error:#}"));
                Answer::NotKept
            }
        }
    }

    /// Brings the agent to what `kept` allows, and says what is so then.
    fn look(&self, mut kept: KeptLock) -> Result<Found, String> {
        let out = self.removed || self.wants.refused;
        let (mut locked, mut session_end) = (false, false);
        let agent = self.source.agent();
        let said = |error: anyhow::Error| format!("the cred agent: {error:#}");
        let mut open = match &agent {
            None => None,
            Some(agent) => {
                let status = agent.status().map_err(said)?;
                // An agent of another build doesn't say since when.
                let untold = Opening {
                    since: 0,
                    by: None,
                    sessions: None,
                };
                status.unlocked.then(|| status.open.unwrap_or(untold))
            }
        };
        // Read after the agent: a grant for the whole host removes the lock
        // by command before the agent opens the keys. One it left opens them
        // for sessions only.
        if let Some(paths) = &self.paths {
            kept.command_since = host_lock::load(paths).command_since;
        }
        if let (Some(agent), Some(held)) = (&agent, &mut open) {
            let may_not = out
                || kept.locked_by().is_some()
                || (kept.command_since.is_some()
                    && (held.sessions.is_none() || kept.command_since != self.command_since))
                || (self.starting && held.sessions.is_some());
            if may_not {
                agent.lock_and_stop().map_err(said)?;
                locked = true;
                open = None;
            } else if let Some(served) = &mut held.sessions {
                for id in &self.ended {
                    if served.remove(id) {
                        agent.session_ended(id).map_err(said)?;
                    }
                }
                if served.is_empty() {
                    session_end = true;
                    open = None;
                }
            }
        }
        if let (Some(agent), true, true) = (&agent, self.wants.forget, open.is_some()) {
            agent.cred_forget().map_err(said)?;
        }
        let paths = self.paths.as_ref();
        let deletion = paths.filter(|_| self.delete).map(|paths| {
            crate::memory::removed_host::delete(paths).map_err(|error| format!("{error:#}"))
        });
        // A file that doesn't read is `atem cred default`'s to say.
        let defaults = paths
            .and_then(|paths| names::defaults(paths, &self.account).ok())
            .unwrap_or_default();
        let tools = paths
            .map(|paths| tools::kept(paths, &self.account).told())
            .unwrap_or_default();
        Ok(Found {
            open,
            kept,
            defaults,
            tools,
            locked,
            session_end,
            out,
            deletion,
        })
    }
}

#[cfg(test)]
#[path = "lock_state_tests.rs"]
mod tests;
