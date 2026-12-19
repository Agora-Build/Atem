//! The rotation driver's cred agent requests (the custody plan's row 9),
//! run off the runtime's pass: each [`Job`] on a thread of its own, one at a
//! time (the driver's rule), its reply ([`Done`]) handed back through a
//! channel the pass reads. The pass never waits for the agent: a request
//! the agent takes long over only delays the next one.
//!
//! The agent is the running one ([`RunningAgent`]: `running_agent()`,
//! never started for this, as project scopes' hashes ask it): with none
//! running the host is locked, and a look says so ([`Seen::Absent`]). A
//! look also stats the plain `device_keys` file (custody pending whatever
//! the agent says, row 9's review I2), tells a host paired before custody
//! (`custody::paired_before_custody`, row 13) and reads the Station origin
//! the last complete rotation's copies went to, which the completion's job
//! records (`runtime/custody_station`, [`super::ORIGIN_FILE`]).
use super::driver::{AnswerJob, Done, Job, Look, Refused, Seen};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::Coded;
use std::path::PathBuf;
use std::sync::{Arc, mpsc};

/// Where the agent and the files beside it are found.
pub trait AgentSource: Send + Sync {
    /// The running cred agent (never started for this): `None` when none
    /// runs.
    fn agent(&self) -> Option<Box<dyn CredAgentApi>>;
    /// Its process, by its lock's pid, when known: a new process is read
    /// fully at once.
    fn pid(&self) -> Option<u32>;
    /// Whether the plain `device_keys` file is on disk.
    fn plain_keys(&self) -> bool {
        false
    }
    /// Whether the host was paired before custody
    /// (`custody::paired_before_custody`; the custody plan's row 13).
    fn before_custody(&self) -> bool {
        false
    }
    /// Where the Station origin of the last complete rotation's copies is
    /// recorded (none: not recorded).
    fn origin_file(&self) -> Option<PathBuf> {
        None
    }
}

/// This user's running agent (the runtime's; unit tests give their own).
#[cfg_attr(test, allow(dead_code))]
pub struct RunningAgent {
    /// `cred/agent.lock`.
    pub lock: PathBuf,
    /// `cred/device_keys`, the plain file.
    pub plain: PathBuf,
    /// This profile's cred files (none: none to read).
    pub cred: Option<crate::paths::CredPaths>,
    /// `runtime/custody_station`.
    pub origin: PathBuf,
}

impl AgentSource for RunningAgent {
    fn agent(&self) -> Option<Box<dyn CredAgentApi>> {
        crate::memory::cred_agent::running_agent()
    }

    fn pid(&self) -> Option<u32> {
        (crate::daemon::lock_is_held(&self.lock) == Some(true))
            .then(|| crate::daemon::read_lock_pid(&self.lock))
            .flatten()
    }

    fn plain_keys(&self) -> bool {
        self.plain.symlink_metadata().is_ok()
    }

    fn before_custody(&self) -> bool {
        self.cred
            .as_ref()
            .is_some_and(crate::memory::custody::paired_before_custody)
    }

    fn origin_file(&self) -> Option<PathBuf> {
        Some(self.origin.clone())
    }
}

/// No agent at all (tests that don't give one).
#[cfg(test)]
pub struct NoAgent;

#[cfg(test)]
impl AgentSource for NoAgent {
    fn agent(&self) -> Option<Box<dyn CredAgentApi>> {
        None
    }

    fn pid(&self) -> Option<u32> {
        None
    }
}

/// A given agent (tests: an in-process `CredAgent`), with the plain file
/// and the origin record of a profile when given.
#[cfg(test)]
pub struct Given(pub Arc<dyn CredAgentApi>, pub Option<(PathBuf, PathBuf)>);

#[cfg(test)]
impl AgentSource for Given {
    fn agent(&self) -> Option<Box<dyn CredAgentApi>> {
        Some(Box::new(self.0.clone()))
    }

    fn pid(&self) -> Option<u32> {
        None
    }

    fn plain_keys(&self) -> bool {
        self.1
            .as_ref()
            .is_some_and(|(plain, _)| plain.symlink_metadata().is_ok())
    }

    fn before_custody(&self) -> bool {
        // The profile `cred/device_keys` is in.
        self.1
            .as_ref()
            .and_then(|(plain, _)| plain.parent()?.parent())
            .is_some_and(|profile| {
                crate::memory::custody::paired_before_custody(&crate::paths::CredPaths::in_dir(
                    profile,
                ))
            })
    }

    fn origin_file(&self) -> Option<PathBuf> {
        self.1.as_ref().map(|(_, origin)| origin.clone())
    }
}

/// The jobs' runner: a reply comes back tagged with the generation it was
/// started under, so a driver started afresh (custody stopped and on
/// again) never reads an older one's.
pub struct Jobs {
    source: Arc<dyn AgentSource>,
    tx: mpsc::Sender<(u64, Done)>,
    rx: mpsc::Receiver<(u64, Done)>,
}

impl Jobs {
    pub fn new(source: Arc<dyn AgentSource>) -> Jobs {
        let (tx, rx) = mpsc::channel();
        Jobs { source, tx, rx }
    }

    /// Another agent source (tests).
    #[cfg(test)]
    pub fn set_source(&mut self, source: Arc<dyn AgentSource>) {
        self.source = source;
    }

    /// Runs `job` on a thread of its own.
    pub fn start(&self, generation: u64, job: Job) {
        let source = self.source.clone();
        let tx = self.tx.clone();
        #[cfg(test)]
        let carried = crate::test_profile::carry();
        std::thread::spawn(move || {
            #[cfg(test)]
            let _scope = carried.enter();
            let done = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run(source.as_ref(), job.clone())
            }))
            .unwrap_or_else(|_| failed(&job, "the cred agent request failed"));
            let _ = tx.send((generation, done));
        });
    }

    /// The replies that came, with their generations.
    pub fn take(&self) -> Vec<(u64, Done)> {
        self.rx.try_iter().collect()
    }
}

/// An agent error as the driver reads it: its refusal code, when it names
/// one.
fn refused(error: anyhow::Error) -> Refused {
    Refused {
        code: error.downcast_ref::<Coded>().map(|c| c.code.clone()),
        text: format!("{error:#}"),
    }
}

/// `job` failed as a whole: each part refused with `refusal`.
fn all_refused(job: &Job, seen: Seen, refusal: impl Fn() -> Refused) -> Done {
    match job {
        Job::Look { .. } => Done::Look(Look {
            seen,
            plain_keys: false,
            before_custody: false,
            origin: None,
        }),
        Job::Begin { .. } => Done::Begin(Err(refusal())),
        Job::SealFor(devices) => Done::SealFor(
            devices
                .iter()
                .map(|d| (d.clone(), Err(refusal())))
                .collect(),
        ),
        Job::Answer(answers) => Done::Answer(
            answers
                .iter()
                .map(|a| (a.clone(), Err(refusal())))
                .collect(),
        ),
        Job::Complete { .. } => Done::Complete(Err(refusal())),
    }
}

/// `job` failed as a whole (a panic): each part refused so.
fn failed(job: &Job, why: &str) -> Done {
    all_refused(job, Seen::Failed(why.to_string()), || Refused {
        code: None,
        text: why.to_string(),
    })
}

/// The recorded Station origin (the origin's text, at most 1 KiB); none
/// when absent or unreadable.
fn read_origin(source: &dyn AgentSource) -> Option<String> {
    let bytes = std::fs::read(source.origin_file()?).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let text = text.trim();
    (!text.is_empty() && text.len() <= 1024).then(|| text.to_string())
}

/// Records `origin` as the Station the current key's copies went to.
fn write_origin(source: &dyn AgentSource, origin: &str) {
    let Some(path) = source.origin_file() else {
        return;
    };
    if let Err(error) = crate::daemon::write_private(&path, origin.as_bytes()) {
        eprintln!(
            "atem runtime: unlock custody: {} not written ({error})",
            path.display()
        );
    }
}

/// A look's agent part, with the files beside it.
fn look(source: &dyn AgentSource, seen: Seen) -> Done {
    Done::Look(Look {
        seen,
        plain_keys: source.plain_keys(),
        before_custody: source.before_custody(),
        origin: read_origin(source),
    })
}

/// `job` against the agent `source` finds.
pub fn run(source: &dyn AgentSource, job: Job) -> Done {
    let Some(agent) = source.agent() else {
        return match job {
            Job::Look { .. } => look(source, Seen::Absent),
            // A locked host: its rotation went with the agent.
            other => all_refused(&other, Seen::Absent, || Refused {
                code: Some(crate::memory::cred_keys::CRED_LOCKED.into()),
                text: "the cred agent isn't running (locked)".into(),
            }),
        };
    };
    match job {
        Job::Look { full } => {
            let seen = match agent.status() {
                Err(error) => Seen::Failed(format!("{error:#}")),
                Ok(status) if !status.custody => Seen::NoCustody,
                Ok(status) => Seen::Status {
                    unlocked: status.unlocked,
                    pid: source.pid(),
                    custody: full.then(|| agent.custody_status().map(Box::new).map_err(refused)),
                },
            };
            look(source, seen)
        }
        Job::Begin {
            created_at,
            reason,
            supersede,
        } => Done::Begin(
            if supersede {
                agent.custody_supersede(created_at, reason)
            } else {
                agent.custody_begin(created_at, reason)
            }
            .map_err(refused),
        ),
        Job::SealFor(devices) => Done::SealFor(
            devices
                .into_iter()
                .map(|device| {
                    let sealed = agent.custody_seal_for(&device).map_err(refused);
                    (device, sealed)
                })
                .collect(),
        ),
        Job::Answer(answers) => Done::Answer(
            answers
                .into_iter()
                .map(|a: AnswerJob| {
                    let read = agent
                        .custody_answer(
                            &a.device_id,
                            a.epoch,
                            &a.storage_kid,
                            &a.outcome,
                            a.stored.as_deref(),
                        )
                        .map_err(refused);
                    (a, read)
                })
                .collect(),
        ),
        Job::Complete { excused, origin } => {
            let completed = agent.custody_complete(excused).map_err(refused);
            if completed.is_ok()
                && let Some(origin) = origin
            {
                write_origin(source, &origin);
            }
            Done::Complete(completed)
        }
    }
}
