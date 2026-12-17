//! The rotation driver's cred agent requests (the custody plan's row 9),
//! run off the runtime's pass: each [`Job`] on a thread of its own, one at a
//! time (the driver's rule), its reply ([`Done`]) handed back through a
//! channel the pass reads. The pass never waits for the agent: a request
//! the agent takes long over only delays the next one.
//!
//! The agent is the running one ([`RunningAgent`]: `running_agent()`,
//! never started for this, as project scopes' hashes ask it): with none
//! running the host is locked, and a look says so ([`Seen::Absent`]).
use super::driver::{AnswerJob, Done, Job, Refused, Seen};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::Coded;
use std::sync::{Arc, mpsc};

/// Where the agent is found.
pub trait AgentSource: Send + Sync {
    /// The running cred agent (never started for this): `None` when none
    /// runs.
    fn agent(&self) -> Option<Box<dyn CredAgentApi>>;
    /// Its process, by its lock's pid, when known: a new process unlocked
    /// is an unlock.
    fn pid(&self) -> Option<u32>;
}

/// This user's running agent (the runtime's; unit tests give their own).
#[cfg_attr(test, allow(dead_code))]
pub struct RunningAgent {
    /// `cred/agent.lock`.
    pub lock: std::path::PathBuf,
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

/// A given agent (tests: an in-process `CredAgent`).
#[cfg(test)]
pub struct Given(pub Arc<dyn CredAgentApi>);

#[cfg(test)]
impl AgentSource for Given {
    fn agent(&self) -> Option<Box<dyn CredAgentApi>> {
        Some(Box::new(self.0.clone()))
    }

    fn pid(&self) -> Option<u32> {
        None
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

/// `job` failed as a whole (no agent, a panic): each part refused so.
fn failed(job: &Job, why: &str) -> Done {
    let no = || Refused {
        code: None,
        text: why.to_string(),
    };
    match job {
        Job::Look { .. } => Done::Look(Seen::Failed(why.to_string())),
        Job::Begin { .. } => Done::Begin(Err(no())),
        Job::SealFor(devices) => {
            Done::SealFor(devices.iter().map(|d| (d.clone(), Err(no()))).collect())
        }
        Job::Answer(answers) => {
            Done::Answer(answers.iter().map(|a| (a.clone(), Err(no()))).collect())
        }
        Job::Complete { .. } => Done::Complete(Err(no())),
    }
}

/// `job` against the agent `source` finds.
pub fn run(source: &dyn AgentSource, job: Job) -> Done {
    let Some(agent) = source.agent() else {
        return match job {
            Job::Look { .. } => Done::Look(Seen::Absent),
            // A locked host: its rotation went with the agent.
            other => failed_locked(&other),
        };
    };
    match job {
        Job::Look { full } => match agent.status() {
            Err(error) => Done::Look(Seen::Failed(format!("{error:#}"))),
            Ok(status) if !status.custody => Done::Look(Seen::NoCustody),
            Ok(status) => Done::Look(Seen::Status {
                unlocked: status.unlocked,
                pid: source.pid(),
                custody: full.then(|| agent.custody_status().map(Box::new).map_err(refused)),
            }),
        },
        Job::Begin { created_at, reason } => {
            Done::Begin(agent.custody_begin(created_at, reason).map_err(refused))
        }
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
        Job::Complete { excused } => {
            Done::Complete(agent.custody_complete(excused).map_err(refused))
        }
    }
}

/// A request with no agent running: refused as a locked agent refuses.
fn failed_locked(job: &Job) -> Done {
    let locked = || Refused {
        code: Some(crate::memory::cred_keys::CRED_LOCKED.into()),
        text: "the cred agent isn't running (locked)".into(),
    };
    match job {
        Job::Look { .. } => Done::Look(Seen::Absent),
        Job::Begin { .. } => Done::Begin(Err(locked())),
        Job::SealFor(devices) => {
            Done::SealFor(devices.iter().map(|d| (d.clone(), Err(locked()))).collect())
        }
        Job::Answer(answers) => {
            Done::Answer(answers.iter().map(|a| (a.clone(), Err(locked()))).collect())
        }
        Job::Complete { .. } => Done::Complete(Err(locked())),
    }
}
