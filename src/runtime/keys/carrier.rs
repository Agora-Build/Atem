//! K rotation v2's carrier on the runtime (`host.keys`, session-v1 R9.16;
//! e2e-encryption.md "K rotation v2 (#234)", "The `host.keys` carrier"): a
//! custodian's `key_get` and `key_put` (handed over by the r9 host, which
//! read them and checked the caller), and the runtime's own reads of what
//! counts, each answered by the cred agent off the pass, one at a time, on
//! a thread of its own (custody's `AgentSource`: the running agent, never
//! started for it):
//!
//! - `key_get` → `key_info` from the agent's `KeyStatus` (what counts at the
//!   committed head, the migration report its book serves, the host's
//!   device id and pinned device key) and the items the runtime's last
//!   migration pass held without a report (`held_plain`, R-20);
//! - `key_put` → `key_put_result`, each item as the agent judged it (no
//!   memo, Atem's reading R-12: a resend is judged again);
//! - a refresh (`KeyStatus`, or `KeyReconcile` when the committed head
//!   moved) → the status the pass decides its hints by.
//!
//! An agent that isn't running, or fails, answers a custodian `busy`
//! (`the cred agent is unavailable`).
use std::collections::VecDeque;
use std::sync::{Arc, mpsc};

use atem_client::session::keys::{
    BUSY_AGENT, BUSY_CALLS, KeyInfo, KeyPutResult, KeysError, MAX_KEY_CALLS,
};

use crate::memory::cred_agent::KeyReport;
use crate::memory::crypto::HeldPlain;
use crate::runtime::custody::jobs::AgentSource;
use crate::session_protocol::r9::{KeysCall, KeysOp};

/// An answer for the custodian on `attachment`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub attachment: String,
    pub bytes: Vec<u8>,
}

/// What a finished job gives the pass.
#[derive(Debug)]
pub enum Done {
    /// An answer to a custodian's op, and what counts after it (a put's,
    /// or the status a get read), when the agent said.
    Answered(Reply, Option<KeyReport>),
    /// A refresh: what counts now, or why the agent couldn't say.
    Status(Result<KeyReport, Unread>),
}

/// Why what counts couldn't be read (review 2 of PR B, I2: `atem status`
/// says which).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unread {
    /// No cred agent runs.
    NoAgent,
    /// The agent's key book doesn't read (`keys_unreadable`).
    BookDamaged,
    /// Any other failure, its text.
    Failed(String),
}

impl Unread {
    fn of(error: anyhow::Error) -> Unread {
        match error.downcast_ref::<crate::memory::cred_keys::Coded>() {
            Some(coded) if coded.code == crate::memory::cred_agent::KEYS_UNREADABLE => {
                Unread::BookDamaged
            }
            _ => Unread::Failed(format!("{error:#}")),
        }
    }
}

enum Job {
    Call(KeysCall),
    Refresh { reconcile: bool },
}

/// The agent's jobs, one at a time (the module docs).
pub struct Carrier {
    source: Arc<dyn AgentSource>,
    queue: VecDeque<Job>,
    running: bool,
    /// The running job is a custodian's call.
    running_call: bool,
    /// Answers given at once (a call over the bound), for the next poll.
    ready: Vec<Done>,
    /// What the runtime's last migration pass held without a report, and
    /// its kid (`key_info.held_plain` and `held_vaults`, R-20).
    held_plain: Option<(String, HeldPlain)>,
    tx: mpsc::Sender<Done>,
    rx: mpsc::Receiver<Done>,
}

impl Carrier {
    pub fn new(source: Arc<dyn AgentSource>) -> Carrier {
        let (tx, rx) = mpsc::channel();
        Carrier {
            source,
            queue: VecDeque::new(),
            running: false,
            running_call: false,
            ready: Vec::new(),
            held_plain: None,
            tx,
            rx,
        }
    }

    /// What the runtime's last migration pass under a kid held without a
    /// report (`None`: nothing), which the next `key_info`s say while that
    /// kid's `enabling` counts with no report.
    pub fn set_held_plain(&mut self, held: Option<(String, HeldPlain)>) {
        self.held_plain = held;
    }

    /// Another agent source (tests).
    #[cfg(test)]
    pub fn set_source(&mut self, source: Arc<dyn AgentSource>) {
        self.source = source;
    }

    /// A custodian's op, queued for the agent; past `MAX_KEY_CALLS`
    /// waiting (queued or with the agent), answered at once `busy`, `too
    /// many key calls` (session-v1 R9.16; review 2 of PR B, I1), as the
    /// unlock carrier bounds its jobs.
    pub fn call(&mut self, call: KeysCall) {
        let waiting = self
            .queue
            .iter()
            .filter(|job| matches!(job, Job::Call(_)))
            .count()
            + usize::from(self.running_call);
        if waiting >= MAX_KEY_CALLS {
            let reply = Reply {
                attachment: call.attachment.clone(),
                bytes: KeysError::Busy(BUSY_CALLS)
                    .to_error(Some(re_of(&call)))
                    .to_bytes(),
            };
            self.ready.push(Done::Answered(reply, None));
            return;
        }
        self.queue.push_back(Job::Call(call));
        self.start_next();
    }

    /// A read of what counts (`reconcile`: the pending items judged again
    /// first, the committed head having moved), unless one is queued.
    pub fn refresh(&mut self, reconcile: bool) {
        for job in self.queue.iter_mut() {
            if let Job::Refresh { reconcile: queued } = job {
                *queued |= reconcile;
                return;
            }
        }
        self.queue.push_back(Job::Refresh { reconcile });
        self.start_next();
    }

    /// Whether nothing is queued, with the agent or answered and not yet
    /// polled.
    pub fn idle(&self) -> bool {
        self.queue.is_empty() && !self.running && self.ready.is_empty()
    }

    /// The jobs that finished since the last poll (and the calls answered
    /// at once); the next one started.
    pub fn poll(&mut self) -> Vec<Done> {
        let finished: Vec<Done> = self.rx.try_iter().collect();
        if !finished.is_empty() {
            self.running = false;
            self.running_call = false;
        }
        let mut done = std::mem::take(&mut self.ready);
        done.extend(finished);
        self.start_next();
        done
    }

    fn start_next(&mut self) {
        if self.running {
            return;
        }
        let Some(job) = self.queue.pop_front() else {
            return;
        };
        self.running = true;
        self.running_call = matches!(job, Job::Call(_));
        let (source, tx, held) = (
            self.source.clone(),
            self.tx.clone(),
            self.held_plain.clone(),
        );
        #[cfg(test)]
        let carried = crate::test_profile::carry();
        std::thread::spawn(move || {
            #[cfg(test)]
            let _scope = carried.enter();
            let failed = |job: &Job| match job {
                Job::Call(call) => Done::Answered(busy(call), None),
                Job::Refresh { .. } => Done::Status(Err(Unread::Failed(
                    "the cred agent's request failed".into(),
                ))),
            };
            let done = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run(source.as_ref(), &job, held.as_ref())
            })) {
                Ok(done) => done,
                Err(_) => failed(&job),
            };
            let _ = tx.send(done);
        });
    }
}

/// `busy` (`the cred agent is unavailable`) for `call`.
fn busy(call: &KeysCall) -> Reply {
    Reply {
        attachment: call.attachment.clone(),
        bytes: KeysError::Busy(BUSY_AGENT)
            .to_error(Some(re_of(call)))
            .to_bytes(),
    }
}

fn re_of(call: &KeysCall) -> &str {
    match &call.op {
        KeysOp::Get(get) => &get.id,
        KeysOp::Put(put) => &put.id,
    }
}

/// `key_info.held_plain` and `held_vaults` (R-20) for what counts in
/// `report`: the runtime's held items and waiting vaults while their kid's
/// `enabling` counts with no report, else 0.
fn held_plain(report: &KeyReport, held: Option<&(String, HeldPlain)>) -> (u64, u64) {
    match held {
        Some((kid, held))
            if report.status.current_kid.as_ref() == Some(kid)
                && report.status.state == Some(atem_client::account_key::KeyMode::Enabling)
                && report.migration.is_none()
                && held.total() > 0 =>
        {
            (held.total() as u64, held.vaults_waiting as u64)
        }
        _ => (0, 0),
    }
}

/// `job` against the agent `source` finds (`held`: what the runtime's last
/// migration pass held).
fn run(source: &dyn AgentSource, job: &Job, held: Option<&(String, HeldPlain)>) -> Done {
    let Some(agent) = source.agent() else {
        return match job {
            Job::Call(call) => Done::Answered(busy(call), None),
            Job::Refresh { .. } => Done::Status(Err(Unread::NoAgent)),
        };
    };
    match job {
        Job::Refresh { reconcile } => {
            let report = if *reconcile {
                agent.key_reconcile()
            } else {
                agent.key_status()
            };
            Done::Status(report.map_err(Unread::of))
        }
        Job::Call(call) => match &call.op {
            KeysOp::Get(get) => match agent.key_status() {
                Ok(report) => {
                    match KeyInfo::of_status(
                        &get.id,
                        &report.device_id,
                        &report.device_pub,
                        &report.status,
                        report.migration.as_ref(),
                        held_plain(&report, held).0,
                        held_plain(&report, held).1,
                    ) {
                        Ok(info) => Done::Answered(
                            Reply {
                                attachment: call.attachment.clone(),
                                bytes: info.to_json().to_string().into_bytes(),
                            },
                            Some(report),
                        ),
                        Err(why) => {
                            log(&format!(
                                "key_get from {}: the agent's status doesn't make a key_info ({why})",
                                call.manager
                            ));
                            Done::Answered(busy(call), Some(report))
                        }
                    }
                }
                Err(error) => {
                    log(&format!(
                        "key_get from {}: the cred agent couldn't say ({error:#})",
                        call.manager
                    ));
                    Done::Answered(busy(call), None)
                }
            },
            KeysOp::Put(put) => match agent.key_put(put.state.as_ref(), &put.grants) {
                Ok(done) => {
                    let outcomes: Vec<&str> = done
                        .state
                        .iter()
                        .chain(&done.grants)
                        .map(|r| r.outcome.as_str())
                        .collect();
                    log(&format!(
                        "key_put from {}: {}",
                        call.manager,
                        outcomes.join(", ")
                    ));
                    match KeyPutResult::new(&put.id, done.state, done.grants) {
                        Ok(result) => Done::Answered(
                            Reply {
                                attachment: call.attachment.clone(),
                                bytes: result.to_json().to_string().into_bytes(),
                            },
                            Some(done.report),
                        ),
                        Err(why) => {
                            log(&format!(
                                "key_put from {}: the agent's results don't make a key_put_result ({why})",
                                call.manager
                            ));
                            Done::Answered(busy(call), Some(done.report))
                        }
                    }
                }
                Err(error) => {
                    log(&format!(
                        "key_put from {}: the cred agent couldn't judge it ({error:#})",
                        call.manager
                    ));
                    Done::Answered(busy(call), None)
                }
            },
        },
    }
}

fn log(line: &str) {
    eprintln!("atem runtime: keys: {line}");
}

#[cfg(test)]
#[path = "carrier_tests.rs"]
mod tests;
