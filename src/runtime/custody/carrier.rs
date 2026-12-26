//! The r9 path of an unlock on the host (e2e-encryption.md "Unlock custody
//! (#234)", "Unlock requests: the carrier"; session-v1 R9.15; the custody
//! plan's row 11): what the bridge's pass does with the shared record
//! ([`Unlocks`]) each pass, sans the bridge, so it can be tested on its own
//! (`custody/unlock_pass.rs` is the glue: it hands this the r9 host's calls
//! and gives the r9 host what this decides).
//!
//! - **Hints** ([`Carrier::hint_actions`]): an unlock's `Open` order waits
//!   until Atem's link can carry its first hints, and only within 120 s of
//!   its `created_at` (the relay refuses an open hint first seen further
//!   from it, `skew`): later, it gets none, and the operation is told why.
//!   `Close` orders go at once (the outbox keeps a resolved hint until the
//!   link takes it).
//! - **`unlock_get`** ([`Carrier::call`]): the open request's exact bytes
//!   (`unlock_pending`), else `stale_target` (an unknown or ended
//!   `unlock_id`, or a run that is ending).
//! - **`unlock_answer`**, in the order agreed (session-v1 R9.15, R31): a
//!   byte-identical resend's first outcome (the memo), `stale_target` for an
//!   `unlock_id` the memo doesn't know, then the judgement.
//!   - A denial is judged by the run: `recorded` (automatic), `accepted`
//!     (the owner's, ending the run), `ended` (an unlock no longer open).
//!     The owner's denial while a grant of the run is with the agent is
//!     held, its `unlock_result` with it, until the run settles
//!     ([`Unlocks::take_resolved`]): `ended` if that grant unlocks.
//!   - A grant goes to the cred agent off the pass (the core's checks, the
//!     open with `E`, the sealed file), counted on its run while it is out
//!     ([`Unlocks::begin_grant`]); its `unlock_result` waits for the answer
//!     ([`Carrier::poll`]): `accepted` (the agent unlocked with it: the run
//!     ends `Granted`, whatever else waited), `ended` (the run had ended or
//!     is ending, or the keys were unlocked already), or `refused` (its own
//!     bytes refused, recorded; or a fault of this host's, the cred agent
//!     unavailable or a file it couldn't read, recorded nowhere, so the
//!     custodian's resend is judged afresh).
//!   - One grant with the agent at a time, on one thread; the rest wait in
//!     order, at most [`MAX_GRANTS`] (more is `busy`, recorded nowhere).
//!     The same answer from the same custodian while its first copy waits
//!     or is judged waits for that copy's result (at most
//!     [`MAX_COPIES_WAITING`] copies; more is `busy`), never a second
//!     judgement; likewise a held denial's copies.
//!
//!   Only final judgements enter the memo.
use std::collections::VecDeque;
use std::sync::mpsc;

use atem_client::custody::unlock::{GrantCode, GrantRefusal, Step};
use atem_client::encoding::Hash32;
use atem_client::push::{RELAY_SKEW_MS, UnlockReason};
use atem_client::session::r9::{SessionError, code};
use atem_client::session::unlock::{
    AnswerBody, Final, UnlockAnswer, UnlockError, UnlockOutcome, UnlockPending, UnlockResult,
};

use super::unlock::{Asked, GrantEnd, GrantTicket, Judged, Order, Unlocks};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::Coded;
use crate::memory::custody_grant::{self, ALREADY_UNLOCKED, LOCKED_BY_MANAGER, Unlocked};
use crate::memory::storage_key::UnlockGrantWire;
use crate::session_protocol::r9::{UnlockCall, UnlockOp};

/// Grants waiting for the agent or with it, at most; one more is `busy`.
pub const MAX_GRANTS: usize = 16;
/// Copies of one answer waiting for its first copy's result, at most; one
/// more is `busy` (the memo keeps 8 answers per custodian and unlock too).
pub const MAX_COPIES_WAITING: usize = 8;

fn log(line: &str) {
    eprintln!("atem runtime: unlock custody: {line}");
}

/// What the bridge hands the r9 host for the hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HintAction {
    /// Sign and send the unlock's first hints (`R9Host::episode_opened`).
    Open {
        unlock_id: String,
        request_hash: Hash32,
        created_at: u64,
    },
    /// Resolve these unlocks (`R9Host::episodes_closed`).
    Close {
        unlock_ids: Vec<String>,
        reason: UnlockReason,
    },
}

/// An answer for the r9 host to seal to an attachment
/// (`R9Host::unlock_reply`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub attachment: String,
    pub bytes: Vec<u8>,
}

/// An `Open` order waiting for the link.
struct Waiting {
    unlock_id: String,
    request_hash: Hash32,
    created_at: u64,
}

/// A grant waiting for the agent, or with it.
struct GrantJob {
    id: u64,
    ticket: GrantTicket,
    custodian: String,
    answer: UnlockAnswer,
    grant: UnlockGrantWire,
    /// Each copy of it waiting for the result: `(attachment, re)`.
    waiting: Vec<(String, String)>,
    /// With the agent now (else waiting its turn).
    started: bool,
}

/// An owner's denial over r9 whose `unlock_result` waits for its run to
/// settle.
struct HeldDenial {
    custodian: String,
    digest: Hash32,
    unlock_id: String,
    waiting: Vec<(String, String)>,
}

/// How the agent answered a grant: the unlock, or its refusal's code (if
/// coded) and text.
type AgentAnswer = Result<Unlocked, (Option<String>, String)>;

/// `unlock_result{re, unlock_id, outcome}`'s bytes. The ids come from a
/// decoded `unlock_answer` (UUID v4 both), so the builder takes them; were
/// one not, the custodian gets `invalid_request`, never an empty frame.
fn result_bytes(re: &str, unlock_id: &str, outcome: UnlockOutcome) -> Vec<u8> {
    match UnlockResult::new(re, unlock_id, outcome) {
        Ok(result) => result.to_json().to_string().into_bytes(),
        Err(_) => UnlockError::InvalidRequest("unlock_answer")
            .to_error(Some(re))
            .to_bytes(),
    }
}

/// `unlock_pending{re, …}`'s bytes for the open request `asked`: what
/// `unlock_get` and `unlock_begin` answer.
pub fn pending_bytes(re: &str, asked: Asked) -> Option<Vec<u8>> {
    UnlockPending::new(
        re,
        &asked.unlock_id,
        &asked.statement,
        &asked.signature,
        asked.ask,
    )
    .ok()
    .map(|pending| pending.to_json().to_string().into_bytes())
}

/// `busy` for the answer `re`, recorded nowhere (its resend is judged
/// afresh).
fn busy(re: &str, detail: &str) -> Vec<u8> {
    SessionError {
        re: Some(re.to_owned()),
        detail: Some(detail.to_owned()),
        ..SessionError::new(code::BUSY)
    }
    .to_bytes()
}

/// The r9 path's state in the bridge (see the module docs).
pub struct Carrier {
    pub unlocks: Unlocks,
    waiting: Vec<Waiting>,
    /// Grants in order: the first with the agent once started.
    jobs: VecDeque<GrantJob>,
    held: Vec<HeldDenial>,
    next_job: u64,
    done_tx: mpsc::Sender<(u64, AgentAnswer)>,
    done_rx: mpsc::Receiver<(u64, AgentAnswer)>,
}

impl Carrier {
    pub fn new(unlocks: Unlocks) -> Carrier {
        let (done_tx, done_rx) = mpsc::channel();
        Carrier {
            unlocks,
            waiting: Vec::new(),
            jobs: VecDeque::new(),
            held: Vec::new(),
            next_job: 0,
            done_tx,
            done_rx,
        }
    }

    /// Shares `unlocks` (the operation's) from now on.
    pub fn set_unlocks(&mut self, unlocks: Unlocks) {
        self.unlocks = unlocks;
        self.waiting.clear();
    }

    /// Nothing to do this pass but take calls: no run, order, memo, waiting
    /// hint, grant or held denial.
    pub fn idle(&self) -> bool {
        self.waiting.is_empty()
            && self.jobs.is_empty()
            && self.held.is_empty()
            && self.unlocks.idle()
    }

    /// The pass's hints, at `now` (host clock): expiry first (each request
    /// due resolved `expired`), then the orders, then the unlocks waiting
    /// for the link, handed over while `link_up`. While custody doesn't run
    /// on this host (`serving` false: no list pinned) no hint
    /// goes, and the operation is told so.
    pub fn hint_actions(&mut self, now: u64, link_up: bool, serving: bool) -> Vec<HintAction> {
        self.unlocks.expire_due(now);
        let mut actions = Vec::new();
        for order in self.unlocks.take_orders() {
            match order {
                Order::Open {
                    unlock_id,
                    request_hash,
                    created_at,
                } => self.waiting.push(Waiting {
                    unlock_id,
                    request_hash,
                    created_at,
                }),
                Order::Close { unlock_ids, reason } => {
                    self.waiting.retain(|w| !unlock_ids.contains(&w.unlock_id));
                    actions.push(HintAction::Close { unlock_ids, reason });
                }
            }
        }
        let unlocks = &self.unlocks;
        let mut kept = Vec::new();
        for w in self.waiting.drain(..) {
            if !unlocks.open(&w.unlock_id) {
                continue;
            }
            if !serving {
                unlocks.not_hinted(&w.unlock_id, "unlock custody doesn't run on this host");
                continue;
            }
            if now.abs_diff(w.created_at) > RELAY_SKEW_MS {
                log(&format!(
                    "unlock {}: no hint (Atem's link wasn't up within {} s of the request)",
                    w.unlock_id,
                    RELAY_SKEW_MS / 1000
                ));
                unlocks.not_hinted(
                    &w.unlock_id,
                    "Atem's link to the Station wasn't up to carry the custodians' notices",
                );
                continue;
            }
            if !link_up {
                kept.push(w);
                continue;
            }
            actions.push(HintAction::Open {
                unlock_id: w.unlock_id,
                request_hash: w.request_hash,
                created_at: w.created_at,
            });
        }
        self.waiting = kept;
        actions
    }

    /// What `R9Host::episode_opened` gave for `unlock_id`.
    pub fn opened(&self, unlock_id: &str, result: Result<Vec<String>, String>) {
        match result {
            Ok(custodians) if custodians.is_empty() => self
                .unlocks
                .not_hinted(unlock_id, "no custodian at the committed device list"),
            Ok(custodians) => self.unlocks.hinted_for(unlock_id, custodians),
            Err(why) => self.unlocks.not_hinted(unlock_id, &why),
        }
    }

    /// One unlock op from the r9 host, at `now` (host clock): its answer
    /// now, or none yet (a grant with the agent, or a denial held).
    pub fn call(&mut self, call: UnlockCall, now: u64) -> Option<Reply> {
        let attachment = call.attachment;
        let reply = |bytes: Vec<u8>| {
            Some(Reply {
                attachment: attachment.clone(),
                bytes,
            })
        };
        let answer = match call.op {
            UnlockOp::Get(get) => {
                let pending = self
                    .unlocks
                    .pending(&get.unlock_id, now)
                    .and_then(|asked| pending_bytes(&get.id, asked));
                return match pending {
                    Some(pending) => reply(pending),
                    None => reply(UnlockError::StaleTarget.to_error(Some(&get.id)).to_bytes()),
                };
            }
            UnlockOp::Answer(answer) => *answer,
        };
        if let Some(outcome) = self.unlocks.first(&call.custodian, &answer) {
            return reply(result_bytes(&answer.id, &answer.unlock_id, outcome));
        }
        if !self.unlocks.knows(&answer.unlock_id, now) {
            return reply(
                UnlockError::StaleTarget
                    .to_error(Some(&answer.id))
                    .to_bytes(),
            );
        }
        // Its first copy waiting or with the agent (a grant), or held (a
        // denial): this copy waits for that copy's result.
        let digest = answer.digest();
        let copies = self
            .jobs
            .iter_mut()
            .find(|j| j.custodian == call.custodian && j.answer.digest() == digest)
            .map(|j| &mut j.waiting)
            .or_else(|| {
                self.held
                    .iter_mut()
                    .find(|h| h.custodian == call.custodian && h.digest == digest)
                    .map(|h| &mut h.waiting)
            });
        if let Some(copies) = copies {
            if copies.len() >= MAX_COPIES_WAITING {
                return reply(busy(
                    &answer.id,
                    "the first copy of this answer is being judged",
                ));
            }
            copies.push((attachment, answer.id));
            return None;
        }
        let wire = match &answer.body {
            AnswerBody::Denied(denied) => {
                return match self.unlocks.judge_denied(&call.custodian, &answer, denied) {
                    Judged::Now(outcome) => {
                        reply(result_bytes(&answer.id, &answer.unlock_id, outcome))
                    }
                    Judged::Held => {
                        log(&format!(
                            "unlock {}: {}'s denial waits for the grant with the cred agent",
                            answer.unlock_id, call.custodian
                        ));
                        self.held.push(HeldDenial {
                            custodian: call.custodian,
                            digest,
                            unlock_id: answer.unlock_id.clone(),
                            waiting: vec![(attachment, answer.id)],
                        });
                        None
                    }
                };
            }
            AnswerBody::Grant(wire) => wire.clone(),
        };
        if self.jobs.len() >= MAX_GRANTS {
            return reply(busy(
                &answer.id,
                "too many grants waiting for the cred agent",
            ));
        }
        let Ok(grant) = serde_json::from_value::<UnlockGrantWire>(wire.to_json()) else {
            // The reader took it, so this can't be; a fault of the host's
            // own, never recorded.
            return reply(result_bytes(
                &answer.id,
                &answer.unlock_id,
                UnlockOutcome::Refused,
            ));
        };
        let Some(ticket) = self.unlocks.begin_grant(&answer.unlock_id, now) else {
            // The unlock ended, or is ending: nothing to judge.
            let judged = Final::of_step(Step::Closed);
            self.unlocks.record(&call.custodian, &answer, judged);
            return reply(result_bytes(
                &answer.id,
                &answer.unlock_id,
                judged.outcome(),
            ));
        };
        self.next_job += 1;
        self.jobs.push_back(GrantJob {
            id: self.next_job,
            ticket,
            custodian: call.custodian,
            waiting: vec![(attachment, answer.id.clone())],
            answer,
            grant,
            started: false,
        });
        self.start_next();
        None
    }

    /// The first grant waiting goes to the agent, when none is with it: one
    /// thread, one judgement at a time.
    fn start_next(&mut self) {
        let Some(job) = self.jobs.front_mut().filter(|j| !j.started) else {
            return;
        };
        job.started = true;
        log(&format!(
            "unlock {}: {}'s grant is with the cred agent",
            job.ticket.unlock_id, job.custodian
        ));
        let (id, done) = (job.id, self.done_tx.clone());
        let (agent, request, grant) = (
            job.ticket.agent.clone(),
            job.ticket.request.clone(),
            job.grant.clone(),
        );
        std::thread::spawn(move || {
            // A judgement that panics still answers (a fault of the host's,
            // recorded nowhere), so its slot frees and the next grant goes
            // (row 11's re-review, R2).
            let answered = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                judge(agent.as_ref(), &request, &grant)
            }))
            .unwrap_or_else(|_| Err((None, "the cred agent's judgement failed".to_owned())));
            let _ = done.send((id, answered));
        });
    }

    /// The grants the agent answered since the last pass, each judged and
    /// its result to every copy waiting; then the held denials the run's
    /// settling resolved; then the next grant to the agent.
    pub fn poll(&mut self) -> Vec<Reply> {
        let mut replies = Vec::new();
        while let Ok((id, answered)) = self.done_rx.try_recv() {
            let Some(at) = self.jobs.iter().position(|j| j.id == id) else {
                continue;
            };
            let job = self.jobs.remove(at).expect("found");
            let outcome = self.judged(&job, answered);
            for (attachment, re) in job.waiting {
                replies.push(Reply {
                    bytes: result_bytes(&re, &job.ticket.unlock_id, outcome),
                    attachment,
                });
            }
        }
        for resolved in self.unlocks.take_resolved() {
            let Some(at) = self
                .held
                .iter()
                .position(|h| h.custodian == resolved.custodian && h.digest == resolved.digest)
            else {
                continue;
            };
            let held = self.held.remove(at);
            for (attachment, re) in held.waiting {
                replies.push(Reply {
                    bytes: result_bytes(&re, &held.unlock_id, resolved.outcome),
                    attachment,
                });
            }
        }
        self.start_next();
        replies
    }

    /// What the agent's answer to `job` makes of it: the run's end for a
    /// grant it accepted, the memo's final judgement, the operation told of
    /// a grant that didn't unlock.
    fn judged(&self, job: &GrantJob, answered: AgentAnswer) -> UnlockOutcome {
        let unlock_id = &job.ticket.unlock_id;
        match answered {
            Ok(unlocked) => {
                let step = self.unlocks.end_grant(
                    &job.ticket,
                    GrantEnd::Unlocked {
                        // The run names the grant's verified signer, as the
                        // link path does ("released by").
                        signer: unlocked.signer.clone(),
                        storage_kid: unlocked.storage_kid.clone(),
                    },
                );
                log(&format!(
                    "unlock {unlock_id}: {}'s grant (signed by {}) opened storage key {}",
                    job.custodian, unlocked.signer, unlocked.storage_kid
                ));
                let judged = Final::of_step(step);
                self.unlocks.record(&job.custodian, &job.answer, judged);
                judged.outcome()
            }
            Err((Some(code), _)) if code == ALREADY_UNLOCKED => {
                // Unlocked by another grant (either path) or otherwise: the
                // unlock is over, whatever this grant held.
                let step = self
                    .unlocks
                    .end_grant(&job.ticket, GrantEnd::AlreadyUnlocked);
                let judged = Final::of_step(step);
                self.unlocks.record(&job.custodian, &job.answer, judged);
                judged.outcome()
            }
            Err((Some(code), text)) if custody_grant::refuses_the_grant(&code) => {
                log(&format!(
                    "unlock {unlock_id}: {}'s grant refused ({code})",
                    job.custodian
                ));
                self.unlocks.end_grant(&job.ticket, GrantEnd::NotTaken);
                let refusal = GrantRefusal::new(
                    GrantCode::of_str(&code).expect("a grant code"),
                    text.clone(),
                );
                let judged = Final::refused(&refusal);
                self.unlocks.record(&job.custodian, &job.answer, judged);
                self.unlocks
                    .grant_refused(unlock_id, &job.custodian, Some(&code), &text, false);
                judged.outcome()
            }
            Err((code, text)) => {
                // This host's fault: `refused`, recorded nowhere, so a
                // resend is judged afresh.
                log(&format!(
                    "unlock {unlock_id}: {}'s grant couldn't be taken ({}: {text})",
                    job.custodian,
                    code.as_deref().unwrap_or("uncoded")
                ));
                let end = match code.as_deref() {
                    Some(LOCKED_BY_MANAGER) => GrantEnd::LockedByManager,
                    _ => GrantEnd::NotTaken,
                };
                self.unlocks.end_grant(&job.ticket, end);
                self.unlocks
                    .grant_refused(unlock_id, &job.custodian, code.as_deref(), &text, true);
                UnlockOutcome::Refused
            }
        }
    }

    /// The custodian of each grant waiting for or with the agent, in order
    /// (tests).
    #[cfg(test)]
    pub fn judging(&self) -> Vec<String> {
        self.jobs.iter().map(|j| j.custodian.clone()).collect()
    }

    /// Denials held (tests).
    #[cfg(test)]
    pub fn held(&self) -> usize {
        self.held.len()
    }
}

/// The agent's judgement of one grant (`custody_unlock_finish`): steps 1
/// to 5 and the sealed file.
fn judge(agent: &dyn CredAgentApi, request: &str, grant: &UnlockGrantWire) -> AgentAnswer {
    agent
        .custody_unlock_finish(request, grant)
        .map_err(|error| {
            let code = error.downcast_ref::<Coded>().map(|c| c.code.clone());
            (code, format!("{error:#}"))
        })
}

#[cfg(test)]
#[path = "carrier_tests.rs"]
mod tests;
