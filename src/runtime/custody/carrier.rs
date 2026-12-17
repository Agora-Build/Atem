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
//!   `unlock_id`).
//! - **`unlock_answer`**, in the order agreed (session-v1 R9.15, R31): a
//!   byte-identical resend's first outcome (the memo), `stale_target` for an
//!   `unlock_id` the memo doesn't know, then the judgement. A denial is
//!   judged at once by the run (`accepted` for the owner's, `recorded` for
//!   an automatic one, `ended` for an unlock no longer open). A grant goes
//!   to the cred agent off the pass (a thread per grant: the core's checks,
//!   the open with `E`, the sealed file); its `unlock_result` waits for that
//!   answer ([`Carrier::poll`]). Then `accepted` (the run ended by it),
//!   `ended` (the run had ended, or the keys were unlocked meanwhile:
//!   `already_unlocked`), or `refused` (the grant's own bytes refused,
//!   recorded; or a fault of this host's, the cred agent unavailable or a
//!   file it couldn't read, answered `refused` but recorded nowhere, so the
//!   custodian's resend is judged afresh). The same answer from the same
//!   custodian while its first copy is with the agent waits for that copy's
//!   result, never a second judgement. Only final judgements enter the memo.
use std::sync::mpsc;

use atem_client::custody::unlock::{GrantCode, GrantRefusal, Step};
use atem_client::encoding::Hash32;
use atem_client::push::{RELAY_SKEW_MS, UnlockReason};
use atem_client::session::unlock::{
    AnswerBody, Final, UnlockAnswer, UnlockError, UnlockOutcome, UnlockPending, UnlockResult,
};

use super::unlock::{Order, Unlocks};
use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::Coded;
use crate::memory::custody_grant::{self, ALREADY_UNLOCKED, Unlocked};
use crate::memory::storage_key::UnlockGrantWire;
use crate::session_protocol::r9::{UnlockCall, UnlockOp};

fn log(line: &str) {
    eprintln!("atem runtime: unlock custody: {line}");
}

/// What the bridge hands the r9 host for the hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HintAction {
    /// Sign and send the unlock's first hints (`R9Host::unlock_opened`).
    Open {
        unlock_id: String,
        request_hash: Hash32,
        created_at: u64,
    },
    /// Resolve these unlocks (`R9Host::unlock_closed`).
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

/// A grant with the cred agent.
struct GrantJob {
    id: u64,
    custodian: String,
    answer: UnlockAnswer,
    /// Each copy of it waiting for the result: `(attachment, re)`.
    waiting: Vec<(String, String)>,
}

/// How the agent answered a grant: the unlock, or its refusal's code (if
/// coded) and text.
type Judged = Result<Unlocked, (Option<String>, String)>;

/// The r9 path's state in the bridge (see the module docs).
pub struct Carrier {
    pub unlocks: Unlocks,
    waiting: Vec<Waiting>,
    jobs: Vec<GrantJob>,
    /// Grants the agent answered `already_unlocked`, waiting for the ones
    /// still with it ([`Carrier::poll`]).
    deferred: Vec<(GrantJob, Judged)>,
    next_job: u64,
    done_tx: mpsc::Sender<(u64, Judged)>,
    done_rx: mpsc::Receiver<(u64, Judged)>,
}

impl Carrier {
    pub fn new(unlocks: Unlocks) -> Carrier {
        let (done_tx, done_rx) = mpsc::channel();
        Carrier {
            unlocks,
            waiting: Vec::new(),
            jobs: Vec::new(),
            deferred: Vec::new(),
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
    /// hint or grant with the agent.
    pub fn idle(&self) -> bool {
        self.waiting.is_empty()
            && self.jobs.is_empty()
            && self.deferred.is_empty()
            && self.unlocks.idle()
    }

    /// The pass's hints, at `now` (host clock): expiry first (each request
    /// due resolved `expired`), then the orders, then the unlocks waiting
    /// for the link, handed over while `link_up`. While custody doesn't run
    /// on this host (`serving` false: its gate off, no list pinned) no hint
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

    /// What `R9Host::unlock_opened` gave for `unlock_id`.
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
    /// now, or none yet (a grant with the agent).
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
                    .pending(&get.unlock_id)
                    .and_then(|(r, s)| UnlockPending::new(&get.id, &get.unlock_id, &r, &s).ok());
                return match pending {
                    Some(pending) => reply(pending.to_json().to_string().into_bytes()),
                    None => reply(UnlockError::StaleTarget.to_error(Some(&get.id)).to_bytes()),
                };
            }
            UnlockOp::Answer(answer) => *answer,
        };
        let result = |outcome: UnlockOutcome| {
            UnlockResult::new(&answer.id, &answer.unlock_id, outcome)
                .map(|r| r.to_json().to_string().into_bytes())
                .unwrap_or_else(|_| {
                    UnlockError::InvalidRequest("unlock_answer")
                        .to_error(Some(&answer.id))
                        .to_bytes()
                })
        };
        if let Some(outcome) = self.unlocks.first(&call.custodian, &answer) {
            return reply(result(outcome));
        }
        if !self.unlocks.knows(&answer.unlock_id, now) {
            return reply(
                UnlockError::StaleTarget
                    .to_error(Some(&answer.id))
                    .to_bytes(),
            );
        }
        let wire = match &answer.body {
            AnswerBody::Denied(denied) => {
                let outcome = self.unlocks.judge_denied(&call.custodian, &answer, denied);
                return reply(result(outcome));
            }
            AnswerBody::Grant(wire) => wire.clone(),
        };
        // Its first copy with the agent: this copy waits for its result.
        let digest = answer.digest();
        if let Some(job) = self
            .jobs
            .iter_mut()
            .find(|j| j.custodian == call.custodian && j.answer.digest() == digest)
        {
            job.waiting.push((attachment, answer.id));
            return None;
        }
        let Some((agent, request)) = self.unlocks.grant_target(&answer.unlock_id) else {
            // The unlock ended: nothing to judge.
            let judged = Final::of_step(Step::Closed);
            self.unlocks.record(&call.custodian, &answer, judged);
            return reply(result(judged.outcome()));
        };
        let grant: UnlockGrantWire = match serde_json::from_value(wire.to_json()) {
            Ok(grant) => grant,
            Err(_) => {
                // The reader took it, so this can't be; a fault of the
                // host's own, never recorded.
                return reply(result(UnlockOutcome::Refused));
            }
        };
        self.next_job += 1;
        let id = self.next_job;
        let done = self.done_tx.clone();
        log(&format!(
            "unlock {}: {}'s grant is with the cred agent",
            answer.unlock_id, call.custodian
        ));
        std::thread::spawn(move || {
            let judged = judge(agent.as_ref(), &request, &grant);
            let _ = done.send((id, judged));
        });
        self.jobs.push(GrantJob {
            id,
            custodian: call.custodian,
            waiting: vec![(attachment, answer.id.clone())],
            answer,
        });
        None
    }

    /// The grants the agent answered since the last pass: each one's
    /// judgement, recorded when final, its result to every copy waiting.
    pub fn poll(&mut self) -> Vec<Reply> {
        let mut replies = Vec::new();
        let mut judged_now = Vec::new();
        while let Ok((id, judged)) = self.done_rx.try_recv() {
            let Some(at) = self.jobs.iter().position(|j| j.id == id) else {
                continue;
            };
            judged_now.push((self.jobs.remove(at), judged));
        }
        // An `already_unlocked` waits for the grants still with the agent:
        // the one that unlocked the keys may be among them (the agent takes
        // one request at a time, but their answers come back in any order),
        // and it is the one the run names.
        let (unlocked, others): (Vec<_>, Vec<_>) = judged_now
            .into_iter()
            .partition(|(_, j)| matches!(j, Err((Some(code), _)) if code == ALREADY_UNLOCKED));
        self.deferred.extend(unlocked);
        let mut ready = others;
        if self.jobs.is_empty() {
            ready.append(&mut self.deferred);
        }
        for (job, judged) in ready {
            let unlock_id = job.answer.unlock_id.clone();
            let outcome = match judged {
                Ok(unlocked) => {
                    // The run names the grant's verified signer, as the
                    // link path does ("released by").
                    let step =
                        self.unlocks
                            .granted(&unlock_id, &unlocked.signer, &unlocked.storage_kid);
                    log(&format!(
                        "unlock {unlock_id}: {}'s grant (signed by {}) opened storage key {}{}",
                        job.custodian,
                        unlocked.signer,
                        unlocked.storage_kid,
                        if step == Step::Ended {
                            ""
                        } else {
                            " after the unlock had ended"
                        }
                    ));
                    let judged = Final::of_step(step);
                    self.unlocks.record(&job.custodian, &job.answer, judged);
                    judged.outcome()
                }
                Err((Some(code), _)) if code == ALREADY_UNLOCKED => {
                    // Unlocked meanwhile (another grant, either path): the
                    // unlock is over, whatever this grant held.
                    self.unlocks.unlocked_by_another(&unlock_id);
                    let judged = Final::of_step(Step::Closed);
                    self.unlocks.record(&job.custodian, &job.answer, judged);
                    judged.outcome()
                }
                Err((Some(code), text)) if custody_grant::refuses_the_grant(&code) => {
                    log(&format!(
                        "unlock {unlock_id}: {}'s grant refused ({code})",
                        job.custodian
                    ));
                    let refusal = GrantRefusal::new(
                        GrantCode::of_str(&code).expect("a grant code"),
                        text.clone(),
                    );
                    let judged = Final::refused(&refusal);
                    self.unlocks.record(&job.custodian, &job.answer, judged);
                    self.unlocks.grant_refused(
                        &unlock_id,
                        &job.custodian,
                        Some(&code),
                        &text,
                        false,
                    );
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
                    self.unlocks.grant_refused(
                        &unlock_id,
                        &job.custodian,
                        code.as_deref(),
                        &text,
                        true,
                    );
                    UnlockOutcome::Refused
                }
            };
            for (attachment, re) in job.waiting {
                let bytes = UnlockResult::new(&re, &unlock_id, outcome)
                    .map(|r| r.to_json().to_string().into_bytes())
                    .unwrap_or_default();
                replies.push(Reply { attachment, bytes });
            }
        }
        replies
    }

    /// The custodian of each grant with the agent, in order (tests).
    #[cfg(test)]
    pub fn judging(&self) -> Vec<String> {
        self.jobs.iter().map(|j| j.custodian.clone()).collect()
    }
}

/// The agent's judgement of one grant (`custody_unlock_finish`): steps 1
/// to 5 and the sealed file.
fn judge(agent: &dyn CredAgentApi, request: &str, grant: &UnlockGrantWire) -> Judged {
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
