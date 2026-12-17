//! One `atem cred unlock`, shared by its two paths (e2e-encryption.md
//! "Unlock custody (#234)", "Unlock requests: the carrier", "`atem cred
//! unlock`"; the custody plan's row 11, and its fixes "Row 11 (from row
//! 4)" and "Row 11 (from row 10's report)"). Behind the debug-only gate
//! `HostFeatures::custody` (the hook's `host.unlock`) until the cutover.
//!
//! A locked host asks every unlock custodian at its committed head at
//! once, over two paths:
//! - **the Astation link**, when the paired Astation is a custodian and its
//!   link is authenticated: today's `unlockRequest` with `unlock_id`
//!   (`memory::custody_unlock`, run by the `atem cred unlock` operation);
//! - **r9**: an `unlock_requested` hint to each custodian, which fetches
//!   the request (`unlock_get`) and answers it (`unlock_answer`) over its
//!   own end-to-end channel (the bridge's `custody/unlock_pass.rs`, and
//!   `R9Host`'s ops and hints).
//!
//! [`Unlocks`] is the one record both read and move: the shared core's
//! [`UnlockRun`] (what ends the unlock: a grant the cred agent accepted, the
//! owner's denial, or expiry; the first grant that verifies and opens the
//! file wins, as the agent itself unlocks only once), its requests (each
//! `unlock_id` with the exact statement and signature `unlock_pending`
//! hands out), the r9 path's [`AnswerMemo`], and what each side hasn't
//! seen yet: the operation's [`Event`]s (refusals recorded by r9 as they
//! come), the bridge's [`Order`]s (hints to sign, unlocks to resolve).
//!
//! **Expiry.** Each request lasts `UNLOCK_TTL_MS` (300 s) from its
//! `created_at` on the host clock (`host_now`, §R9.5's wall ms, the clock
//! push hints are signed on), and the run ends `expired` when none is open
//! ([`Unlocks::expire_due`], called by the bridge's pass and by the
//! operation's own wait). The run no longer ends because the link has
//! nothing waiting (row 10's stand-in): it waits for its custodians until
//! it expires, with no Astation link at all, and when the paired Astation
//! isn't a custodian.
//!
//! **Kept after the run** (plan-fixes "Row 11 (from row 4)", I1): every
//! unlock the host asked about stays known to the memo until its
//! `expires_at` + 300 s ([`AnswerMemo::prune`]), whatever ended it, so a
//! resend of the grant that ended it gets `accepted` and another
//! custodian's late answer `ended`, never `stale_target`.
//!
//! **A runtime restart ends the unlock** (the plan's fix "Row 11: decide
//! whether an unlock outlives a runtime restart"; decided here): the run is
//! in memory only, as an approval's push state is. `atem cred unlock` runs
//! inside the runtime, so a restart ends the command too (its CLI reads the
//! runtime going away as a failure), and the cred agent's `E`s of a begun
//! unlock are dropped by the next `custody_unlock_begin`. A custodian's
//! later answer to the lost unlock gets `stale_target` (the memo went with
//! the runtime); its prompt closes at its own expiry. Nothing durable would
//! help: `E` lives in the agent's memory, and a request whose `E` is gone
//! can never be granted.
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard};

use atem_client::custody::unlock::{
    Answer, DeniedCode, Ended, HeldKid, Step, UnlockRun, request_hash,
};
use atem_client::encoding::Hash32;
use atem_client::push::UnlockReason;
use atem_client::session::unlock::{AnswerMemo, Final, UnlockAnswer, UnlockOutcome};
use tokio::sync::watch;

use crate::memory::cred_agent::CredAgentApi;

/// The clock requests expire on: the host clock's wall ms (§R9.5).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// One request of the run: its `unlock_id`, the exact
/// `atem-unlock-request-v1` statement and unlock-auth signature
/// (`unlock_pending`'s, and the link's `unlockRequest`'s), the kid it asks
/// for, and its window on the host clock.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub unlock_id: String,
    pub statement: Vec<u8>,
    pub signature: [u8; 64],
    pub storage_kid: String,
    pub created_at: u64,
    pub expires_at: u64,
}

impl Request {
    /// `SHA-256(statement)`: the hints' sealed `request_hash`, and what a
    /// grant names.
    pub fn request_hash(&self) -> Hash32 {
        request_hash(&self.statement)
    }
}

impl std::fmt::Debug for Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Request")
            .field("unlock_id", &self.unlock_id)
            .field("storage_kid", &self.storage_kid)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// What the operation hasn't been told yet, from the r9 path and the hints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// A custodian's automatic refusal over r9, recorded: the unlock stays
    /// open (a `storage_kid_not_current` with `held` may start the retry).
    Recorded {
        unlock_id: String,
        custodian: String,
        code: DeniedCode,
        reason: String,
        held: Option<HeldKid>,
    },
    /// A custodian's grant over r9 that didn't unlock: refused by its own
    /// bytes (`code` the grant's, `unlock_result` `refused`, recorded), or
    /// not taken for a fault of this host's (`host_fault`: answered
    /// `refused`, not recorded, so its resend is judged afresh).
    GrantRefused {
        custodian: String,
        code: Option<String>,
        text: String,
        host_fault: bool,
    },
    /// Hints signed for these custodians (the unlock's first ones, or a
    /// custodian promoted while it is open).
    Hinted {
        unlock_id: String,
        custodians: Vec<String>,
    },
    /// No hint goes for this unlock, and why.
    NotHinted { unlock_id: String, why: String },
}

/// What the bridge hasn't done yet for the run's unlocks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Order {
    /// Sign and send the unlock's hints, one per custodian at the committed
    /// head: within 120 s of `created_at`, once the link can carry them.
    Open {
        unlock_id: String,
        request_hash: Hash32,
        created_at: u64,
    },
    /// Sign each of these unlocks' resolved hint (once each).
    Close {
        unlock_ids: Vec<String>,
        reason: UnlockReason,
    },
}

/// How the run ended, as the operation reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A custodian's grant the cred agent accepted.
    Granted {
        unlock_id: String,
        custodian: String,
        storage_kid: String,
    },
    /// The owner's denial (`owner_denied`), with "Deny and revoke"'s
    /// `revoked`, and its reason as sent.
    Denied {
        unlock_id: String,
        custodian: String,
        revoked: bool,
        reason: String,
    },
    /// Every request expired.
    Expired,
    /// The keys were unlocked otherwise meanwhile (the agent answered a
    /// grant `already_unlocked`).
    UnlockedMeanwhile,
    /// The operation ended first (its CLI went away, or it failed).
    Cancelled,
}

impl Outcome {
    /// The resolved hints' reason.
    fn reason(&self) -> UnlockReason {
        match self {
            Outcome::Granted { .. } | Outcome::UnlockedMeanwhile => UnlockReason::Granted,
            Outcome::Denied { .. } => UnlockReason::Denied,
            // A cancelled unlock is no longer asked: its prompts close as
            // at expiry (Atem's reading: no reason says "withdrawn").
            Outcome::Expired | Outcome::Cancelled => UnlockReason::Expired,
        }
    }
}

/// A run's id (one per `atem cred unlock`).
pub type RunId = u64;

struct Run {
    id: RunId,
    run: UnlockRun,
    requests: Vec<Request>,
    /// The cred agent its grants go to (the operation's, bound to the
    /// pairing it started under).
    agent: Arc<dyn CredAgentApi>,
    events: VecDeque<Event>,
    outcome: Option<Outcome>,
    /// Resolved (its hint ordered) already: each unlock once.
    closed: BTreeSet<String>,
    /// Custodians a hint was signed for.
    hinted: BTreeSet<String>,
    /// An open hint of the run was acknowledged by the relay.
    delivered: bool,
}

impl Run {
    fn open_requests(&self) -> impl Iterator<Item = &Request> {
        self.requests
            .iter()
            .filter(|r| self.outcome.is_none() && self.run.is_open(&r.unlock_id))
    }

    fn holds(&self, unlock_id: &str) -> bool {
        self.requests.iter().any(|r| r.unlock_id == unlock_id)
    }
}

#[derive(Default)]
struct State {
    memo: AnswerMemo,
    run: Option<Run>,
    runs: RunId,
    orders: VecDeque<Order>,
}

impl State {
    /// Resolves every unlock of the run not resolved yet (`close_unlocks`),
    /// once it ended.
    fn close_ended(&mut self) {
        let Some(run) = self.run.as_mut() else {
            return;
        };
        let Some(outcome) = &run.outcome else {
            return;
        };
        let reason = outcome.reason();
        let ids: Vec<String> = run
            .requests
            .iter()
            .map(|r| r.unlock_id.clone())
            .filter(|id| !run.closed.contains(id))
            .collect();
        if ids.is_empty() {
            return;
        }
        run.closed.extend(ids.iter().cloned());
        self.orders.push_back(Order::Close {
            unlock_ids: ids,
            reason,
        });
    }

    /// The run's end as its `UnlockRun` gave it.
    fn ended_by_run(run: &mut Run, reason: Option<String>) {
        if run.outcome.is_some() {
            return;
        }
        run.outcome = match run.run.ended() {
            Some(Ended::Granted { .. }) | None => return,
            Some(Ended::OwnerDenied {
                unlock_id,
                custodian,
                revoked,
            }) => Some(Outcome::Denied {
                unlock_id: unlock_id.clone(),
                custodian: custodian.clone(),
                revoked: *revoked,
                reason: reason.unwrap_or_default(),
            }),
            Some(Ended::Expired) => Some(Outcome::Expired),
        };
    }

    fn run_mut(&mut self, id: RunId) -> Option<&mut Run> {
        self.run.as_mut().filter(|r| r.id == id)
    }
}

struct Inner {
    state: Mutex<State>,
    version: watch::Sender<u64>,
    clock: Clock,
}

/// The unlock record the operation and the bridge share (see the module
/// docs). Cloning shares it.
#[derive(Clone)]
pub struct Unlocks {
    inner: Arc<Inner>,
}

impl Default for Unlocks {
    fn default() -> Self {
        Self::new()
    }
}

impl Unlocks {
    /// On the host clock (`host_now`).
    pub fn new() -> Self {
        Self::with_clock(Arc::new(|| {
            crate::session_protocol::membership::host_now().wall_ms
        }))
    }

    /// On `clock` (tests).
    pub fn with_clock(clock: Clock) -> Self {
        Unlocks {
            inner: Arc::new(Inner {
                state: Mutex::new(State::default()),
                version: watch::channel(0).0,
                clock,
            }),
        }
    }

    /// The host clock's wall ms, as requests expire on it.
    pub fn now(&self) -> u64 {
        (self.inner.clock)()
    }

    fn state(&self) -> MutexGuard<'_, State> {
        // A panic while held leaves the record as it was: keep serving it.
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Tells the operation (and anyone else waiting) something changed.
    fn changed(&self) {
        self.inner.version.send_modify(|v| *v += 1);
    }

    /// A receiver that wakes at every change.
    pub fn subscribe(&self) -> watch::Receiver<u64> {
        self.inner.version.subscribe()
    }

    /// A request made at `created_at` (host clock), expiring `ttl_ms` later
    /// (300 s; tests shorten it).
    pub fn request(
        &self,
        unlock_id: String,
        statement: Vec<u8>,
        signature: [u8; 64],
        storage_kid: String,
        ttl_ms: u64,
    ) -> Request {
        let created_at = self.now();
        Request {
            unlock_id,
            statement,
            signature,
            storage_kid,
            created_at,
            expires_at: created_at.saturating_add(ttl_ms),
        }
    }

    // ── The operation's side ──

    /// A new run of one request, its grants judged by `agent`. A run still
    /// open (none should be: one operation at a time) is cancelled first.
    /// Its hints are ordered and the memo knows it.
    pub fn start(&self, agent: Arc<dyn CredAgentApi>, request: Request) -> RunId {
        let mut state = self.state();
        if let Some(run) = state.run.as_mut()
            && run.outcome.is_none()
        {
            run.outcome = Some(Outcome::Cancelled);
        }
        state.close_ended();
        state.runs += 1;
        let id = state.runs;
        state.memo.asked(&request.unlock_id, request.expires_at);
        state.orders.push_back(Order::Open {
            unlock_id: request.unlock_id.clone(),
            request_hash: request.request_hash(),
            created_at: request.created_at,
        });
        state.run = Some(Run {
            id,
            run: UnlockRun::new(&request.unlock_id, &request.storage_kid),
            requests: vec![request],
            agent,
            events: VecDeque::new(),
            outcome: None,
            closed: BTreeSet::new(),
            hinted: BTreeSet::new(),
            delivered: false,
        });
        drop(state);
        self.changed();
        id
    }

    /// The retry for a held kid (plan ruling O10), a new unlock beside the
    /// first: its hints ordered, the memo knows it. False when the run
    /// takes no retry (`UnlockRun::retry`).
    pub fn retry(&self, id: RunId, request: Request) -> bool {
        let mut state = self.state();
        let Some(run) = state.run_mut(id) else {
            return false;
        };
        if run.outcome.is_some() || !run.run.retry(&request.unlock_id, &request.storage_kid) {
            return false;
        }
        let order = Order::Open {
            unlock_id: request.unlock_id.clone(),
            request_hash: request.request_hash(),
            created_at: request.created_at,
        };
        let (unlock_id, expires_at) = (request.unlock_id.clone(), request.expires_at);
        run.requests.push(request);
        state.memo.asked(&unlock_id, expires_at);
        state.orders.push_back(order);
        drop(state);
        self.changed();
        true
    }

    /// `custodian`'s answer on the Astation link to `unlock_id` (a denial,
    /// or a grant the agent accepted, with the kid it opened): the run's
    /// step. `reason` is a denial's, as sent.
    pub fn link_answer(
        &self,
        id: RunId,
        unlock_id: &str,
        custodian: &str,
        answer: Answer,
        reason: &str,
        storage_kid: Option<&str>,
    ) -> Step {
        let mut state = self.state();
        let Some(run) = state.run_mut(id) else {
            return Step::Closed;
        };
        let step = Self::apply(run, unlock_id, custodian, answer, reason, storage_kid);
        state.close_ended();
        drop(state);
        self.changed();
        step
    }

    /// One answer applied to `run` (the outcome kept on its end).
    fn apply(
        run: &mut Run,
        unlock_id: &str,
        custodian: &str,
        answer: Answer,
        reason: &str,
        storage_kid: Option<&str>,
    ) -> Step {
        let granted = matches!(answer, Answer::Granted);
        // A grant the agent accepted after another path found the keys
        // unlocked (`already_unlocked`, judged first by a race between the
        // two): this grant is what unlocked them, and the run names it.
        let meanwhile = matches!(run.outcome, Some(Outcome::UnlockedMeanwhile));
        if run.outcome.is_some() && !(granted && meanwhile) {
            return Step::Closed;
        }
        if meanwhile {
            run.outcome = None;
        }
        let step = run.run.answer(unlock_id, custodian, answer);
        if step == Step::Ended {
            if granted {
                run.outcome = Some(Outcome::Granted {
                    unlock_id: unlock_id.to_owned(),
                    custodian: custodian.to_owned(),
                    storage_kid: storage_kid.unwrap_or_default().to_owned(),
                });
            } else {
                State::ended_by_run(run, Some(reason.to_owned()));
            }
        }
        step
    }

    /// The requests whose time passed at `now` expire (`close(Expired)`
    /// each); the run ends `expired` with the last. The memo forgets what
    /// it no longer keeps. Gives whether anything changed.
    pub fn expire_due(&self, now: u64) -> bool {
        let mut state = self.state();
        state.memo.prune(now);
        let Some(run) = state.run.as_mut() else {
            return false;
        };
        if run.outcome.is_some() {
            return false;
        }
        let due: Vec<String> = run
            .requests
            .iter()
            .filter(|r| r.expires_at <= now && run.run.is_open(&r.unlock_id))
            .map(|r| r.unlock_id.clone())
            .collect();
        if due.is_empty() {
            return false;
        }
        for unlock_id in &due {
            run.run.expire(unlock_id);
        }
        State::ended_by_run(run, None);
        let ended = run.outcome.is_some();
        // Each expired one resolved `expired` now; with the run's end every
        // other one too (none is left open by then).
        run.closed.extend(due.iter().cloned());
        state.orders.push_back(Order::Close {
            unlock_ids: due,
            reason: UnlockReason::Expired,
        });
        if ended {
            state.close_ended();
        }
        drop(state);
        self.changed();
        true
    }

    /// The operation ended without the run's end (its CLI went away, or
    /// it failed): the run ends, its unlocks are resolved, a later answer
    /// gets `ended`.
    pub fn cancel(&self, id: RunId) {
        let mut state = self.state();
        let Some(run) = state.run_mut(id) else {
            return;
        };
        if run.outcome.is_some() {
            return;
        }
        run.outcome = Some(Outcome::Cancelled);
        state.close_ended();
        drop(state);
        self.changed();
    }

    /// The keys were unlocked otherwise meanwhile: the run ends.
    pub fn unlocked_meanwhile(&self, id: RunId) {
        let mut state = self.state();
        let Some(run) = state.run_mut(id) else {
            return;
        };
        if run.outcome.is_some() {
            return;
        }
        run.outcome = Some(Outcome::UnlockedMeanwhile);
        state.close_ended();
        drop(state);
        self.changed();
    }

    /// What the operation hasn't seen yet.
    pub fn take_events(&self, id: RunId) -> Vec<Event> {
        self.state()
            .run_mut(id)
            .map(|run| run.events.drain(..).collect())
            .unwrap_or_default()
    }

    /// How the run ended, once it did.
    pub fn outcome(&self, id: RunId) -> Option<Outcome> {
        self.state().run_mut(id).and_then(|run| run.outcome.clone())
    }

    /// Recorded automatic refusals, each custodian's latest per request.
    pub fn recorded(&self, id: RunId) -> Vec<atem_client::custody::unlock::Recorded> {
        self.state()
            .run_mut(id)
            .map(|run| run.run.recorded().to_vec())
            .unwrap_or_default()
    }

    /// Whether `unlock_id` is one of the run's requests still open.
    pub fn is_open(&self, id: RunId, unlock_id: &str) -> bool {
        self.state()
            .run_mut(id)
            .is_some_and(|run| run.outcome.is_none() && run.run.is_open(unlock_id))
    }

    /// The kid to ask again for after `held` (`UnlockRun::retry_kid`).
    pub fn retry_kid(&self, id: RunId, held: &HeldKid, file_kids: &[&str]) -> Option<String> {
        self.state()
            .run_mut(id)
            .filter(|run| run.outcome.is_none())
            .and_then(|run| run.run.retry_kid(held, file_kids))
    }

    /// Whether a relay acknowledged an open hint of the run.
    pub fn delivered(&self, id: RunId) -> bool {
        self.state().run_mut(id).is_some_and(|run| run.delivered)
    }

    /// The custodians hints were signed for (tests).
    #[cfg(test)]
    pub fn hinted(&self, id: RunId) -> Vec<String> {
        self.state()
            .run_mut(id)
            .map(|run| run.hinted.iter().cloned().collect())
            .unwrap_or_default()
    }

    // ── The bridge's side ──

    /// The bridge's orders, in order.
    pub fn take_orders(&self) -> Vec<Order> {
        self.state().orders.drain(..).collect()
    }

    /// Whether `unlock_id` is open in the current run (an `Open` order not
    /// acted on yet is dropped once it isn't).
    pub fn open(&self, unlock_id: &str) -> bool {
        self.state()
            .run
            .as_ref()
            .is_some_and(|run| run.open_requests().any(|r| r.unlock_id == unlock_id))
    }

    /// Hints went to `custodians` for `unlock_id`.
    pub fn hinted_for(&self, unlock_id: &str, custodians: Vec<String>) {
        if custodians.is_empty() {
            return;
        }
        let mut state = self.state();
        let Some(run) = state.run.as_mut().filter(|r| r.holds(unlock_id)) else {
            return;
        };
        run.hinted.extend(custodians.iter().cloned());
        run.events.push_back(Event::Hinted {
            unlock_id: unlock_id.to_owned(),
            custodians,
        });
        drop(state);
        self.changed();
    }

    /// No hint goes for `unlock_id`.
    pub fn not_hinted(&self, unlock_id: &str, why: &str) {
        let mut state = self.state();
        let Some(run) = state.run.as_mut().filter(|r| r.holds(unlock_id)) else {
            return;
        };
        run.events.push_back(Event::NotHinted {
            unlock_id: unlock_id.to_owned(),
            why: why.to_owned(),
        });
        drop(state);
        self.changed();
    }

    /// The relay acknowledged an open hint of one of these unlocks.
    pub fn delivered_for(&self, unlock_ids: &[String]) {
        let mut state = self.state();
        let Some(run) = state.run.as_mut() else {
            return;
        };
        if !run.delivered && unlock_ids.iter().any(|id| run.holds(id)) {
            run.delivered = true;
            drop(state);
            self.changed();
        }
    }

    /// `unlock_get`: the open request's statement and signature, none for
    /// an unknown or ended `unlock_id` (`stale_target`).
    pub fn pending(&self, unlock_id: &str) -> Option<(Vec<u8>, [u8; 64])> {
        self.state().run.as_ref().and_then(|run| {
            run.open_requests()
                .find(|r| r.unlock_id == unlock_id)
                .map(|r| (r.statement.clone(), r.signature))
        })
    }

    /// The outcome `custodian`'s first copy of `answer` got.
    pub fn first(&self, custodian: &str, answer: &UnlockAnswer) -> Option<UnlockOutcome> {
        self.state().memo.first(custodian, answer)
    }

    /// Whether the memo still knows `unlock_id` at `now`.
    pub fn knows(&self, unlock_id: &str, now: u64) -> bool {
        self.state().memo.knows(unlock_id, now)
    }

    /// Records a final judgement of `custodian`'s answer.
    pub fn record(&self, custodian: &str, answer: &UnlockAnswer, judged: Final) {
        self.state().memo.record(custodian, answer, judged);
    }

    /// `custodian`'s denial over r9 judged by the run (the memo knows the
    /// unlock): `accepted` for the owner's denial that ended it, `recorded`
    /// for an automatic refusal (told to the operation), `ended` for an
    /// unlock no longer open. The judgement is recorded in the memo.
    pub fn judge_denied(
        &self,
        custodian: &str,
        answer: &UnlockAnswer,
        denied: &atem_client::session::unlock::Denied,
    ) -> UnlockOutcome {
        let mut state = self.state();
        let step = match state.run.as_mut().filter(|r| r.holds(&answer.unlock_id)) {
            None => Step::Closed,
            Some(run) => {
                let step = Self::apply(
                    run,
                    &answer.unlock_id,
                    custodian,
                    denied.answer(),
                    &denied.reason,
                    None,
                );
                if step == Step::Recorded {
                    run.events.push_back(Event::Recorded {
                        unlock_id: answer.unlock_id.clone(),
                        custodian: custodian.to_owned(),
                        code: denied.code,
                        reason: denied.reason.clone(),
                        held: denied
                            .held
                            .clone()
                            .filter(|_| denied.code == DeniedCode::StorageKidNotCurrent),
                    });
                }
                step
            }
        };
        state.close_ended();
        let judged = Final::of_step(step);
        state.memo.record(custodian, answer, judged);
        drop(state);
        self.changed();
        judged.outcome()
    }

    /// What a grant for `unlock_id` is judged with: the run's agent and the
    /// request's statement (standard base64), while the request is open.
    pub fn grant_target(&self, unlock_id: &str) -> Option<(Arc<dyn CredAgentApi>, String)> {
        use base64::Engine;
        let state = self.state();
        let run = state.run.as_ref()?;
        let request = run.open_requests().find(|r| r.unlock_id == unlock_id)?;
        Some((
            run.agent.clone(),
            base64::engine::general_purpose::STANDARD.encode(&request.statement),
        ))
    }

    /// A grant over r9 the agent accepted (it opened `E` and its key opened
    /// the sealed file carrying `storage_kid`): the run's step.
    pub fn granted(&self, unlock_id: &str, custodian: &str, storage_kid: &str) -> Step {
        let mut state = self.state();
        let step = match state.run.as_mut().filter(|r| r.holds(unlock_id)) {
            None => Step::Closed,
            Some(run) => Self::apply(
                run,
                unlock_id,
                custodian,
                Answer::Granted,
                "",
                Some(storage_kid),
            ),
        };
        state.close_ended();
        drop(state);
        self.changed();
        step
    }

    /// The agent answered a grant `already_unlocked`: the keys are unlocked,
    /// the run (if it held `unlock_id`) ends.
    pub fn unlocked_by_another(&self, unlock_id: &str) {
        let id = {
            let state = self.state();
            match state.run.as_ref().filter(|r| r.holds(unlock_id)) {
                Some(run) => run.id,
                None => return,
            }
        };
        self.unlocked_meanwhile(id);
    }

    /// A grant over r9 that didn't unlock (see [`Event::GrantRefused`]).
    pub fn grant_refused(
        &self,
        unlock_id: &str,
        custodian: &str,
        code: Option<&str>,
        text: &str,
        host_fault: bool,
    ) {
        let mut state = self.state();
        let Some(run) = state.run.as_mut().filter(|r| r.holds(unlock_id)) else {
            return;
        };
        run.events.push_back(Event::GrantRefused {
            custodian: custodian.to_owned(),
            code: code.map(str::to_owned),
            text: text.to_owned(),
            host_fault,
        });
        drop(state);
        self.changed();
    }

    /// Whether anything is left for the bridge: a run, orders, or unlocks
    /// the memo still keeps (it then wakes every pass).
    pub fn idle(&self) -> bool {
        let state = self.state();
        state.run.as_ref().is_none_or(|r| r.outcome.is_some())
            && state.orders.is_empty()
            && state.memo.is_empty()
    }
}

/// The default TTL of a request (300 s; tests).
#[cfg(test)]
pub const TTL_MS: u64 = atem_client::custody::unlock::UNLOCK_TTL_MS;

#[cfg(test)]
#[path = "unlock_tests.rs"]
mod tests;
