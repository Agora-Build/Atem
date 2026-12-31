//! The host's open unlocks, each shared by its two paths (e2e-encryption.md
//! "Unlock custody (#234)", "Unlock requests: the carrier", "`atem cred
//! unlock`"), on a host with a pinned list.
//!
//! At most one is open for the whole host and one for each session
//! (designs/credentials.md "Unlock"): a [`Run`] each, its requests with the
//! [`Ask`] every custodian reads beside them. A grant for the whole host
//! ends the sessions' as granted; a lock ends them all, but for the copy of a
//! lock by command (`lock_state.rs`), and a session's end its own
//! ([`Unlocks::withdraw`]).
//!
//! Each asks every unlock custodian at the committed head at once, over two
//! paths:
//! - **the Astation link**, when the paired Astation is a custodian and its
//!   link is authenticated: today's `unlockRequest` with `unlock_id`
//!   (`memory::custody_unlock`, run by the `atem cred unlock` operation);
//! - **r9**: an `unlock_requested` hint to each custodian, which fetches
//!   the request (`unlock_get`) and answers it (`unlock_answer`) over its
//!   own end-to-end channel (the bridge's `custody/unlock_pass.rs`, and
//!   `R9Host`'s ops and hints).
//!
//! [`Unlocks`] is the one record both read and move: per run, the shared core's
//! [`UnlockRun`] (what ends the unlock: a grant the cred agent accepted, the
//! owner's denial, or expiry; the first grant that verifies and opens the
//! file wins, as the agent itself unlocks only once), and its requests (each
//! `unlock_id` with the exact statement and signature `unlock_pending`
//! hands out); the r9 path's [`AnswerMemo`], and what each side hasn't
//! seen yet: the operation's [`Event`]s (refusals recorded by r9 as they
//! come), the bridge's [`Order`]s (hints to sign, unlocks to resolve).
//!
//! **The agent's acceptance is the run's end** (row 11's review, I1 and
//! I2). The record counts the run's grants with the agent, on both paths
//! ([`Unlocks::begin_grant`], [`Unlocks::end_grant`]). While any is out, no
//! other end is final: no request expires, the owner's denial waits as
//! the run's pending end (its r9 `unlock_result` held: [`Judged::Held`]),
//! and so does the operation's going away; new grants and fetches are
//! refused as for an ended unlock. A grant the agent accepts ends the run
//! `Granted`, named by its signer, even when its own request's time
//! passed meanwhile, resolving every unlock of the run (a retry's too);
//! the held denials then get `ended`. When every grant out was refused,
//! the end that waited applies (the denial `accepted`). The hold is
//! bounded by the agent's judgement. An end that isn't a grant (denied,
//! expired, cancelled) drops the run's `E`s in the agent too
//! (`custody_unlock_end`, [`Unlocks::requests_of`]; the custody plan's row
//! 13): the operation asks it before it reports the end, and a run the
//! operation left (its CLI gone) asks it as it goes, so the agent itself
//! orders "end" against "finish" and no `E` outlives a run that ended
//! otherwise.
//!
//! **A grant ahead of its lock statement.** The two paths aren't ordered: a
//! grant on the link may come before the statement that clears a lock by
//! hand, which its app stores at the Station first. [`Unlocks::judge`] has
//! the agent judge such a grant once more, with the Station's newest
//! statement, for which it waits [`LOCK_READ_WAIT`] at most.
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
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use atem_client::custody::unlock::{
    Answer, Ask, AskedBy, DeniedCode, Ended, HeldKid, Step, UnlockRun, request_hash,
};
use atem_client::encoding::Hash32;
use atem_client::push::UnlockReason;
use atem_client::session::unlock::{AnswerMemo, Final, UnlockAnswer, UnlockOutcome};
use tokio::sync::watch;

use crate::memory::cred_agent::CredAgentApi;
use crate::memory::cred_keys::Coded;
use crate::memory::custody_grant::{LOCKED_BY_MANAGER, Unlocked};
use crate::memory::storage_key::UnlockGrantWire;

/// How long a grant waits for the Station's newest lock statement, at most.
const LOCK_READ_WAIT: Duration = Duration::from_secs(10);

/// The clock requests expire on: the host clock's wall ms (§R9.5).
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// One request of the run: its `unlock_id`, the exact
/// `atem-unlock-request-v1` statement and unlock-auth signature and the
/// `ask` beside them (`unlock_pending`'s, and the link's `unlockRequest`'s),
/// the kid it asks for, and its window on the host clock.
#[derive(Clone, PartialEq, Eq)]
pub struct Request {
    pub unlock_id: String,
    pub statement: Vec<u8>,
    pub signature: [u8; 64],
    pub ask: Ask,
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

impl From<&Request> for Asked {
    fn from(request: &Request) -> Asked {
        Asked {
            unlock_id: request.unlock_id.clone(),
            statement: request.statement.clone(),
            signature: request.signature,
            ask: request.ask.clone(),
        }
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
    /// The host ended it, and why: it was locked, or the session it was for
    /// ended.
    Withdrawn(&'static str),
}

impl Outcome {
    /// The resolved hints' reason.
    fn reason(&self) -> UnlockReason {
        match self {
            Outcome::Granted { .. } | Outcome::UnlockedMeanwhile => UnlockReason::Granted,
            Outcome::Denied { .. } => UnlockReason::Denied,
            // An unlock no longer asked: its prompts close as at expiry
            // (Atem's reading: no reason says "withdrawn").
            Outcome::Expired | Outcome::Cancelled | Outcome::Withdrawn(_) => UnlockReason::Expired,
        }
    }
}

/// A run's id (one per unlock).
pub type RunId = u64;

/// The session an unlock asked for by `by` is for; none for the whole host.
pub fn session_of(by: &AskedBy) -> Option<&str> {
    match by {
        AskedBy::Session { session_id } => Some(session_id),
        AskedBy::Auto | AskedBy::Person => None,
    }
}

/// An open request as a custodian reads it (`unlock_pending`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    pub unlock_id: String,
    pub statement: Vec<u8>,
    pub signature: [u8; 64],
    pub ask: Ask,
}

/// A grant the cred agent is judging (or about to), counted on its run
/// while it is out ([`Unlocks::begin_grant`], [`Unlocks::end_grant`]). A
/// ticket dropped before it was ended (the operation's future dropped
/// while the agent judges, its CLI gone; a job dropped) ends it as not
/// taken, so the run's count never stays up (row 11's re-review, R1).
pub struct GrantTicket {
    pub run: RunId,
    pub unlock_id: String,
    /// The run's agent.
    pub agent: Arc<dyn CredAgentApi>,
    /// The request's statement, standard base64 (what
    /// `custody_unlock_finish` takes).
    pub request: String,
    unlocks: Unlocks,
    ended: std::sync::atomic::AtomicBool,
}

impl Drop for GrantTicket {
    fn drop(&mut self) {
        if !self.ended.load(std::sync::atomic::Ordering::SeqCst) {
            let unlocks = self.unlocks.clone();
            unlocks.end_grant(self, GrantEnd::NotTaken);
        }
    }
}

/// How the cred agent answered a grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantEnd {
    /// It opened `E` and its key opened the sealed file carrying
    /// `storage_kid`: the keys are unlocked, by the grant `signer` signed.
    Unlocked { signer: String, storage_kid: String },
    /// The keys were unlocked already (`already_unlocked`).
    AlreadyUnlocked,
    /// It didn't unlock: refused by its bytes, or a fault of the host's.
    NotTaken,
}

/// How a denial was judged: now, or held until the run's grants with the
/// agent are judged ([`Unlocks::take_resolved`] gives its outcome then).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Judged {
    Now(UnlockOutcome),
    Held,
}

/// A held denial's outcome, once the run settled: the custodian, the
/// answer's digest and what it got (recorded in the memo already).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub custodian: String,
    pub digest: Hash32,
    pub outcome: UnlockOutcome,
}

/// An end that waits while a grant of the run is with the agent.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Pending {
    /// The owner's denial, `digest` its r9 answer's (none on the link).
    Denied {
        unlock_id: String,
        custodian: String,
        revoked: bool,
        reason: String,
        digest: Option<Hash32>,
    },
    /// The operation ended first, or the host withdrew the unlock.
    Ends(Outcome),
}

struct Run {
    id: RunId,
    /// Who asks, and for whom.
    by: AskedBy,
    run: UnlockRun,
    requests: Vec<Request>,
    /// The cred agent its grants go to (the operation's, bound to the
    /// pairing it started under).
    agent: Arc<dyn CredAgentApi>,
    events: VecDeque<Event>,
    outcome: Option<Outcome>,
    /// Grants with the agent (queued or judged), both paths: while any is
    /// out, no other end is final (a grant it accepts must end the run).
    out: u32,
    /// The end that waits for them: the owner's denial, or the operation
    /// gone. Expiry waits too (no request expires while a grant is out).
    pending: Option<Pending>,
    /// r9 denials whose `unlock_result` waits for the run to settle.
    held: Vec<(String, UnlockAnswer)>,
    /// A grant was answered `already_unlocked`: the keys are unlocked, by
    /// a grant still out or by another path.
    saw_unlocked: bool,
    /// Resolved (its hint ordered) already: each unlock once.
    closed: BTreeSet<String>,
    /// Custodians a hint was signed for.
    hinted: BTreeSet<String>,
    /// An open hint of the run was acknowledged by the relay.
    delivered: bool,
    /// The operation read its end, or went away: once it ended, the run
    /// goes too.
    left: bool,
}

impl Run {
    /// The run takes answers: not ended, no end waiting.
    fn live(&self) -> bool {
        self.outcome.is_none() && self.pending.is_none()
    }

    fn open_requests(&self) -> impl Iterator<Item = &Request> {
        self.requests
            .iter()
            .filter(|r| self.live() && self.run.is_open(&r.unlock_id))
    }

    fn holds(&self, unlock_id: &str) -> bool {
        self.requests.iter().any(|r| r.unlock_id == unlock_id)
    }

    /// The run ends with `outcome`: no end waits any more, and each held
    /// denial gets `ended` (the caller gives the one that ended it its own).
    fn end(&mut self, outcome: Outcome, resolved: &mut Vec<(String, UnlockAnswer, Final)>) {
        self.outcome = Some(outcome);
        self.pending = None;
        for (custodian, answer) in self.held.drain(..) {
            resolved.push((custodian, answer, Final::of_step(Step::Closed)));
        }
    }

    /// Once no grant is out: a grant answered `already_unlocked` with
    /// nothing of the run unlocking ends it `UnlockedMeanwhile`; else the
    /// end that waited applies (the owner's denial `accepted`, its other
    /// held denials `ended`; the operation gone, `Cancelled`; the host's
    /// own, `Withdrawn`).
    fn settle(&mut self, resolved: &mut Vec<(String, UnlockAnswer, Final)>) {
        if self.out > 0 || self.outcome.is_some() {
            return;
        }
        if self.saw_unlocked {
            self.end(Outcome::UnlockedMeanwhile, resolved);
            return;
        }
        match self.pending.take() {
            None => {}
            Some(Pending::Ends(outcome)) => self.end(outcome, resolved),
            Some(Pending::Denied {
                unlock_id,
                custodian,
                revoked,
                reason,
                digest,
            }) => {
                self.run.answer(
                    &unlock_id,
                    &custodian,
                    Answer::Denied {
                        code: DeniedCode::OwnerDenied,
                        revoked,
                        held: None,
                    },
                );
                let mut held = std::mem::take(&mut self.held);
                if let Some(digest) = digest
                    && let Some(at) = held
                        .iter()
                        .position(|(c, a)| *c == custodian && a.digest() == digest)
                {
                    let (c, a) = held.remove(at);
                    resolved.push((c, a, Final::of_step(Step::Ended)));
                }
                self.held = held;
                self.end(
                    Outcome::Denied {
                        unlock_id,
                        custodian,
                        revoked,
                        reason,
                    },
                    resolved,
                );
            }
        }
    }
}

#[derive(Default)]
struct State {
    memo: AnswerMemo,
    /// At most one not ended for the whole host, and one for each session.
    runs: Vec<Run>,
    /// How many runs were started: the last one's id.
    started: RunId,
    orders: VecDeque<Order>,
    /// Held denials' outcomes, for the bridge.
    resolved: Vec<Resolved>,
    lock_read: LockRead,
}

/// The read of the Station's newest lock statement that a grant refused for
/// a lock by hand waits for: asked for, under way in the bridge, or none.
#[derive(Default, PartialEq, Eq)]
enum LockRead {
    #[default]
    None,
    Due,
    UnderWay,
}

impl State {
    /// Resolves every unlock of the runs that ended not resolved yet; the
    /// ones whose operation left are forgotten once no grant of them is out.
    fn close_ended(&mut self) {
        for run in &mut self.runs {
            let Some(outcome) = &run.outcome else {
                continue;
            };
            let reason = outcome.reason();
            let ids: Vec<String> = run
                .requests
                .iter()
                .map(|r| r.unlock_id.clone())
                .filter(|id| !run.closed.contains(id))
                .collect();
            if ids.is_empty() {
                continue;
            }
            run.closed.extend(ids.iter().cloned());
            self.orders.push_back(Order::Close {
                unlock_ids: ids,
                reason,
            });
        }
        self.runs
            .retain(|run| run.outcome.is_none() || !run.left || run.out > 0);
    }

    /// Held denials' final judgements: recorded in the memo, kept for the
    /// bridge.
    fn resolve(&mut self, resolved: Vec<(String, UnlockAnswer, Final)>) {
        for (custodian, answer, judged) in resolved {
            self.memo.record(&custodian, &answer, judged);
            self.resolved.push(Resolved {
                custodian,
                digest: answer.digest(),
                outcome: judged.outcome(),
            });
        }
    }

    /// After a change to a run: each settles if it can, its unlocks are
    /// resolved once it ended.
    fn settle(&mut self) {
        let mut resolved = Vec::new();
        for run in &mut self.runs {
            run.settle(&mut resolved);
        }
        self.resolve(resolved);
        self.close_ended();
    }

    fn run_mut(&mut self, id: RunId) -> Option<&mut Run> {
        self.runs.iter_mut().find(|r| r.id == id)
    }

    /// The run holding `unlock_id`.
    fn run_of(&mut self, unlock_id: &str) -> Option<&mut Run> {
        self.runs.iter_mut().find(|r| r.holds(unlock_id))
    }

    /// The request `unlock_id` while it is open at `now`.
    fn open_at(&self, unlock_id: &str, now: u64) -> Option<&Request> {
        let mut open = self.runs.iter().flat_map(Run::open_requests);
        open.find(|r| r.unlock_id == unlock_id && now < r.expires_at)
    }
}

/// A denial applied to `run` now (no grant out): the run's step, its end
/// kept, an r9 path's automatic refusal told to the operation (`tell`; the
/// link's the operation shows itself).
fn deny_now(
    run: &mut Run,
    unlock_id: &str,
    custodian: &str,
    answer: Answer,
    reason: &str,
    tell: bool,
) -> Step {
    let Answer::Denied { code, held, .. } = &answer else {
        return Step::Closed;
    };
    let (code, held) = (*code, held.clone());
    let step = run.run.answer(unlock_id, custodian, answer.clone());
    match step {
        Step::Recorded if tell => run.events.push_back(Event::Recorded {
            unlock_id: unlock_id.to_owned(),
            custodian: custodian.to_owned(),
            code,
            reason: reason.to_owned(),
            held: held.filter(|_| code == DeniedCode::StorageKidNotCurrent),
        }),
        Step::Ended => {
            if let Some(Ended::OwnerDenied {
                unlock_id,
                custodian,
                revoked,
            }) = run.run.ended()
            {
                run.outcome = Some(Outcome::Denied {
                    unlock_id: unlock_id.clone(),
                    custodian: custodian.clone(),
                    revoked: *revoked,
                    reason: reason.to_owned(),
                });
            }
        }
        Step::Recorded | Step::Closed => {}
    }
    step
}

struct Inner {
    state: Mutex<State>,
    version: watch::Sender<u64>,
    /// `version`, for a grant's thread.
    told: Condvar,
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
                told: Condvar::new(),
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
        self.inner.told.notify_all();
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
        ask: Ask,
        storage_kid: String,
        ttl_ms: u64,
    ) -> Request {
        let created_at = self.now();
        Request {
            unlock_id,
            statement,
            signature,
            ask,
            storage_kid,
            created_at,
            expires_at: created_at.saturating_add(ttl_ms),
        }
    }

    // ── The operation's side ──

    /// A new run of one request, its grants judged by `agent`.
    /// One still open for the same session, or the whole host (none should
    /// be: one operation each), is cancelled first (at once: its grants out,
    /// if any, are judged for a run nobody waits for). Its hints are ordered
    /// and the memo knows it.
    pub fn start(&self, agent: Arc<dyn CredAgentApi>, request: Request) -> RunId {
        let by = request.ask.by.clone();
        let mut state = self.state();
        let mut resolved = Vec::new();
        for run in &mut state.runs {
            if run.outcome.is_none() && session_of(&run.by) == session_of(&by) {
                run.end(Outcome::Cancelled, &mut resolved);
            }
        }
        state.resolve(resolved);
        state.close_ended();
        state.started += 1;
        let id = state.started;
        state.memo.asked(&request.unlock_id, request.expires_at);
        state.orders.push_back(Order::Open {
            unlock_id: request.unlock_id.clone(),
            request_hash: request.request_hash(),
            created_at: request.created_at,
        });
        state.runs.push(Run {
            id,
            by,
            run: UnlockRun::new(&request.unlock_id, &request.storage_kid),
            requests: vec![request],
            agent,
            events: VecDeque::new(),
            outcome: None,
            out: 0,
            pending: None,
            held: Vec::new(),
            saw_unlocked: false,
            closed: BTreeSet::new(),
            hinted: BTreeSet::new(),
            delivered: false,
            left: false,
        });
        drop(state);
        self.changed();
        id
    }

    /// The retry for a held kid (plan ruling O10), a new unlock beside the
    /// first: its hints ordered, the memo knows it. False when the run
    /// takes no retry (`UnlockRun::retry`) or is ending.
    pub fn retry(&self, id: RunId, request: Request) -> bool {
        let mut state = self.state();
        let Some(run) = state.run_mut(id) else {
            return false;
        };
        if !run.live() || !run.run.retry(&request.unlock_id, &request.storage_kid) {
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

    /// `custodian`'s denial on the Astation link of `unlock_id` (`answer`
    /// an `Answer::Denied`, `reason` as sent): `recorded` for an automatic
    /// refusal, `accepted` for the owner's denial that ended the run, or
    /// held while a grant of the run is with the agent; `ended` once the
    /// run ended or is ending.
    pub fn link_denied(
        &self,
        id: RunId,
        unlock_id: &str,
        custodian: &str,
        answer: Answer,
        reason: &str,
    ) -> Judged {
        let mut state = self.state();
        let Some(run) = state.run_mut(id) else {
            return Judged::Now(UnlockOutcome::Ended);
        };
        let judged = Self::deny(run, unlock_id, custodian, answer, reason, None);
        state.settle();
        drop(state);
        self.changed();
        judged
    }

    /// A denial of the run: held when it is the owner's and a grant is out
    /// (the first such the run's pending end), else judged now.
    fn deny(
        run: &mut Run,
        unlock_id: &str,
        custodian: &str,
        answer: Answer,
        reason: &str,
        digest: Option<Hash32>,
    ) -> Judged {
        if !run.live() || !run.run.is_open(unlock_id) {
            return Judged::Now(UnlockOutcome::Ended);
        }
        let owner = matches!(&answer, Answer::Denied { code, .. } if code.ends_unlock());
        if owner && run.out > 0 {
            let Answer::Denied { revoked, .. } = answer else {
                unreachable!("an owner's denial")
            };
            run.pending = Some(Pending::Denied {
                unlock_id: unlock_id.to_owned(),
                custodian: custodian.to_owned(),
                revoked,
                reason: reason.to_owned(),
                digest,
            });
            return Judged::Held;
        }
        Judged::Now(UnlockOutcome::of_step(deny_now(
            run,
            unlock_id,
            custodian,
            answer,
            reason,
            digest.is_some(),
        )))
    }

    /// A grant for `unlock_id` goes to the agent at `now` (host clock):
    /// counted on its run while it is out, so no other end of the run is
    /// final until it is judged ([`Unlocks::end_grant`]). None when the
    /// request isn't open, its time has passed (during a hold, when
    /// nothing expires: only the grants already out are judged, re-review
    /// R3), or the run is ending: the grant is answered `ended`, never
    /// judged.
    pub fn begin_grant(&self, unlock_id: &str, now: u64) -> Option<GrantTicket> {
        use base64::Engine;
        let (run, agent, request) = {
            let mut state = self.state();
            let request = state.open_at(unlock_id, now)?;
            let request = base64::engine::general_purpose::STANDARD.encode(&request.statement);
            let run = state.run_of(unlock_id)?;
            run.out += 1;
            (run.id, run.agent.clone(), request)
        };
        // Made with the record unlocked: a ticket's drop takes it.
        Some(GrantTicket {
            run,
            unlock_id: unlock_id.to_owned(),
            agent,
            request,
            unlocks: self.clone(),
            ended: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// `agent`'s judgement of `grant` for `unlock_id`, whose statement is
    /// `request`, while [`Unlocks::begin_grant`] counts it. One refused for a
    /// lock by hand is judged a second and last time when this host has the
    /// Station's newest lock statement ([`Unlocks::newest_lock`]). Blocking.
    pub fn judge(
        &self,
        agent: &dyn CredAgentApi,
        unlock_id: &str,
        request: &str,
        grant: &UnlockGrantWire,
    ) -> anyhow::Result<Unlocked> {
        let judged = agent.custody_unlock_finish(request, grant);
        let by_hand = |error: &anyhow::Error| {
            let coded = error.downcast_ref::<Coded>();
            coded.is_some_and(|coded| coded.code == LOCKED_BY_MANAGER)
        };
        if !judged.as_ref().is_err_and(by_hand) {
            return judged;
        }
        eprintln!(
            "atem runtime: unlock custody: unlock {unlock_id}: a grant is refused ({LOCKED_BY_MANAGER}); the Station's newest lock statement is read"
        );
        if !self.newest_lock(unlock_id, LOCK_READ_WAIT) {
            return judged;
        }
        agent.custody_unlock_finish(request, grant)
    }

    /// Has the bridge read the Station's newest lock statement, and waits
    /// until this host judged it, the read failed, `at_most` passed or the
    /// run of `unlock_id` ends. Whether a grant of that run may be judged
    /// then: not when another end of it waits or it was cancelled. Of a run
    /// that another grant ended the agent says so (`already_unlocked`).
    fn newest_lock(&self, unlock_id: &str, at_most: Duration) -> bool {
        let mut state = self.state();
        state.lock_read = LockRead::Due;
        let waits = |state: &mut State| {
            state.lock_read != LockRead::None && state.run_of(unlock_id).is_some_and(|r| r.live())
        };
        let (mut state, _) = self
            .inner
            .told
            .wait_timeout_while(state, at_most, waits)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .run_of(unlock_id)
            .is_some_and(|run| run.live() || matches!(run.outcome, Some(Outcome::Granted { .. })))
    }

    /// The agent's answer to a grant [`Unlocks::begin_grant`] counted: its
    /// step. A grant the agent accepted ends the run `Granted`, named by its
    /// signer, whatever else waited (a denial held, the operation gone, or
    /// its own request's time passed meanwhile: the agent unlocked with it,
    /// so the run must say so), and every held denial gets `ended`:
    /// `Step::Ended` (`accepted`). `already_unlocked`: `Step::Closed`
    /// (`ended`), the run ending `UnlockedMeanwhile` once no grant of it is
    /// out. A grant not taken changes nothing but the count (`Closed`).
    /// When the last grant out is judged, the end that waited applies.
    /// A ticket is ended once: again (or its drop after) changes nothing.
    pub fn end_grant(&self, ticket: &GrantTicket, end: GrantEnd) -> Step {
        if ticket.ended.swap(true, std::sync::atomic::Ordering::SeqCst) {
            return Step::Closed;
        }
        let mut state = self.state();
        let Some(run) = state.run_mut(ticket.run) else {
            return Step::Closed;
        };
        run.out = run.out.saturating_sub(1);
        let mut resolved = Vec::new();
        // The keys are open for everyone: every session's unlock ends as
        // granted, once its own grants out are judged.
        let whole = matches!(end, GrantEnd::Unlocked { .. }) && session_of(&run.by).is_none();
        let step = match &end {
            GrantEnd::Unlocked {
                signer,
                storage_kid,
            } if run.outcome.is_none() => {
                // The core run's own record, when the request is still
                // open; the run's end either way.
                run.run.answer(&ticket.unlock_id, signer, Answer::Granted);
                run.end(
                    Outcome::Granted {
                        unlock_id: ticket.unlock_id.clone(),
                        custodian: signer.clone(),
                        storage_kid: storage_kid.clone(),
                    },
                    &mut resolved,
                );
                Step::Ended
            }
            GrantEnd::Unlocked { .. } => Step::Closed,
            GrantEnd::AlreadyUnlocked => {
                run.saw_unlocked = true;
                Step::Closed
            }
            GrantEnd::NotTaken => Step::Closed,
        };
        if whole {
            for run in &mut state.runs {
                run.saw_unlocked = true;
            }
        }
        state.resolve(resolved);
        state.settle();
        drop(state);
        self.changed();
        step
    }

    /// The requests whose time passed at `now` expire (`close(Expired)`
    /// each); a run ends `expired` with its last. Nothing of a run expires
    /// while a grant of it is out (it is judged first). The memo forgets
    /// what it no longer keeps. Gives whether anything changed.
    pub fn expire_due(&self, now: u64) -> bool {
        let mut state = self.state();
        state.memo.prune(now);
        let mut expired = Vec::new();
        for run in &mut state.runs {
            if !run.live() || run.out > 0 {
                continue;
            }
            let due: Vec<String> = run
                .requests
                .iter()
                .filter(|r| r.expires_at <= now && run.run.is_open(&r.unlock_id))
                .map(|r| r.unlock_id.clone())
                .collect();
            for unlock_id in &due {
                run.run.expire(unlock_id);
            }
            if matches!(run.run.ended(), Some(Ended::Expired)) {
                run.outcome = Some(Outcome::Expired);
            }
            // Each expired one resolved `expired` now; with the run's end
            // every other one too (none is left open by then).
            run.closed.extend(due.iter().cloned());
            if !due.is_empty() {
                expired.push(due);
            }
        }
        if expired.is_empty() {
            return false;
        }
        for unlock_ids in expired {
            state.orders.push_back(Order::Close {
                unlock_ids,
                reason: UnlockReason::Expired,
            });
        }
        state.close_ended();
        drop(state);
        self.changed();
        true
    }

    /// The operation is done with the run: it read its end, or it ended
    /// without it (its CLI went away, or it failed). Then the run ends
    /// `Cancelled` (once no grant of it is out: one the agent accepts
    /// meanwhile ends it `Granted`), its unlocks are resolved, a later answer
    /// gets `ended`. Either way the run is forgotten once it ended. Gives
    /// how it ended (none while a grant of it is out).
    pub fn leave(&self, id: RunId) -> Option<Outcome> {
        let mut state = self.state();
        let run = state.run_mut(id)?;
        if run.live() {
            run.pending = Some(Pending::Ends(Outcome::Cancelled));
        }
        state.settle();
        let run = state.run_mut(id)?;
        run.left = true;
        let outcome = run.outcome.clone();
        state.close_ended();
        drop(state);
        self.changed();
        outcome
    }

    /// The host ends the unlocks `which` picks by who asked for them, saying
    /// `why`: each run ends `Withdrawn`, once no grant of it is out.
    pub fn withdraw(&self, which: impl Fn(&AskedBy) -> bool, why: &'static str) {
        let mut state = self.state();
        let mut any = false;
        for run in &mut state.runs {
            if run.live() && which(&run.by) {
                run.pending = Some(Pending::Ends(Outcome::Withdrawn(why)));
                any = true;
            }
        }
        if any {
            state.settle();
            drop(state);
            self.changed();
        }
    }

    /// How many runs haven't ended.
    pub fn open_runs(&self) -> usize {
        let state = self.state();
        state.runs.iter().filter(|r| r.outcome.is_none()).count()
    }

    /// What the operation hasn't seen yet.
    pub fn take_events(&self, id: RunId) -> Vec<Event> {
        self.state()
            .run_mut(id)
            .map(|run| run.events.drain(..).collect())
            .unwrap_or_default()
    }

    /// How the run ended, once it did (never while a grant of it is out).
    pub fn outcome(&self, id: RunId) -> Option<Outcome> {
        self.state().run_mut(id).and_then(|run| run.outcome.clone())
    }

    /// The run's cred agent and its requests' statements (standard base64,
    /// as `custody_unlock_end` takes them): what an end that isn't a grant
    /// drops in the agent.
    pub fn requests_of(&self, id: RunId) -> Option<(Arc<dyn CredAgentApi>, Vec<String>)> {
        use base64::{Engine, engine::general_purpose::STANDARD};
        self.state().run_mut(id).map(|run| {
            (
                run.agent.clone(),
                run.requests
                    .iter()
                    .map(|r| STANDARD.encode(&r.statement))
                    .collect(),
            )
        })
    }

    /// Recorded automatic refusals, each custodian's latest per request.
    pub fn recorded(&self, id: RunId) -> Vec<atem_client::custody::unlock::Recorded> {
        self.state()
            .run_mut(id)
            .map(|run| run.run.recorded().to_vec())
            .unwrap_or_default()
    }

    /// Whether `unlock_id` is one of the run's requests still open (the run
    /// not ending).
    pub fn is_open(&self, id: RunId, unlock_id: &str) -> bool {
        self.state()
            .run_mut(id)
            .is_some_and(|run| run.live() && run.run.is_open(unlock_id))
    }

    /// The kid to ask again for after `held` (`UnlockRun::retry_kid`).
    pub fn retry_kid(&self, id: RunId, held: &HeldKid, file_kids: &[&str]) -> Option<String> {
        self.state()
            .run_mut(id)
            .filter(|run| run.live())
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

    /// Grants of the run with the agent (tests).
    #[cfg(test)]
    pub fn out(&self, id: RunId) -> u32 {
        self.state().run_mut(id).map_or(0, |run| run.out)
    }

    // ── The bridge's side ──

    /// The bridge's orders, in order.
    pub fn take_orders(&self) -> Vec<Order> {
        self.state().orders.drain(..).collect()
    }

    /// Whether `unlock_id` is open (an `Open` order not acted on yet is
    /// dropped once it isn't).
    pub fn open(&self, unlock_id: &str) -> bool {
        self.state()
            .runs
            .iter()
            .any(|run| run.open_requests().any(|r| r.unlock_id == unlock_id))
    }

    /// `unlock_begin` at `now` (host clock): the newest open request of the
    /// whole host's unlock, none when none is open.
    pub fn open_for_host(&self, now: u64) -> Option<Asked> {
        let state = self.state();
        let run = state
            .runs
            .iter()
            .find(|run| run.live() && session_of(&run.by).is_none())?;
        let request = run.open_requests().filter(|r| now < r.expires_at).last()?;
        Some(request.into())
    }

    /// Hints went to `custodians` for `unlock_id`.
    pub fn hinted_for(&self, unlock_id: &str, custodians: Vec<String>) {
        if custodians.is_empty() {
            return;
        }
        let mut state = self.state();
        let Some(run) = state.run_of(unlock_id) else {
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
        let Some(run) = state.run_of(unlock_id) else {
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
        let mut changed = false;
        for run in &mut state.runs {
            if !run.delivered && unlock_ids.iter().any(|id| run.holds(id)) {
                run.delivered = true;
                changed = true;
            }
        }
        drop(state);
        if changed {
            self.changed();
        }
    }

    /// `unlock_get` at `now` (host clock): the open request and its ask,
    /// none for an unknown or ended `unlock_id`, one whose time has passed
    /// (during a hold), or a run that is ending (`stale_target`).
    pub fn pending(&self, unlock_id: &str, now: u64) -> Option<Asked> {
        self.state().open_at(unlock_id, now).map(Asked::from)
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
    /// unlock no longer open or a run ending; the judgement recorded in the
    /// memo. The owner's denial while a grant of the run is with the agent
    /// is held ([`Judged::Held`]): its outcome comes with the run's
    /// settling ([`Unlocks::take_resolved`]), `ended` if that grant unlocks.
    pub fn judge_denied(
        &self,
        custodian: &str,
        answer: &UnlockAnswer,
        denied: &atem_client::session::unlock::Denied,
    ) -> Judged {
        let mut state = self.state();
        let judged = match state.run_of(&answer.unlock_id) {
            None => Judged::Now(UnlockOutcome::Ended),
            Some(run) => {
                let judged = Self::deny(
                    run,
                    &answer.unlock_id,
                    custodian,
                    denied.answer(),
                    &denied.reason,
                    Some(answer.digest()),
                );
                if judged == Judged::Held {
                    run.held.push((custodian.to_owned(), answer.clone()));
                }
                judged
            }
        };
        if let Judged::Now(outcome) = judged {
            let step = match outcome {
                UnlockOutcome::Accepted => Step::Ended,
                UnlockOutcome::Recorded => Step::Recorded,
                _ => Step::Closed,
            };
            state.memo.record(custodian, answer, Final::of_step(step));
        }
        state.settle();
        drop(state);
        self.changed();
        judged
    }

    /// Whether a grant asked for the Station's newest lock statement since
    /// the last call: [`Unlocks::lock_read`] says when it was read.
    pub fn take_lock_due(&self) -> bool {
        let mut state = self.state();
        let due = state.lock_read == LockRead::Due;
        if due {
            state.lock_read = LockRead::UnderWay;
        }
        due
    }

    /// The statement the last [`Unlocks::take_lock_due`] asked for was
    /// judged, or couldn't be read: the grants that wait for it go on.
    pub fn lock_read(&self) {
        let mut state = self.state();
        if state.lock_read == LockRead::UnderWay {
            state.lock_read = LockRead::None;
            drop(state);
            self.changed();
        }
    }

    /// Held denials' outcomes the run's settling gave since the last call.
    pub fn take_resolved(&self) -> Vec<Resolved> {
        std::mem::take(&mut self.state().resolved)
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
        let Some(run) = state.run_of(unlock_id) else {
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

    /// Whether anything is left for the bridge: a run, orders, held
    /// denials' outcomes, or unlocks the memo still keeps (it then wakes
    /// every pass).
    pub fn idle(&self) -> bool {
        let state = self.state();
        state.runs.iter().all(|r| r.outcome.is_some())
            && state.orders.is_empty()
            && state.resolved.is_empty()
            && state.memo.is_empty()
    }
}

/// What an unlock for `session`, or by a person for the whole host, says
/// (tests).
#[cfg(test)]
pub fn ask(session: Option<&str>) -> Ask {
    Ask {
        by: session.map_or(AskedBy::Person, |session_id| AskedBy::Session {
            session_id: session_id.into(),
        }),
        machine: None,
    }
}

/// The default TTL of a request (300 s; tests).
#[cfg(test)]
pub const TTL_MS: u64 = atem_client::custody::unlock::UNLOCK_TTL_MS;

#[cfg(test)]
#[path = "unlock_tests.rs"]
mod tests;
