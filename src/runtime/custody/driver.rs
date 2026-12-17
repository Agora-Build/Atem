//! Unlock custody's rotation driver (e2e-encryption.md "Unlock custody
//! (#234)": "The host's head", "Order", "The host's reading of the
//! answers", "The host's lifecycle", "Old disk images: the time bound";
//! the custody plan's row 9, rulings O1, O2, O7, O18, O19, O24, O25 and
//! the plan's fixes). Pure: the bridge's pass ([`super::pass`]) hands it
//! what the host knows now ([`Facts`]), the cred agent's replies
//! ([`Done`], from jobs run off the pass: [`super::jobs`]) and the
//! Station's answers; it says what to do ([`Out`]): the next agent
//! request, the copies to sign and put, the slots to drop, a rotation's
//! puts to abandon, runtime.log lines; and it gives `atem status`'s
//! `Custody:` line ([`Driver::status_line`]).
//!
//! **The agent's state is the truth.** The driver keeps nothing durable:
//! the rotation, its write log, which custodians are done, the alarm and
//! the files live in the cred agent (row 8). After a runtime restart the
//! driver asks the agent (`custody_status`) and goes on with the rotation
//! the agent still holds (`rotation.live`: its sealed custodians put again,
//! each from `custody_seal_for`, the same bytes, so the Station answers
//! `unchanged`), or begins one when a trigger says so. A rotation the agent
//! lost (locked, restarted) is begun again after the next unlock.
//!
//! **One agent request at a time** ([`Job`]): the agent serializes them
//! anyway, and the driver decides the next one from the reply of the last.
//! The Station's answers wait in a queue meanwhile, and go first.
//!
//! **When it writes** ("The host's lifecycle", ruling O24): a rotation
//! begins
//! - right after an unlock (the agent seen unlocked after locked or absent,
//!   at the runtime's start included, or a new agent process unlocked:
//!   `unlock`);
//! - when the host's own `add_host` generation at the committed head isn't
//!   the last complete rotation's (`add_host`);
//! - when the committed custodian set isn't the one the current key was
//!   sealed for (`custodians`);
//! - 24 hours of `D` after the last complete rotation's `created_at` (the
//!   keep-alive, `keep_alive`);
//! - while custody is pending (no custodian holds the current key, or the
//!   plain `device_keys` file remains: `pairing`, the first rotation after
//!   `atem pair`, Astation's item 7);
//! - again after an answer's `next_epoch` (`next_epoch`), after a
//!   completion whose custodian left meanwhile (`follow_up`), and for a
//!   rotation the agent recorded but no longer holds (its own reason).
//!
//! **Before it begins**: the agent unlocked, serving custody, not opened
//! from `.prev`, no alarm in this generation; the committed list reconciled
//! (not frozen, held or faulted; no stop at a deferred entry: ruling O3),
//! holding a custodian, and brought to the head the Station last announced
//! on a link it associated with this host ("The host's head": its `heads`,
//! then `membership_fetch`; so a rotation waits for the link's route proof,
//! ruling O7); and a reading of `D` (ruling O18: none, no rotation; `D` more
//! than 5 minutes ahead of the wall clock: a rotation and a warning, since
//! custodians refuse such a copy `created_in_future`). `created_at` is that
//! reading (ruling O2).
//!
//! **Each put** takes its bytes from the agent's `custody_seal_for`, the
//! running rotation's copy for that custodian, right before the put and
//! every retry (the plan's fix R32): the agent's own reading of the list
//! gates it (a custodian that left gets none), and after a restart it gives
//! the same bytes. Only when the Station link may take the copy at once
//! ([`Puts::may_put`]).
//!
//! **Each answer** goes to the agent (`custody_answer`, with its put's
//! epoch and kid), which reads it with its write log and held keys
//! (`custody::read_answer`): `done`; `retry` (put again at the next of: a
//! `heads` that moved the list, a new association of the link (a new
//! proof), 10 minutes: ruling O19); `next_epoch` (the agent abandoned the
//! rotation: its puts' request ids retired, a rotation past it begun);
//! `alarm` (the same, and no rotation in this generation: ruling O24).
//! A `not_a_custodian` refusal is put again only after a fresh fetch (a
//! `heads` read after it, the list at its head); refused again then, the
//! custodian is excused: it no longer holds the completion back, though it
//! is still put again while the rotation runs.
//!
//! **Completion**: once every custodian at the committed head is done or
//! excused (one done at least), `custody_complete`; a `follow_up` begins
//! another rotation.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::memory::custody::{Answered, Completed, Copies, CopyWire, Reason, Status};

/// The agent is asked how it stands this often (its `status`: an unlock,
/// a new agent process).
pub const LOOK_EVERY_MS: u64 = 5_000;
/// Its custody state (`custody_status`, which reads the device list) at
/// least this often, and at every change the driver sees.
pub const FULL_LOOK_EVERY_MS: u64 = 60_000;
/// A refused put, begin or completion is tried again at least this often
/// (ruling O19).
pub const RETRY_EVERY_MS: u64 = 600_000;
/// The keep-alive: an unlocked host rotates at least this often on `D`.
pub const KEEP_ALIVE_MS: u64 = atem_client::custody::unlock::KEEP_ALIVE_MS;
/// `D` this far ahead of the wall clock is warned about (ruling O18): a
/// custodian refuses a copy dated more than 5 minutes ahead of its clock.
pub const D_AHEAD_MS: u64 = atem_client::custody::FUTURE_MS;

/// What the host knows now, for one pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// The pass's monotonic time (ms).
    pub mono_ms: u64,
    /// The delegated clock `D` now (none: no reading).
    pub d_ms: Option<u64>,
    /// The wall clock now (ms), for the warning about `D` ahead.
    pub wall_ms: u64,
    /// The committed device list as the runtime holds it (none: none open).
    pub list: Option<ListFacts>,
    /// The Station link (none: no Station link).
    pub link: LinkFacts,
}

/// The committed device list as the runtime holds it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ListFacts {
    pub head_seq: u64,
    /// This host's generation at the head (none: no `add_host` in effect).
    pub host_trust_gen: Option<u64>,
    /// The custodians at the head (`custody::custodians`).
    pub custodians: Vec<String>,
    /// Why no copy may be written now: frozen, held, faulted, or stopped at
    /// a deferred entry (ruling O3).
    pub unreconciled: Option<String>,
}

/// The Station link, as custody reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LinkFacts {
    /// Custody's puts may go on it: its `heads` came on its generation
    /// (`CustodyPuts::ready`).
    pub ready: bool,
    /// The committed list holds the head the Station announced last on this
    /// link generation, with no stop at a deferred entry ("The host's
    /// head").
    pub at_station_head: bool,
}

/// What the Station link's puts can take now (`CustodyPuts`).
pub trait Puts {
    /// A copy for `device_id` handed in now would go at once.
    fn may_put(&self, device_id: &str) -> bool;
}

/// A cred agent request to make, off the pass ([`super::jobs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// The agent's `status`, its process (its lock's pid), and with `full`
    /// its `custody_status`.
    Look {
        full: bool,
    },
    Begin {
        created_at: u64,
        reason: Reason,
    },
    /// `custody_seal_for`, for each device in turn.
    SealFor(Vec<String>),
    /// `custody_answer`, for each answer in turn.
    Answer(Vec<AnswerJob>),
    Complete {
        excused: Vec<String>,
    },
}

/// A Station answer for the agent (`custody_answer`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnswerJob {
    pub device_id: String,
    /// The put's own rotation (its copy's epoch and kid).
    pub epoch: u64,
    pub storage_kid: String,
    pub outcome: String,
    pub stored: Option<String>,
}

/// An agent refusal (its `code`, when it names one) or a failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub code: Option<String>,
    pub text: String,
}

impl Refused {
    fn is(&self, code: &str) -> bool {
        self.code.as_deref() == Some(code)
    }
}

/// What a [`Job::Look`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seen {
    /// No agent runs: the host is locked (its keys went with the agent).
    Absent,
    /// It didn't answer: why.
    Failed(String),
    /// It answers but doesn't serve custody (no `"custody": 1`: another
    /// atem build's agent).
    NoCustody,
    /// Its status; with a full look, its custody status (or why not).
    Status {
        unlocked: bool,
        /// Its process (its lock's pid), when known: a new one unlocked is
        /// an unlock.
        pid: Option<u32>,
        custody: Option<Result<Box<Status>, Refused>>,
    },
}

/// A job's reply.
#[derive(Debug, Clone)]
pub enum Done {
    Look(Seen),
    Begin(Result<Copies, Refused>),
    SealFor(Vec<(String, Result<Copies, Refused>)>),
    Answer(Vec<(AnswerJob, Result<Answered, Refused>)>),
    Complete(Result<Completed, Refused>),
}

/// What to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Out {
    /// Make this agent request, off the pass.
    Job(Job),
    /// Sign these copies with `host_channel_key` and hand each to the
    /// Station link's puts.
    Put(Vec<CopyWire>),
    /// Nothing more for this custodian's slot (it left).
    DropSlot(String),
    /// The rotation ended (abandoned, or complete): every copy dropped, its
    /// puts' request ids retired (row 2's review I1).
    Abandon,
    /// A runtime.log line.
    Line(String),
    /// A debug crash point (`test_hooks::crash_point`) reached.
    Crash(&'static str),
}

/// What a custodian's tries carry along.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Flags {
    /// This try was sealed after a fresh fetch that followed the Station's
    /// `not_a_custodian`.
    fetched: bool,
    /// Refused `not_a_custodian` after a fresh fetch: it no longer holds
    /// the completion back (still put again while the rotation runs).
    excused: bool,
}

/// A custodian of the running rotation, as the driver drives it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cust {
    /// To seal (`custody_seal_for`) and put, when its slot may take it.
    Due(Flags),
    /// Being sealed.
    Sealing(Flags),
    /// Handed to the puts: its answer awaited.
    Put(Flags),
    /// Its answer is with the agent.
    Answering(Flags),
    Done,
    /// Refused by the Station, or its answer moved nothing: put again at
    /// the next trigger (ruling O19).
    Retry(Wait),
    /// Not a custodian by the agent's reading (or the runtime's): no puts;
    /// taken up again if the runtime counts it a custodian at a later head.
    Gone {
        head_seq: u64,
    },
}

impl Cust {
    fn flags(&self) -> Flags {
        match self {
            Cust::Due(f) | Cust::Sealing(f) | Cust::Put(f) | Cust::Answering(f) => *f,
            Cust::Retry(wait) => Flags {
                fetched: false,
                excused: wait.excused,
            },
            _ => Flags::default(),
        }
    }

    /// Done, or excused: it doesn't hold the completion back.
    fn settled(&self) -> bool {
        *self == Cust::Done || self.flags().excused
    }
}

/// Why and since when a custodian waits to be put again.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wait {
    at_mono: u64,
    head_seq: u64,
    associations: u64,
    heads: u64,
    /// The Station refused `not_a_custodian`: put again only after a fresh
    /// fetch (until excused).
    not_a_custodian: bool,
    excused: bool,
    /// What the answer said.
    why: String,
}

/// The rotation the agent runs, as the driver drives it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Run {
    host_trust_gen: u64,
    epoch: u64,
    storage_kid: String,
    created_at: u64,
    reason: Reason,
    custodians: BTreeMap<String, Cust>,
    /// A completion asked for and refused (not done, a list not
    /// reconciled): asked again at the next answer, head move or after
    /// [`RETRY_EVERY_MS`]; with when and at which head.
    complete_wait: Option<(u64, u64)>,
    /// The agent said every custodian at its head is done.
    complete_said: bool,
}

/// What the agent was last seen as.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
enum Agent {
    /// Not asked yet.
    #[default]
    Unknown,
    Absent,
    Failed(String),
    NoCustody,
    Seen {
        unlocked: bool,
        pid: Option<u32>,
    },
}

/// A begin refused: why, and when and at which head it may go again.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BeginWait {
    refused: Refused,
    at_mono: u64,
    head_seq: Option<u64>,
}

/// The rotation driver (the module docs).
#[derive(Debug, Default)]
pub struct Driver {
    agent: Agent,
    /// The agent's custody status at the last full look.
    status: Option<Box<Status>>,
    /// Why the last full look got no custody status.
    status_error: Option<Refused>,
    /// When to look next, and whether fully.
    look_due: u64,
    full_due: u64,
    full_now: bool,
    /// A job is out.
    busy: bool,
    run: Option<Run>,
    /// Station answers waiting for the agent.
    answers: VecDeque<AnswerJob>,
    /// A rotation owed whatever the status says (an unlock, a next epoch,
    /// a follow-up).
    owed: Option<Reason>,
    begin_wait: Option<BeginWait>,
    /// `heads` read on the Station link, and the times the link became
    /// ready (a new association: a new proof).
    heads: u64,
    associations: u64,
    was_ready: bool,
    /// The committed head the last pass saw.
    head_seq: Option<u64>,
    /// The last line said per kind (lines are said at changes only).
    said: BTreeMap<&'static str, String>,
    /// Whether the agent was last seen unlocked, and its process: an
    /// unlock is seen unlocked after anything else, or a new process
    /// unlocked.
    seen_unlocked: Option<bool>,
    seen_pid: Option<u32>,
    /// The reason of the begin that is out.
    begun: Option<Reason>,
    /// An alarm an answer raised (its code and generation), until a full
    /// look reads the agent's own record.
    alarm: Option<(String, u64)>,
    /// `D` was ahead of the wall clock at the last begin (ruling O18).
    d_ahead: bool,
}

/// The reason's word, as the agent records it.
fn reason_word(reason: &Reason) -> String {
    serde_json::to_value(reason)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "?".into())
}

/// An alarm code in words, with the remedy (owner decisions of
/// 2026-12-16: no `--again`; the host is paired again).
pub fn alarm_text(code: &str) -> String {
    let why = match code {
        "never_written" => {
            "the Station holds a copy under this host's key that this host never wrote (its host_channel_key may have leaked)"
        }
        "forged_key_check" => {
            "the Station holds a copy naming a key this host holds with another key check (a forgery)"
        }
        "epoch_overflow" => "the next custody epoch would pass 2^53-1",
        _ => "an alarm this build doesn't know",
    };
    format!(
        "alarm ({code}): {why}; no custody copy is written in this generation: let running work finish, then `atem unpair`, then `atem pair`"
    )
}

/// The status line's words for "no custodian" (the custody plan's row 9).
pub const NO_CUSTODIAN: &str = "no custodian at the committed head: nothing is sealed, so the next restart needs the reset (atem unpair, then atem pair)";
/// … for an agent that doesn't serve custody.
pub const NO_CUSTODY_AGENT: &str = "the cred agent doesn't serve custody (another atem build started it): run `atem cred lock`, then `atem cred unlock`";
/// … for custody pending (Astation's item 7, #234 7777373284).
pub const PENDING: &str = "pending: no custodian holds this host's storage key yet, so a copy of this disk opens without one";

impl Driver {
    pub fn new() -> Driver {
        Driver::default()
    }

    /// The Station's `heads` on the link (a fresh fetch's start).
    pub fn on_heads(&mut self) {
        self.heads += 1;
    }

    /// A Station answer to the put of `device_id`'s copy (its epoch and kid
    /// the put's own), for the agent: queued while it answers the running
    /// rotation's live put; dropped otherwise (an abandoned rotation's puts
    /// drain at the client already).
    pub fn on_answer(&mut self, answer: AnswerJob) {
        let Some(run) = self.run.as_mut() else {
            return;
        };
        if run.epoch != answer.epoch || run.storage_kid != answer.storage_kid {
            return;
        }
        let Some(cust) = run.custodians.get_mut(&answer.device_id) else {
            return;
        };
        if let Cust::Put(flags) = *cust {
            *cust = Cust::Answering(flags);
            self.answers.push_back(answer);
        }
    }

    /// The slots of these custodians lapsed at the puts (retired unanswered,
    /// dropped unsent): sealed again and put when their slot may take it.
    pub fn on_lapsed(&mut self, devices: &[String]) {
        let Some(run) = self.run.as_mut() else {
            return;
        };
        for device in devices {
            if let Some(cust) = run.custodians.get_mut(device)
                && let Cust::Put(flags) = *cust
            {
                *cust = Cust::Due(flags);
            }
        }
    }

    /// The copy sealed for `device_id` couldn't be signed or put (`why`):
    /// put again at the next trigger (ruling O19), never at once.
    pub fn on_put_failed(&mut self, device_id: &str, why: &str, facts: &Facts) -> Vec<Out> {
        let mut out = Vec::new();
        let wait = self.wait_now(facts, why);
        if let Some(run) = self.run.as_mut()
            && let Some(cust) = run.custodians.get_mut(device_id)
            && let Cust::Put(flags) = *cust
        {
            *cust = Cust::Retry(Wait {
                excused: flags.excused,
                not_a_custodian: false,
                ..wait
            });
            self.say(
                &mut out,
                "put",
                format!("a custody copy for {device_id} not put: {why}"),
            );
        }
        out
    }

    /// A job's reply.
    pub fn on_done(&mut self, done: Done, facts: &Facts) -> Vec<Out> {
        self.busy = false;
        let mut out = Vec::new();
        match done {
            Done::Look(seen) => self.on_look(seen, facts, &mut out),
            Done::Begin(result) => self.on_begin(result, facts, &mut out),
            Done::SealFor(results) => self.on_sealed(results, facts, &mut out),
            Done::Answer(results) => self.on_answered(results, facts, &mut out),
            Done::Complete(result) => self.on_completed(result, facts, &mut out),
        }
        out
    }

    /// The pass: what to do now (one job at most, while none is out).
    pub fn step(&mut self, facts: &Facts, puts: &dyn Puts) -> Vec<Out> {
        let mut out = Vec::new();
        if facts.link.ready && !self.was_ready {
            self.associations += 1;
        }
        self.was_ready = facts.link.ready;
        if let Some(list) = &facts.list {
            if self.head_seq.is_some_and(|h| h != list.head_seq) {
                // The list moved: what the agent reads of it is asked again.
                self.full_now = true;
            }
            self.head_seq = Some(list.head_seq);
            self.follow_list(list, &mut out);
        }
        if self.busy {
            return out;
        }
        if let Some(job) = self.next_job(facts, puts, &mut out) {
            self.busy = true;
            out.push(Out::Job(job));
        }
        out
    }

    /// Custodians that joined or left the committed list while a rotation
    /// runs (the runtime's own reading; the agent checks again).
    fn follow_list(&mut self, list: &ListFacts, out: &mut Vec<Out>) {
        let Some(run) = self.run.as_mut() else {
            return;
        };
        let now: BTreeSet<&String> = list.custodians.iter().collect();
        for (device, cust) in run.custodians.iter_mut() {
            if !now.contains(device) && !matches!(cust, Cust::Gone { .. } | Cust::Done) {
                *cust = Cust::Gone {
                    head_seq: list.head_seq,
                };
                out.push(Out::DropSlot(device.clone()));
            }
        }
        for device in now {
            match run.custodians.get(device) {
                None => {
                    run.custodians
                        .insert(device.clone(), Cust::Due(Flags::default()));
                    run.complete_said = false;
                }
                Some(Cust::Gone { head_seq }) if *head_seq != list.head_seq => {
                    run.custodians
                        .insert(device.clone(), Cust::Due(Flags::default()));
                    run.complete_said = false;
                }
                _ => {}
            }
        }
    }

    fn next_job(&mut self, facts: &Facts, puts: &dyn Puts, out: &mut Vec<Out>) -> Option<Job> {
        // The Station's answers first: they settle what was put.
        if !self.answers.is_empty() {
            return Some(Job::Answer(self.answers.drain(..).collect()));
        }
        let now = facts.mono_ms;
        if self.agent == Agent::Unknown || now >= self.look_due || self.full_now {
            let full = self.full_now || now >= self.full_due || self.status.is_none();
            self.look_due = now + LOOK_EVERY_MS;
            if full {
                self.full_now = false;
                self.full_due = now + FULL_LOOK_EVERY_MS;
            }
            return Some(Job::Look { full });
        }
        if !matches!(self.agent, Agent::Seen { unlocked: true, .. }) {
            return None;
        }
        if self.run.is_some() {
            return self.run_job(facts, puts);
        }
        self.begin_job(facts, out)
    }

    /// The running rotation's next request: its completion, or copies to
    /// seal for the slots that may take them.
    fn run_job(&mut self, facts: &Facts, puts: &dyn Puts) -> Option<Job> {
        let list = facts.list.as_ref()?;
        let (heads, associations) = (self.heads, self.associations);
        let run = self.run.as_mut()?;
        // Due again: the waits whose trigger came.
        for cust in run.custodians.values_mut() {
            if let Cust::Retry(wait) = cust {
                let fresh_fetch = heads > wait.heads && facts.link.at_station_head;
                let due = if wait.not_a_custodian && !wait.excused {
                    fresh_fetch
                } else {
                    list.head_seq != wait.head_seq
                        || associations > wait.associations
                        || facts.mono_ms >= wait.at_mono + RETRY_EVERY_MS
                };
                if due {
                    *cust = Cust::Due(Flags {
                        fetched: wait.not_a_custodian && fresh_fetch,
                        excused: wait.excused,
                    });
                }
            }
        }
        // Nothing written on a list that isn't reconciled (ruling O3); the
        // completion waits too.
        if list.unreconciled.is_some() {
            return None;
        }
        if Self::may_complete(run, list, facts.mono_ms) {
            run.complete_wait = Some((facts.mono_ms, list.head_seq));
            let excused = run
                .custodians
                .iter()
                .filter(|(_, c)| **c != Cust::Done && c.flags().excused)
                .map(|(d, _)| d.clone())
                .collect();
            return Some(Job::Complete { excused });
        }
        if !facts.link.ready {
            return None;
        }
        let mut seal = Vec::new();
        for (device, cust) in run.custodians.iter_mut() {
            if let Cust::Due(flags) = *cust
                && puts.may_put(device)
            {
                *cust = Cust::Sealing(flags);
                seal.push(device.clone());
            }
        }
        (!seal.is_empty()).then_some(Job::SealFor(seal))
    }

    /// Whether to ask for the running rotation's completion now: every
    /// custodian at the committed head done or excused, one done at least
    /// (or the agent said so), and no refusal of it waiting.
    fn may_complete(run: &Run, list: &ListFacts, now: u64) -> bool {
        if let Some((at, head)) = run.complete_wait
            && head == list.head_seq
            && now < at + RETRY_EVERY_MS
        {
            return false;
        }
        if run.complete_said {
            return true;
        }
        let at_head: Vec<&Cust> = list
            .custodians
            .iter()
            .filter_map(|d| run.custodians.get(d))
            .collect();
        at_head.len() == list.custodians.len()
            && at_head.iter().any(|c| **c == Cust::Done)
            && at_head.iter().all(|c| c.settled())
    }

    /// A rotation to begin, if one is due and may begin now.
    fn begin_job(&mut self, facts: &Facts, out: &mut Vec<Out>) -> Option<Job> {
        let status = self.status.as_deref()?;
        if status.via_prev || self.alarmed(facts).is_some() {
            return None;
        }
        // The first rotation is `pairing`'s, whatever else asked for it.
        let reason = match (due_reason(status, facts), self.owed.clone()) {
            (Some(Reason::Pairing), _) => Reason::Pairing,
            (due, owed) => owed.or(due)?,
        };
        let list = facts.list.as_ref()?;
        if list.unreconciled.is_some()
            || list.custodians.is_empty()
            || status.list.state != "open"
            || !facts.link.ready
            || !facts.link.at_station_head
        {
            return None;
        }
        if let Some(wait) = &self.begin_wait
            && wait.head_seq == Some(list.head_seq)
            && facts.mono_ms < wait.at_mono + RETRY_EVERY_MS
        {
            return None;
        }
        let d = facts.d_ms?;
        let ahead = d > facts.wall_ms.saturating_add(D_AHEAD_MS);
        if ahead != self.d_ahead {
            self.d_ahead = ahead;
            if ahead {
                out.push(Out::Line(format!(
                    "the delegated clock reads {} ms ahead of the wall clock: custodians refuse a copy dated more than 5 minutes ahead of theirs (created_in_future)",
                    d - facts.wall_ms
                )));
            }
        }
        self.begun = Some(reason.clone());
        Some(Job::Begin {
            created_at: d,
            reason,
        })
    }

    /// The alarm that stops rotations in the committed generation, if any
    /// (ruling O24).
    fn alarmed(&self, facts: &Facts) -> Option<&str> {
        let status = self.status.as_deref();
        let (code, alarm_gen) = match (&self.alarm, status.and_then(|s| s.alarm.as_ref())) {
            (Some((code, generation)), _) => (code.as_str(), *generation),
            (None, Some(alarm)) => (alarm.code.as_str(), alarm.host_trust_gen),
            (None, None) => return None,
        };
        let generation = facts
            .list
            .as_ref()
            .and_then(|l| l.host_trust_gen)
            .or(status.and_then(|s| s.list.host_trust_gen));
        (generation.is_none() || generation == Some(alarm_gen)).then_some(code)
    }

    fn on_look(&mut self, seen: Seen, facts: &Facts, out: &mut Vec<Out>) {
        match seen {
            Seen::Absent => {
                self.agent = Agent::Absent;
                self.seen_unlocked = Some(false);
                self.lose_run(out);
            }
            Seen::Failed(why) => {
                self.say(
                    out,
                    "agent",
                    format!("the cred agent didn't answer ({why})"),
                );
                self.agent = Agent::Failed(why);
            }
            Seen::NoCustody => {
                if self.agent != Agent::NoCustody {
                    out.push(Out::Line(NO_CUSTODY_AGENT.into()));
                }
                self.agent = Agent::NoCustody;
                self.seen_unlocked = Some(false);
                self.lose_run(out);
            }
            Seen::Status {
                unlocked,
                pid,
                custody,
            } => {
                // An unlock: unlocked after anything else (its first look at
                // the runtime's start included: an `atem cred unlock` may have
                // started the runtime), or a new agent process unlocked. Its
                // rotation, if it held one, is the full look's to judge.
                let new_process = self.seen_pid.is_some() && pid.is_some() && self.seen_pid != pid;
                let unlock = unlocked && (self.seen_unlocked != Some(true) || new_process);
                if self.agent != (Agent::Seen { unlocked, pid }) && custody.is_none() {
                    // Anything about the agent changed: its custody state
                    // is read (this look didn't).
                    self.full_now = true;
                }
                self.agent = Agent::Seen { unlocked, pid };
                self.seen_unlocked = Some(unlocked);
                if pid.is_some() {
                    self.seen_pid = pid;
                }
                if !unlocked {
                    self.lose_run(out);
                }
                if unlock {
                    self.owed = Some(Reason::Unlock);
                    self.begin_wait = None;
                }
                match custody {
                    None => {}
                    Some(Ok(status)) => {
                        self.status_error = None;
                        // The agent's own record of an alarm is the truth.
                        self.alarm = None;
                        self.adopt(&status, facts, out);
                        self.status = Some(status);
                    }
                    Some(Err(refused)) => {
                        self.say(
                            out,
                            "status",
                            format!("the cred agent's custody state: {}", refused.text),
                        );
                        self.status_error = Some(refused);
                    }
                }
            }
        }
    }

    /// The agent's custody status at a full look: its live rotation taken
    /// up (after a runtime restart, or one the driver lost track of), or
    /// the driver's dropped when the agent holds none.
    fn adopt(&mut self, status: &Status, facts: &Facts, out: &mut Vec<Out>) {
        let live = status.rotation.as_ref().filter(|r| r.live);
        let Some(rotation) = live else {
            if self.run.is_some() {
                self.lose_run(out);
            }
            return;
        };
        let record = &rotation.record;
        if let Some(run) = &self.run
            && run.epoch == record.epoch
            && run.storage_kid == record.storage_kid
            && run.host_trust_gen == record.host_trust_gen
        {
            return;
        }
        if self.run.is_some() {
            out.push(Out::Abandon);
        }
        let done: BTreeSet<&String> = rotation.done.iter().collect();
        let custodians = rotation
            .sealed
            .iter()
            .map(|device| {
                let cust = if done.contains(device) {
                    Cust::Done
                } else if let Some(outcome) = rotation.refused.get(device) {
                    Cust::Retry(self.wait_now(facts, outcome))
                } else {
                    Cust::Due(Flags::default())
                };
                (device.clone(), cust)
            })
            .collect();
        out.push(Out::Line(format!(
            "custody epoch {} (generation {}) taken up as the cred agent holds it: {} of {} custodians done",
            record.epoch,
            record.host_trust_gen,
            done.len(),
            rotation.sealed.len()
        )));
        self.run = Some(Run {
            host_trust_gen: record.host_trust_gen,
            epoch: record.epoch,
            storage_kid: record.storage_kid.clone(),
            created_at: record.created_at,
            reason: record.reason.clone(),
            custodians,
            complete_wait: None,
            complete_said: false,
        });
        self.owed = None;
    }

    /// A wait from now for an answer `outcome` said.
    fn wait_now(&self, facts: &Facts, why: &str) -> Wait {
        Wait {
            at_mono: facts.mono_ms,
            head_seq: facts.list.as_ref().map_or(0, |l| l.head_seq),
            associations: self.associations,
            heads: self.heads,
            not_a_custodian: why == "not_a_custodian",
            excused: false,
            why: why.to_string(),
        }
    }

    /// The driver's rotation is gone from the agent (locked, restarted,
    /// abandoned): its puts' request ids retired.
    fn lose_run(&mut self, out: &mut Vec<Out>) {
        if self.run.take().is_some() {
            out.push(Out::Abandon);
        }
        self.answers.clear();
    }

    fn on_begin(&mut self, result: Result<Copies, Refused>, facts: &Facts, out: &mut Vec<Out>) {
        match result {
            Ok(copies) => {
                self.owed = None;
                self.begin_wait = None;
                self.said.remove("begin");
                let reason = self.begun.take().unwrap_or(Reason::Other("unknown".into()));
                out.push(Out::Line(format!(
                    "custody epoch {} (generation {}) begun ({}): copies sealed for {}",
                    copies.epoch,
                    copies.host_trust_gen,
                    reason_word(&reason),
                    copies
                        .copies
                        .iter()
                        .map(|c| c.device_id.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
                self.run = Some(Run {
                    host_trust_gen: copies.host_trust_gen,
                    epoch: copies.epoch,
                    storage_kid: copies.storage_kid.clone(),
                    created_at: copies.created_at,
                    reason,
                    // Each put takes its bytes from `custody_seal_for` (R32).
                    custodians: copies
                        .copies
                        .iter()
                        .map(|c| (c.device_id.clone(), Cust::Due(Flags::default())))
                        .collect(),
                    complete_wait: None,
                    complete_said: false,
                });
                out.push(Out::Crash("crash_after_custody_begin"));
            }
            Err(refused) if refused.is("rotation_running") => {
                // A live rotation the driver didn't know: taken up at the
                // full look.
                self.full_now = true;
            }
            Err(refused) if refused.is("cred_locked") => {
                self.agent = Agent::Seen {
                    unlocked: false,
                    pid: None,
                };
            }
            Err(refused) => {
                self.full_now = true;
                if !refused.is("no_custodian") && !refused.is("custody_alarm") {
                    self.say(
                        out,
                        "begin",
                        format!("no custody rotation now: {}", refused.text),
                    );
                }
                self.begin_wait = Some(BeginWait {
                    refused,
                    at_mono: facts.mono_ms,
                    head_seq: facts.list.as_ref().map(|l| l.head_seq),
                });
            }
        }
    }

    fn on_sealed(
        &mut self,
        results: Vec<(String, Result<Copies, Refused>)>,
        facts: &Facts,
        out: &mut Vec<Out>,
    ) {
        let mut copies = Vec::new();
        let mut lost = false;
        for (device, result) in results {
            let wait = self.wait_now(facts, "");
            let Some(run) = self.run.as_mut() else {
                return;
            };
            let Some(cust) = run.custodians.get_mut(&device) else {
                continue;
            };
            let Cust::Sealing(flags) = *cust else {
                continue;
            };
            match result {
                Ok(sealed)
                    if sealed.epoch == run.epoch
                        && sealed.storage_kid == run.storage_kid
                        && sealed.host_trust_gen == run.host_trust_gen =>
                {
                    match sealed.copies.into_iter().find(|c| c.device_id == device) {
                        Some(copy) => {
                            *cust = Cust::Put(flags);
                            copies.push(copy);
                        }
                        None => *cust = Cust::Due(flags),
                    }
                }
                // Another rotation's: the agent's isn't the driver's.
                Ok(_) => lost = true,
                Err(refused) if refused.is("not_a_custodian") => {
                    *cust = Cust::Gone {
                        head_seq: wait.head_seq,
                    };
                    out.push(Out::DropSlot(device.clone()));
                }
                Err(refused) if refused.is("no_rotation") || refused.is("cred_locked") => {
                    lost = true;
                }
                Err(refused) => {
                    *cust = Cust::Retry(Wait {
                        excused: flags.excused,
                        why: refused.text.clone(),
                        ..wait
                    });
                    self.say(
                        out,
                        "seal",
                        format!("a custody copy not sealed for {device}: {}", refused.text),
                    );
                }
            }
        }
        if lost {
            self.lose_run(out);
            self.full_now = true;
            return;
        }
        if !copies.is_empty() {
            out.push(Out::Put(copies));
        }
    }

    fn on_answered(
        &mut self,
        results: Vec<(AnswerJob, Result<Answered, Refused>)>,
        facts: &Facts,
        out: &mut Vec<Out>,
    ) {
        for (answer, result) in results {
            let wait = self.wait_now(facts, &answer.outcome);
            let Some(run) = self.run.as_mut() else {
                return;
            };
            if run.epoch != answer.epoch || run.storage_kid != answer.storage_kid {
                continue;
            }
            let Some(cust) = run.custodians.get_mut(&answer.device_id) else {
                continue;
            };
            let flags = cust.flags();
            match result {
                Ok(answered) => match answered.action.as_str() {
                    "done" => {
                        *cust = Cust::Done;
                        run.complete_wait = None;
                        if answered.complete {
                            run.complete_said = true;
                        }
                    }
                    "next_epoch" => {
                        out.push(Out::Line(format!(
                            "custody epoch {} abandoned: the Station holds a newer copy of this host's own ({}); the next rotation goes past it",
                            run.epoch, answered.why
                        )));
                        self.lose_run(out);
                        self.owed = Some(Reason::NextEpoch);
                        self.full_now = true;
                        return;
                    }
                    "alarm" => {
                        let code = answered.alarm.clone().unwrap_or_else(|| "?".into());
                        out.push(Out::Line(alarm_text(&code)));
                        self.alarm = Some((code, run.host_trust_gen));
                        self.lose_run(out);
                        self.owed = None;
                        self.full_now = true;
                        return;
                    }
                    _ => {
                        let now_excused = wait.not_a_custodian && flags.fetched && !flags.excused;
                        if now_excused {
                            out.push(Out::Line(format!(
                                "{} refused not_a_custodian after a fresh fetch: custody epoch {} completes without it",
                                answer.device_id, run.epoch
                            )));
                        }
                        *cust = Cust::Retry(Wait {
                            excused: now_excused || flags.excused,
                            why: answered.why.clone(),
                            ..wait
                        });
                    }
                },
                Err(refused)
                    if refused.is("no_rotation")
                        || refused.is("not_this_rotation")
                        || refused.is("not_put")
                        || refused.is("cred_locked") =>
                {
                    self.lose_run(out);
                    self.full_now = true;
                    return;
                }
                Err(refused) => {
                    *cust = Cust::Retry(Wait {
                        excused: flags.excused,
                        why: refused.text.clone(),
                        ..wait
                    });
                    self.say(
                        out,
                        "answer",
                        format!("a custody answer not read: {}", refused.text),
                    );
                }
            }
        }
        if let Some(run) = &self.run
            && let Some(list) = &facts.list
            && Self::may_complete(run, list, facts.mono_ms)
        {
            out.push(Out::Crash("crash_before_custody_complete"));
        }
    }

    fn on_completed(
        &mut self,
        result: Result<Completed, Refused>,
        facts: &Facts,
        out: &mut Vec<Out>,
    ) {
        self.full_now = true;
        match result {
            Ok(completed) => {
                let mut what = vec![format!(
                    "custody epoch {} (generation {}) complete",
                    completed.epoch, completed.host_trust_gen
                )];
                if !completed.excused.is_empty() {
                    what.push(format!("without {}", completed.excused.join(", ")));
                }
                if completed.prev_deleted {
                    what.push("the previous sealed file deleted".into());
                }
                if completed.plain_deleted {
                    what.push("the plain device_keys file deleted".into());
                }
                if completed.follow_up {
                    what.push(format!(
                        "{} left meanwhile: another rotation follows",
                        completed.left.join(", ")
                    ));
                }
                out.push(Out::Line(what.join("; ")));
                // Its puts' late answers drain (row 2's review I1).
                self.lose_run(out);
                self.owed = completed.follow_up.then_some(Reason::FollowUp);
                self.said.clear();
            }
            Err(refused) if refused.is("no_rotation") || refused.is("cred_locked") => {
                self.lose_run(out);
            }
            Err(refused) if refused.is("files_changed") => {
                // Abandoned by the agent: begun again.
                let reason = self.run.as_ref().map(|r| r.reason.clone());
                self.lose_run(out);
                self.owed = reason;
                self.say(out, "complete", refused.text);
            }
            Err(refused) => {
                if !refused.is("not_done") {
                    self.say(
                        out,
                        "complete",
                        format!("custody completion waits: {}", refused.text),
                    );
                }
                if let Some(run) = self.run.as_mut() {
                    run.complete_said = false;
                    run.complete_wait =
                        Some((facts.mono_ms, facts.list.as_ref().map_or(0, |l| l.head_seq)));
                }
            }
        }
    }

    /// A line of `kind`, said only when it differs from the last one.
    fn say(&mut self, out: &mut Vec<Out>, kind: &'static str, line: String) {
        if self.said.get(kind) != Some(&line) {
            self.said.insert(kind, line.clone());
            out.push(Out::Line(line));
        }
    }

    /// `atem status`'s `Custody:` line (the module docs).
    pub fn status_line(&self, facts: &Facts) -> String {
        if let Some(code) = self.alarmed(facts) {
            return alarm_text(code);
        }
        match &self.agent {
            Agent::Unknown => return "asking the cred agent".into(),
            Agent::Absent => {
                return "the cred agent isn't running (locked): rotations wait for `atem cred unlock`"
                    .into();
            }
            Agent::Failed(why) => return format!("the cred agent didn't answer ({why})"),
            Agent::NoCustody => return NO_CUSTODY_AGENT.into(),
            Agent::Seen { .. } => {}
        }
        let Some(status) = self.status.as_deref() else {
            return match &self.status_error {
                Some(refused) => format!("the cred agent's custody state: {}", refused.text),
                None => "asking the cred agent".into(),
            };
        };
        let mut parts: Vec<String> = Vec::new();
        let custodians = facts
            .list
            .as_ref()
            .map_or(status.list.custodians.len(), |l| l.custodians.len());
        if status.pending {
            parts.push(PENDING.into());
        } else if let Some(file) = &status.last_complete {
            parts.push(format!(
                "held by {} custodian{} (epoch {}, generation {})",
                file.custodians.len(),
                if file.custodians.len() == 1 { "" } else { "s" },
                file.epoch,
                file.host_trust_gen
            ));
        }
        if let Some(error) = &status.state_error {
            parts.push(format!("its state doesn't read ({error})"));
        }
        if status.log_lost {
            parts.push(
                "its write log was lost (cred/state.json rewritten by another build); epochs go on past its floor"
                    .into(),
            );
        }
        if custodians == 0 {
            parts.push(NO_CUSTODIAN.into());
        } else if let Some(run) = &self.run {
            let at_head = facts
                .list
                .as_ref()
                .map_or(run.custodians.len(), |l| l.custodians.len());
            let done = run
                .custodians
                .values()
                .filter(|c| **c == Cust::Done)
                .count();
            parts.push(format!(
                "rotating: epoch {} ({}), {done} of {at_head} custodian{} done",
                run.epoch,
                reason_word(&run.reason),
                if at_head == 1 { "" } else { "s" }
            ));
        } else if let Some(waiting) = self.waiting_for(status, facts) {
            parts.push(waiting);
        }
        if self.d_ahead {
            parts.push("the delegated clock reads ahead of the wall clock".into());
        }
        parts.join("; ")
    }

    /// What a rotation that is due waits for, in words (none: none due, or
    /// none waits).
    fn waiting_for(&self, status: &Status, facts: &Facts) -> Option<String> {
        let unlocked = matches!(self.agent, Agent::Seen { unlocked: true, .. });
        if !unlocked {
            return Some("locked: rotations wait for `atem cred unlock`".into());
        }
        if status.via_prev {
            return Some(
                "opened from the previous sealed file: no rotation until an unlock opens the current one"
                    .into(),
            );
        }
        self.owed.clone().or_else(|| due_reason(status, facts))?;
        let list = facts.list.as_ref();
        if let Some(why) = list.and_then(|l| l.unreconciled.as_deref()) {
            return Some(format!("a rotation waits: the device list is {why}"));
        }
        if status.list.state != "open" {
            return Some(format!(
                "a rotation waits: the cred agent reads the device list as {}",
                status.list.state
            ));
        }
        if !facts.link.ready {
            return Some(
                "a rotation waits for the Station link (its route proof and heads)".into(),
            );
        }
        if !facts.link.at_station_head {
            return Some("a rotation waits for the device list at the Station's head".into());
        }
        if facts.d_ms.is_none() {
            return Some("a rotation waits for a reading of the delegated clock".into());
        }
        if let Some(wait) = &self.begin_wait {
            return Some(format!("a rotation was refused: {}", wait.refused.text));
        }
        Some("a rotation is due".into())
    }

    /// For the state dump (debug builds).
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    pub fn dump(&self) -> serde_json::Value {
        use serde_json::json;
        let run = self.run.as_ref().map(|run| {
            json!({
                "epoch": run.epoch,
                "host_trust_gen": run.host_trust_gen,
                "storage_kid": run.storage_kid,
                "created_at": run.created_at,
                "reason": reason_word(&run.reason),
                "custodians": run.custodians.iter().map(|(d, c)| (d.clone(), json!(format!("{c:?}")))).collect::<serde_json::Map<_, _>>(),
            })
        });
        json!({
            "agent": format!("{:?}", self.agent),
            "busy": self.busy,
            "run": run,
            "owed": self.owed.as_ref().map(reason_word),
            "answers": self.answers.len(),
            "heads": self.heads,
            "associations": self.associations,
            "pending": self.status.as_ref().map(|s| s.pending),
            "last_complete": self.status.as_ref().and_then(|s| s.last_complete.as_ref()).map(|f| json!({"epoch": f.epoch, "storage_kid": f.storage_kid, "custodians": f.custodians})),
            "alarm": self.status.as_ref().and_then(|s| s.alarm.as_ref()).map(|a| a.code.clone()),
            "begin_refused": self.begin_wait.as_ref().map(|w| w.refused.text.clone()),
        })
    }
}

/// Why a rotation is due by the agent's custody status and the host's
/// facts, if one is ("When it writes").
fn due_reason(status: &Status, facts: &Facts) -> Option<Reason> {
    // A rotation the agent recorded and no longer holds (its key went
    // with a lock or a restart, or it was abandoned): begun again.
    if let Some(rotation) = status.rotation.as_ref().filter(|r| !r.live) {
        return Some(rotation.record.reason.clone());
    }
    let Some(file) = &status.last_complete else {
        return Some(Reason::Pairing);
    };
    if status.pending {
        return Some(Reason::Custodians);
    }
    let generation = facts
        .list
        .as_ref()
        .and_then(|l| l.host_trust_gen)
        .or(status.list.host_trust_gen);
    if generation.is_some_and(|g| g != file.host_trust_gen) {
        return Some(Reason::AddHost);
    }
    let held: BTreeSet<&String> = file.custodians.iter().collect();
    let now: BTreeSet<&String> = match &facts.list {
        Some(list) => list.custodians.iter().collect(),
        None => status.list.custodians.iter().collect(),
    };
    if held != now {
        return Some(Reason::Custodians);
    }
    if facts
        .d_ms
        .is_some_and(|d| d >= file.created_at.saturating_add(KEEP_ALIVE_MS))
    {
        return Some(Reason::KeepAlive);
    }
    None
}

#[cfg(test)]
#[path = "driver_tests.rs"]
mod tests;
