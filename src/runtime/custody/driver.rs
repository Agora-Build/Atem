//! Unlock custody's rotation driver (e2e-encryption.md "Unlock custody
//! (#234)": "The host's head", "Order", "The host's reading of the
//! answers", "The host's lifecycle", "Old disk images: the time bound";
//! the custody plan's row 9, rulings O1, O2, O7, O18, O19, O24, O25, the
//! plan's fixes and row 9's review). Pure: the bridge's pass
//! ([`super::pass`]) hands it what the host knows now ([`Facts`]), the cred
//! agent's replies ([`Done`], from jobs run off the pass: [`super::jobs`])
//! and the Station's answers; it says what to do ([`Out`]): the next agent
//! request, the copies to sign and put, the slots to drop, a rotation's
//! puts to abandon, runtime.log lines; and it gives `atem status`'s
//! `Custody:` line ([`Driver::status_line`]).
//!
//! **The agent's state is the truth.** The driver keeps nothing durable but
//! one hint (the Station origin the last complete rotation's copies went
//! to, `runtime/custody_station`, written by the completion's job): the
//! rotation, its write log, which custodians are done, whether an unlock
//! owes a rotation, the alarm and the files live in the cred agent (row 8).
//! After a runtime restart the driver asks the agent (`custody_status`) and
//! goes on with the rotation the agent still holds in the committed
//! generation (`rotation.live`: its sealed custodians put again, each from
//! `custody_seal_for`, the same bytes, so the Station answers `unchanged`),
//! or begins one when a trigger says so. A live rotation of another
//! generation (an `atem unpair` and `atem pair` while the agent stayed
//! unlocked) is never taken up: a begin abandons it (row 9's review, I1).
//!
//! **One agent request at a time** ([`Job`]): the agent serializes them
//! anyway, and the driver decides the next one from the reply of the last.
//! The Station's answers wait in a queue meanwhile, and go first.
//!
//! **When it writes** ("The host's lifecycle", ruling O24): a rotation
//! begins
//! - while custody is pending and nothing is complete in the committed
//!   generation (`pairing`: the first rotation after `atem pair`,
//!   Astation's item 7);
//! - after an unlock: the agent's own `custody_status.unlock_owed`, set at
//!   every unlock and cleared at a completion (`unlock`; row 9's review,
//!   R48: a runtime start while unlocked owes nothing);
//! - when the host's own `add_host` generation at the committed head isn't
//!   the last complete rotation's (`add_host`);
//! - when the committed custodian set isn't the one the current key was
//!   sealed for, or the current key is no custody rotation's (`custodians`);
//! - 24 hours of `D` after the last complete rotation's `created_at` (the
//!   keep-alive, `keep_alive`);
//! - when the link's Station origin isn't the one the last complete
//!   rotation's copies went to (`station`: a new Station holds no copy);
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
//! ([`Puts::may_put`]); on a list that isn't reconciled none is sealed, and
//! copies handed in and not sent are taken back ([`Out::Unsend`]).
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
//! is still put again while the rotation runs. The waits for a `heads` (a
//! retired put's slot, a fresh fetch) rely on the Station repeating its
//! `heads`: after the route proof and every 30 s, on the relay (Astation's
//! item 5, #234 7777373284).
//!
//! **Completion**: once every custodian at the committed head is done or
//! excused (one done at least), `custody_complete`; a `follow_up` begins
//! another rotation.
//!
//! **A rotation that can't complete** (the coordinator's ruling on row 9's
//! R53) blocks no later one until a lock: it is superseded (a begin that
//! abandons it in the agent, `custody_begin{supersede}`) after 24 hours of
//! `D` with no custodian newly done (`keep_alive`), or, once the committed
//! custodians differ from the ones it began for, after 10 minutes with no
//! custodian newly done (`custodians`). Meanwhile the `Custody:` line says
//! what it waits for.
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::memory::custody::{Answered, Completed, Copies, CopyWire, Reason, Status};

/// The agent is asked how it stands this often (its `status`: a lock, an
/// unlock, a new agent process).
pub const LOOK_EVERY_MS: u64 = 5_000;
/// Its custody state (`custody_status`, which reads the device list) at
/// least this often, and at every change the driver sees.
pub const FULL_LOOK_EVERY_MS: u64 = 60_000;
/// A refused put, begin or completion is tried again at least this often
/// (ruling O19); a rotation whose custodians changed and that moved for
/// this long is superseded.
pub const RETRY_EVERY_MS: u64 = 600_000;
/// The keep-alive: an unlocked host rotates at least this often on `D`; a
/// rotation that moved for this long on `D` is superseded.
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
    /// The host clock's wall time now (ms), for the warning about `D` ahead.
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
    /// This host was removed from the list at its head
    /// (`membership::host_removed_at`, the one predicate the route and
    /// `atem status` read too).
    pub host_removed: bool,
    /// The custodians at the head (`custody::custodians`).
    pub custodians: Vec<String>,
    /// Why no copy may be written now: frozen, held, faulted, held at an
    /// unknown action ([`NEEDS_UPDATE`]), or stopped at a deferred entry
    /// ([`DEFERRED_STOP`]; ruling O3).
    pub unreconciled: Option<String>,
    /// Paired during the account's recovery (#234 item 2): this host's own
    /// `add_host` held behind it, the `Custody:` line's words for that (no
    /// rotation begins, [`Self::removed`] reads true, until it applies).
    pub waiting: Option<String>,
}

/// [`ListFacts::unreconciled`] for a list stopped at a deferred entry: no
/// state of the list's own (its committed head is open).
pub const DEFERRED_STOP: &str = "stopped at a deferred entry";

/// [`ListFacts::unreconciled`] for a list held at an action this build
/// doesn't know (designs/projects.md §8).
pub const NEEDS_UPDATE: &str = "held at an action this build doesn't know (update Atem)";

impl ListFacts {
    /// This host isn't in the list at its head (a `remove_host` of it,
    /// `membership::host_removed_at`): custody stopped, no copy goes and no
    /// rotation begins; `atem status` says to pair again.
    pub fn removed(&self) -> bool {
        self.host_removed
    }

    /// Removed, as `atem status` says it: only of a list whose own state
    /// (frozen, held, faulted) doesn't come first.
    fn removed_shown(&self) -> bool {
        self.host_removed
            && self
                .unreconciled
                .as_deref()
                .is_none_or(|why| why == DEFERRED_STOP)
    }

    /// No copy may be written on it now: not reconciled (ruling O3), or
    /// this host removed from it.
    fn blocks_copies(&self) -> bool {
        self.unreconciled.is_some() || self.removed()
    }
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
    /// The selected Station's origin (normalized), when known.
    pub origin: Option<String>,
}

/// What the Station link's puts can take now (`CustodyPuts`).
pub trait Puts {
    /// A copy for `device_id` handed in now would go at once.
    fn may_put(&self, device_id: &str) -> bool;
}

/// A cred agent request to make, off the pass ([`super::jobs`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Job {
    /// The agent's `status`, its process (its lock's pid), the plain
    /// `device_keys` file and the recorded Station origin, and with `full`
    /// its `custody_status`.
    Look { full: bool },
    /// `custody_begin`; with `supersede`, this generation's running
    /// rotation abandoned first.
    Begin {
        created_at: u64,
        reason: Reason,
        supersede: bool,
    },
    /// `custody_seal_for`, for each device in turn.
    SealFor(Vec<String>),
    /// `custody_answer`, for each answer in turn.
    Answer(Vec<AnswerJob>),
    /// `custody_complete`; once it completes, `origin` (the link's Station
    /// then) is recorded as where the current key's copies went.
    Complete {
        excused: Vec<String>,
        origin: Option<String>,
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
pub struct Look {
    pub seen: Seen,
    /// The plain `device_keys` file is on disk (custody pending, whatever
    /// the agent says or whether it runs: row 9's review, I2).
    pub plain_keys: bool,
    /// The host was paired before custody (`custody::paired_before_custody`,
    /// read from the files, whether the agent runs or not; the custody
    /// plan's row 13): no rotation ever begins; it pairs again.
    pub before_custody: bool,
    /// The Station origin the last complete rotation's copies went to, as
    /// recorded (none: never recorded).
    pub origin: Option<String>,
}

/// The agent, as a look found it.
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
        /// Its process (its lock's pid), when known: a new one is read
        /// fully at once.
        pid: Option<u32>,
        custody: Option<Result<Box<Status>, Refused>>,
    },
}

/// A job's reply.
#[derive(Debug, Clone)]
pub enum Done {
    Look(Look),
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
    /// Copies handed in and not sent are taken back (their slots lapse):
    /// the list isn't reconciled (ruling O3).
    Unsend,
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
    /// taken up again, while the runtime counts it a custodian, at a later
    /// head or after [`RETRY_EVERY_MS`] (row 9's review, M5).
    Gone {
        head_seq: u64,
        at_mono: u64,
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
    /// The custodians it began for (the begin's copies, or what the agent
    /// sealed when it was taken up).
    began_for: BTreeSet<String>,
    /// A completion asked for and refused (not done, a list not
    /// reconciled): asked again at the next answer, head move or after
    /// [`RETRY_EVERY_MS`]; with when and at which head.
    complete_wait: Option<(u64, u64)>,
    /// The agent said every custodian at its head is done.
    complete_said: bool,
    /// Its last progress (begun, taken up, or a custodian newly done), on
    /// `D` (when read) and the monotonic clock.
    progress_d: Option<u64>,
    progress_mono: u64,
    /// Since when the committed custodians differ from [`Run::began_for`].
    differs_since: Option<u64>,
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

/// A live rotation of the agent's the driver doesn't take up: another
/// generation's, or one refused `host_not_current` or `list_changed`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Foreign {
    host_trust_gen: u64,
    epoch: u64,
    storage_kid: String,
}

/// The rotation driver (the module docs).
#[derive(Debug, Default)]
pub struct Driver {
    agent: Agent,
    /// The agent's custody status at the last full look (kept while the
    /// agent is absent or doesn't answer).
    status: Option<Box<Status>>,
    /// Why the last full look got no custody status.
    status_error: Option<Refused>,
    /// The plain `device_keys` file was on disk at the last look.
    plain_keys: bool,
    /// The host was paired before custody, at the last look (or by the
    /// agent's last custody status).
    before_custody: bool,
    /// The Station origin the last complete rotation's copies went to, as
    /// recorded, and whether a look read the record yet.
    recorded_origin: Option<String>,
    origin_read: bool,
    /// When to look next, and whether fully.
    look_due: u64,
    full_due: u64,
    full_now: bool,
    /// A job is out.
    busy: bool,
    run: Option<Run>,
    /// Station answers waiting for the agent.
    answers: VecDeque<AnswerJob>,
    /// A rotation owed whatever the status says (a next epoch, a follow-up,
    /// a rotation the agent abandoned at its completion).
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
    /// The agent's process at the last look.
    seen_pid: Option<u32>,
    /// The begin that is out: its reason, and whether it supersedes the
    /// running rotation (and why, for the line).
    begun: Option<(Reason, Option<String>)>,
    /// A superseding begin refused: not asked again before this, and why
    /// (for the line: `prev_held` keeps a rotation that can't complete).
    supersede_after: u64,
    supersede_refused: Option<String>,
    /// A live rotation the driver doesn't take up (row 9's review, I1).
    foreign: Option<Foreign>,
    /// The origin of the completion that is out.
    completing_origin: Option<String>,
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
/// 2026-12-16): let running work finish, then `atem unpair`, then `atem
/// pair`.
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
/// … for an agent that doesn't run.
pub const NO_AGENT: &str =
    "the cred agent isn't running (locked): rotations wait for `atem cred unlock`";
/// … for custody pending (Astation's item 7, #234 7777373284).
pub const PENDING: &str = "pending: no custodian holds this host's storage key yet, so a copy of this disk opens without one";
/// The reason of a rotation for a new Station origin.
pub const STATION: &str = "station";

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

    /// The copy sealed for `device_id` couldn't be signed or put, or its
    /// answer's put didn't read back (`why`): put again at the next trigger
    /// (ruling O19), never at once.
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
            Done::Look(look) => self.on_look(look, facts, &mut out),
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
            if list.blocks_copies() && self.run.is_some() {
                // No copy goes on a list that isn't reconciled (ruling O3;
                // row 9's review, M6), or that no longer holds this host:
                // one not sent is taken back.
                out.push(Out::Unsend);
            }
            self.follow_list(list, facts, &mut out);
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
    /// runs (the runtime's own reading; the agent checks again), and since
    /// when the set differs from the one the rotation began for.
    fn follow_list(&mut self, list: &ListFacts, facts: &Facts, out: &mut Vec<Out>) {
        let Some(run) = self.run.as_mut() else {
            return;
        };
        let now: BTreeSet<&String> = list.custodians.iter().collect();
        for (device, cust) in run.custodians.iter_mut() {
            if !now.contains(device) && !matches!(cust, Cust::Gone { .. } | Cust::Done) {
                *cust = Cust::Gone {
                    head_seq: list.head_seq,
                    at_mono: facts.mono_ms,
                };
                out.push(Out::DropSlot(device.clone()));
            }
        }
        for device in &now {
            let rejoin = match run.custodians.get(*device) {
                None => true,
                Some(Cust::Gone { head_seq, at_mono }) => {
                    *head_seq != list.head_seq || facts.mono_ms >= at_mono + RETRY_EVERY_MS
                }
                _ => false,
            };
            if rejoin {
                run.custodians
                    .insert((*device).clone(), Cust::Due(Flags::default()));
                run.complete_said = false;
            }
        }
        let began: BTreeSet<&String> = run.began_for.iter().collect();
        if began == now {
            run.differs_since = None;
        } else if run.differs_since.is_none() {
            run.differs_since = Some(facts.mono_ms);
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
            return self.run_job(facts, puts, out);
        }
        self.begin_job(facts, out)
    }

    /// The running rotation's next request: its supersession when it can't
    /// complete, its completion, or copies to seal for the slots that may
    /// take them.
    fn run_job(&mut self, facts: &Facts, puts: &dyn Puts, out: &mut Vec<Out>) -> Option<Job> {
        let list = facts.list.as_ref()?;
        let (heads, associations) = (self.heads, self.associations);
        let run = self.run.as_mut()?;
        if run.progress_d.is_none() {
            run.progress_d = facts.d_ms;
        }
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
        // Nothing written on a list that isn't reconciled (ruling O3), or
        // that no longer holds this host; the completion waits too.
        if list.blocks_copies() {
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
            self.completing_origin = facts.link.origin.clone();
            return Some(Job::Complete {
                excused,
                origin: facts.link.origin.clone(),
            });
        }
        if let Some(job) = self.supersede_job(facts, out) {
            return Some(job);
        }
        if !facts.link.ready {
            return None;
        }
        let run = self.run.as_mut()?;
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

    /// Why the running rotation can't complete and is to be superseded
    /// (the coordinator's ruling on R53), if it is: 24 hours of `D` with no
    /// custodian newly done; or the committed custodians differing from the
    /// ones it began for, with no custodian newly done for 10 minutes since
    /// the later of the two.
    fn stuck(run: &Run, facts: &Facts) -> Option<(Reason, String)> {
        if let (Some(d), Some(since)) = (facts.d_ms, run.progress_d)
            && d >= since.saturating_add(KEEP_ALIVE_MS)
        {
            return Some((
                Reason::KeepAlive,
                "no custodian newly done in 24 hours".into(),
            ));
        }
        if let Some(differs) = run.differs_since
            && facts.mono_ms >= differs.max(run.progress_mono) + RETRY_EVERY_MS
        {
            return Some((
                Reason::Custodians,
                "the committed custodians changed and no custodian was newly done for 10 minutes"
                    .into(),
            ));
        }
        None
    }

    /// A begin that supersedes the running rotation, when it is stuck and a
    /// begin may go now.
    fn supersede_job(&mut self, facts: &Facts, out: &mut Vec<Out>) -> Option<Job> {
        let run = self.run.as_ref()?;
        let (reason, why) = Self::stuck(run, facts)?;
        if facts.mono_ms < self.supersede_after || !self.may_begin(facts) {
            return None;
        }
        let d = self.d_reading(facts, out)?;
        self.begun = Some((reason.clone(), Some(why)));
        Some(Job::Begin {
            created_at: d,
            reason,
            supersede: true,
        })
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

    /// Whether a begin may go now ("Before it begins"), whatever its reason.
    fn may_begin(&self, facts: &Facts) -> bool {
        let Some(status) = self.status.as_deref() else {
            return false;
        };
        let Some(list) = facts.list.as_ref() else {
            return false;
        };
        !status.via_prev
            && !self.before_custody()
            && self.alarmed(facts).is_none()
            && !list.blocks_copies()
            && !list.custodians.is_empty()
            && status.list.state == "open"
            && facts.link.ready
            && facts.link.at_station_head
            && facts.d_ms.is_some()
    }

    /// `D`, with the warning when it reads ahead of the wall clock.
    fn d_reading(&mut self, facts: &Facts, out: &mut Vec<Out>) -> Option<u64> {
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
        Some(d)
    }

    /// Why a rotation is due now, if one is: owed, the agent's status, a new
    /// Station origin. The first rotation is `pairing`'s, whatever else
    /// asked for it.
    fn due(&self, facts: &Facts) -> Option<Reason> {
        if self.before_custody() {
            return None;
        }
        let status = self.status.as_deref()?;
        match (due_reason(status, facts), self.owed.clone()) {
            (Some(Reason::Pairing), _) => Some(Reason::Pairing),
            (due, owed) => owed.or(due).or_else(|| self.origin_reason(status, facts)),
        }
    }

    /// `station` when the link's Station origin isn't the one the last
    /// complete rotation (in the committed generation) put its copies to.
    fn origin_reason(&self, status: &Status, facts: &Facts) -> Option<Reason> {
        let now = facts.link.origin.as_ref()?;
        let recorded = self.recorded_origin.as_ref()?;
        complete_in(status, facts)?;
        (facts.link.ready && recorded != now).then(|| Reason::Other(STATION.into()))
    }

    /// A rotation to begin, if one is due and may begin now.
    fn begin_job(&mut self, facts: &Facts, out: &mut Vec<Out>) -> Option<Job> {
        let reason = self.due(facts)?;
        if !self.may_begin(facts) {
            return None;
        }
        let list = facts.list.as_ref()?;
        if let Some(wait) = &self.begin_wait
            && wait.head_seq == Some(list.head_seq)
            && facts.mono_ms < wait.at_mono + RETRY_EVERY_MS
        {
            return None;
        }
        let d = self.d_reading(facts, out)?;
        // A live rotation the driver didn't take up (another generation's,
        // which the agent abandons anyway, or one refused as not this
        // host's): this begin abandons it.
        let supersede = self.foreign.is_some();
        self.begun = Some((reason.clone(), None));
        Some(Job::Begin {
            created_at: d,
            reason,
            supersede,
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

    fn on_look(&mut self, look: Look, facts: &Facts, out: &mut Vec<Out>) {
        self.plain_keys = look.plain_keys;
        self.before_custody = look.before_custody;
        self.recorded_origin = look.origin;
        self.origin_read = true;
        match look.seen {
            Seen::Absent => {
                self.agent = Agent::Absent;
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
                self.lose_run(out);
            }
            Seen::Status {
                unlocked,
                pid,
                custody,
            } => {
                // Anything about the agent changed (locked, unlocked, a new
                // process): its custody state is read at once, if this look
                // didn't. Whether an unlock owes a rotation is the agent's
                // own `unlock_owed` (row 9's review, R48).
                let new_process = self.seen_pid.is_some() && pid.is_some() && self.seen_pid != pid;
                let changed = self.agent != (Agent::Seen { unlocked, pid }) || new_process;
                if changed && custody.is_none() {
                    self.full_now = true;
                }
                if changed {
                    self.begin_wait = None;
                }
                self.agent = Agent::Seen { unlocked, pid };
                if pid.is_some() {
                    self.seen_pid = pid;
                }
                if !unlocked {
                    self.lose_run(out);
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

    /// The agent's custody status at a full look: its live rotation in the
    /// committed generation taken up (after a runtime restart, or one the
    /// driver lost track of), the driver's dropped when the agent holds
    /// none. A live rotation of another generation (a re-pair while the
    /// agent stayed unlocked), or one refused as not this host's, is never
    /// taken up: the next begin abandons it (row 9's review, I1).
    fn adopt(&mut self, status: &Status, facts: &Facts, out: &mut Vec<Out>) {
        let live = status.rotation.as_ref().filter(|r| r.live);
        let Some(rotation) = live else {
            self.foreign = None;
            if self.run.is_some() {
                self.lose_run(out);
            }
            return;
        };
        let record = &rotation.record;
        let committed = facts.list.as_ref().and_then(|l| l.host_trust_gen);
        let refused = self.foreign.as_ref().is_some_and(|f| {
            f.epoch == record.epoch
                && f.storage_kid == record.storage_kid
                && f.host_trust_gen == record.host_trust_gen
        });
        if committed != Some(record.host_trust_gen) || refused {
            if self.run.is_some() {
                self.lose_run(out);
            }
            // On a host its list removed no rotation begins, so none
            // abandons it.
            let removed = facts.list.as_ref().is_some_and(ListFacts::removed);
            let line = if removed {
                format!(
                    "custody epoch {} of generation {} (the cred agent still holds it) is left as it is: this host was removed from the device list, so no rotation begins",
                    record.epoch, record.host_trust_gen
                )
            } else {
                format!(
                    "custody epoch {} of generation {} (the cred agent still holds it) isn't this host's committed generation's: the next rotation abandons it",
                    record.epoch, record.host_trust_gen
                )
            };
            self.say(out, "foreign", line);
            self.foreign = Some(Foreign {
                host_trust_gen: record.host_trust_gen,
                epoch: record.epoch,
                storage_kid: record.storage_kid.clone(),
            });
            return;
        }
        self.foreign = None;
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
            began_for: rotation.sealed.iter().cloned().collect(),
            complete_wait: None,
            complete_said: false,
            // With no custodian done its last progress is its begin (its
            // `created_at`, a `D` reading): a runtime restart doesn't hold
            // its supersession back (row 9's re-review, N2).
            progress_d: if done.is_empty() {
                Some(record.created_at)
            } else {
                facts.d_ms
            },
            progress_mono: facts.mono_ms,
            differs_since: None,
        });
        self.supersede_refused = None;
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
        self.supersede_refused = None;
    }

    /// The running rotation isn't this host's any more (`host_not_current`,
    /// `list_changed`: a re-pair, a removal): dropped, never taken up again;
    /// the next begin abandons it in the agent (row 9's review, I1).
    fn not_this_hosts(&mut self, out: &mut Vec<Out>) {
        if let Some(run) = &self.run {
            self.foreign = Some(Foreign {
                host_trust_gen: run.host_trust_gen,
                epoch: run.epoch,
                storage_kid: run.storage_kid.clone(),
            });
        }
        self.lose_run(out);
        self.full_now = true;
    }

    fn on_begin(&mut self, result: Result<Copies, Refused>, facts: &Facts, out: &mut Vec<Out>) {
        let (reason, superseding) = self
            .begun
            .take()
            .unwrap_or((Reason::Other("unknown".into()), None));
        match result {
            Ok(copies) => {
                self.owed = None;
                self.begin_wait = None;
                self.foreign = None;
                self.supersede_refused = None;
                self.said.remove("begin");
                self.said.remove("foreign");
                if let Some(why) = &superseding
                    && let Some(old) = &self.run
                {
                    out.push(Out::Line(format!(
                        "custody epoch {} abandoned ({why}): a new rotation supersedes it",
                        old.epoch
                    )));
                }
                // The superseded rotation's puts, if any: retired.
                if self.run.is_some() {
                    out.push(Out::Abandon);
                }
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
                let began_for: BTreeSet<String> =
                    copies.copies.iter().map(|c| c.device_id.clone()).collect();
                self.run = Some(Run {
                    host_trust_gen: copies.host_trust_gen,
                    epoch: copies.epoch,
                    storage_kid: copies.storage_kid.clone(),
                    created_at: copies.created_at,
                    reason,
                    // Each put takes its bytes from `custody_seal_for` (R32).
                    custodians: began_for
                        .iter()
                        .map(|d| (d.clone(), Cust::Due(Flags::default())))
                        .collect(),
                    began_for,
                    complete_wait: None,
                    complete_said: false,
                    progress_d: facts.d_ms,
                    progress_mono: facts.mono_ms,
                    differs_since: None,
                });
                out.push(Out::Crash("crash_after_custody_begin"));
            }
            Err(refused) if superseding.is_some() => {
                // The running rotation stays; asked again later (`prev_held`:
                // superseding it would delete the `.prev` a custodian may
                // hold, row 9's re-review N1).
                self.supersede_after = facts.mono_ms + RETRY_EVERY_MS;
                self.supersede_refused = Some(refused.text.clone());
                self.full_now = true;
                self.say(
                    out,
                    "begin",
                    format!(
                        "the stuck custody rotation isn't superseded yet: {}",
                        refused.text
                    ),
                );
            }
            Err(refused) if refused.is("cred_locked") => {
                self.agent = Agent::Seen {
                    unlocked: false,
                    pid: self.seen_pid,
                };
            }
            Err(refused) => {
                // `rotation_running` too: a live rotation the driver didn't
                // know, taken up at the full look (or abandoned by the next
                // begin, when it isn't this generation's).
                self.full_now = true;
                if !refused.is("no_custodian")
                    && !refused.is("custody_alarm")
                    && !refused.is("rotation_running")
                {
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
        let mut not_this_hosts = false;
        // A list that stopped being reconciled meanwhile (or no longer
        // holds this host): none goes now.
        let hold = facts.list.as_ref().is_some_and(ListFacts::blocks_copies);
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
                        Some(copy) if !hold => {
                            *cust = Cust::Put(flags);
                            copies.push(copy);
                        }
                        _ => *cust = Cust::Due(flags),
                    }
                }
                // Another rotation's: the agent's isn't the driver's.
                Ok(_) => lost = true,
                Err(refused) if refused.is("not_a_custodian") => {
                    *cust = Cust::Gone {
                        head_seq: wait.head_seq,
                        at_mono: facts.mono_ms,
                    };
                    out.push(Out::DropSlot(device.clone()));
                }
                Err(refused) if refused.is("host_not_current") || refused.is("list_changed") => {
                    not_this_hosts = true;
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
        if not_this_hosts {
            self.not_this_hosts(out);
            return;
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
                        if *cust != Cust::Done {
                            run.progress_d = facts.d_ms.or(run.progress_d);
                            run.progress_mono = facts.mono_ms;
                        }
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
                Err(refused) if refused.is("host_not_current") || refused.is("list_changed") => {
                    self.not_this_hosts(out);
                    return;
                }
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
        let origin = self.completing_origin.take();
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
                    self.plain_keys = false;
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
                if origin.is_some() {
                    self.recorded_origin = origin;
                }
                self.said.clear();
            }
            Err(refused) if refused.is("no_rotation") || refused.is("cred_locked") => {
                self.lose_run(out);
            }
            Err(refused) if refused.is("host_not_current") || refused.is("list_changed") => {
                self.not_this_hosts(out);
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

    /// Custody pending, as the driver knows it: the plain `device_keys` file
    /// on disk at the last look, or the agent's last custody status said so
    /// (kept while the agent is absent or doesn't answer: row 9's review,
    /// I2).
    fn pending(&self) -> bool {
        self.plain_keys || self.status.as_ref().is_some_and(|s| s.pending)
    }

    /// Paired before custody (the custody plan's row 13), as the last look
    /// or the agent's last custody status says: no rotation begins.
    fn before_custody(&self) -> bool {
        self.before_custody || self.status.as_ref().is_some_and(|s| s.before_custody)
    }

    /// Custody's progress (`atem pair`'s wait, the custody plan's row 12):
    /// pending as [`Driver::pending`] says, and the generation of the last
    /// complete rotation, from the agent's status at the last full look
    /// (none before one).
    pub fn progress(&self) -> Option<crate::runtime::protocol::CustodyProgress> {
        let status = self.status.as_deref()?;
        Some(crate::runtime::protocol::CustodyProgress {
            pending: self.pending(),
            complete_gen: status.last_complete.as_ref().map(|f| f.host_trust_gen),
        })
    }

    /// `atem status`'s `Custody:` line (the module docs).
    pub fn status_line(&self, facts: &Facts) -> String {
        if self.before_custody() {
            return crate::memory::custody::BEFORE_CUSTODY_LINE.into();
        }
        // Paired during the account's recovery (#234 item 2): nothing begins
        // until this host's own `add_host` applies.
        if let Some(waiting) = facts.list.as_ref().and_then(|l| l.waiting.as_deref()) {
            return waiting.into();
        }
        // Removed from its own list: whatever it sealed last, custody
        // stopped (the list's own state, said first, aside).
        if facts.list.as_ref().is_some_and(ListFacts::removed_shown) {
            return crate::session_protocol::membership::HOST_REMOVED_CUSTODY.into();
        }
        let pending = |text: String| {
            if self.pending() {
                format!("{PENDING}; {text}")
            } else {
                text
            }
        };
        if let Some(code) = self.alarmed(facts) {
            return alarm_text(code);
        }
        match &self.agent {
            Agent::Unknown => return pending("asking the cred agent".into()),
            Agent::Absent => return pending(NO_AGENT.into()),
            Agent::Failed(why) => return pending(format!("the cred agent didn't answer ({why})")),
            Agent::NoCustody => return pending(NO_CUSTODY_AGENT.into()),
            Agent::Seen { .. } => {}
        }
        let Some(status) = self.status.as_deref() else {
            return pending(match &self.status_error {
                Some(refused) => format!("the cred agent's custody state: {}", refused.text),
                None => "asking the cred agent".into(),
            });
        };
        let mut parts: Vec<String> = Vec::new();
        let custodians = facts
            .list
            .as_ref()
            .map_or(status.list.custodians.len(), |l| l.custodians.len());
        if self.pending() {
            parts.push(PENDING.into());
        } else if let Some(file) = &status.last_complete {
            // Every custodian it was sealed for (row 9's review, M4: some
            // may have been excused, or left since).
            parts.push(format!(
                "sealed for {} custodian{} (epoch {}, generation {})",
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
            if let Some(waits) = self.run_waits(run, facts) {
                parts.push(waits);
            }
        } else if let Some(waiting) = self.waiting_for(status, facts) {
            parts.push(waiting);
        }
        if self.d_ahead {
            parts.push("the delegated clock reads ahead of the wall clock".into());
        }
        parts.join("; ")
    }

    /// What the running rotation waits for, in words (none: nothing but its
    /// puts' answers).
    fn run_waits(&self, run: &Run, facts: &Facts) -> Option<String> {
        if let Some(why) = facts.list.as_ref().and_then(|l| l.unreconciled.as_deref()) {
            return Some(format!("it waits: the device list is {why}"));
        }
        // Stuck: superseded next, or why it isn't yet (the agent refused,
        // e.g. `prev_held`).
        let stuck = Self::stuck(run, facts).map(|(_, why)| match &self.supersede_refused {
            Some(refused) => format!("not superseded yet ({why}): {refused}"),
            None => format!("superseded next ({why})"),
        });
        let what = if !facts.link.ready {
            Some("it waits for the Station link (its route proof and heads)".to_string())
        } else {
            run.custodians.iter().find_map(|(device, cust)| match cust {
                Cust::Retry(wait) if !wait.excused => {
                    Some(format!("it waits for {device} ({})", wait.why))
                }
                _ => None,
            })
        };
        match (what, stuck) {
            (Some(what), Some(stuck)) => Some(format!("{what}; {stuck}")),
            (what, stuck) => what.or(stuck),
        }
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
        self.due(facts)?;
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

    /// Whether custody has something to do that an idle runtime's exit
    /// would cut short (row 9's review, M1/M2): the agent unlocked, no alarm,
    /// and a rotation running or due now.
    pub fn wants_runtime(&self, facts: &Facts) -> bool {
        matches!(self.agent, Agent::Seen { unlocked: true, .. })
            && self.alarmed(facts).is_none()
            && (self.run.is_some() || self.due(facts).is_some())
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
            "pending": self.pending(),
            "plain_keys": self.plain_keys,
            "before_custody": self.before_custody(),
            "unlock_owed": self.status.as_ref().map(|s| s.unlock_owed),
            "recorded_origin": self.recorded_origin,
            "foreign": self.foreign.as_ref().map(|f| json!({"host_trust_gen": f.host_trust_gen, "epoch": f.epoch})),
            "last_complete": self.status.as_ref().and_then(|s| s.last_complete.as_ref()).map(|f| json!({"epoch": f.epoch, "storage_kid": f.storage_kid, "custodians": f.custodians})),
            "alarm": self.status.as_ref().and_then(|s| s.alarm.as_ref()).map(|a| a.code.clone()),
            "begin_refused": self.begin_wait.as_ref().map(|w| w.refused.text.clone()),
        })
    }
}

/// The last complete rotation, if it is the committed generation's.
fn complete_in<'a>(
    status: &'a Status,
    facts: &Facts,
) -> Option<&'a crate::memory::custody::HeldFile> {
    let generation = facts
        .list
        .as_ref()
        .and_then(|l| l.host_trust_gen)
        .or(status.list.host_trust_gen);
    status
        .last_complete
        .as_ref()
        .filter(|f| generation.is_none_or(|g| g == f.host_trust_gen))
}

/// Why a rotation is due by the agent's custody status and the host's
/// facts, if one is ("When it writes").
fn due_reason(status: &Status, facts: &Facts) -> Option<Reason> {
    // Custody pending with nothing complete in this generation: the first
    // rotation (a re-pair included, whose older generation's completion the
    // state still names: row 9's review, M7).
    let file = complete_in(status, facts);
    if file.is_none() && status.pending {
        return Some(Reason::Pairing);
    }
    // A rotation the agent recorded and no longer holds (its key went
    // with a lock or a restart, or it was abandoned): begun again.
    if let Some(rotation) = status.rotation.as_ref().filter(|r| !r.live) {
        return Some(rotation.record.reason.clone());
    }
    if status.unlock_owed {
        return Some(Reason::Unlock);
    }
    let Some(file) = file else {
        // Complete only in another generation: this one's first.
        return Some(if status.last_complete.is_some() {
            Reason::AddHost
        } else {
            Reason::Pairing
        });
    };
    if status.pending {
        return Some(Reason::Custodians);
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
