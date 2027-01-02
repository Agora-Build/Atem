//! Schedules (designs/messages-and-tasks.md §16): a task that the host makes
//! again in each interval, until the schedule's end. Here is what a schedule
//! is on the wire ([`Schedule`], [`Run`], [`ScheduleAnswer`],
//! [`ScheduleChanged`]) and its limits; the four requests are
//! [`super::Request`]'s. When a run is due and what becomes of it is the
//! host's alone.

use std::ops::RangeInclusive;

use serde::Serialize;
use serde_json::{Value, json};

use super::{Fields, Kind, Reason, Status, number, object, text};
use crate::canonical::MAX_SAFE_INTEGER;
use crate::membership::entry::id_ok;
use crate::session::framing;
use crate::session::host_work::MAX_TASK_TEXT_BYTES;
use crate::session::wire::{MAX_PROMPT_BYTES, is_opaque_id, is_session_id, is_uuid_v4};

/// `schedule_list`, `schedule_get`, `schedule_put`, `schedule_act` and
/// `schedule_changed`.
pub const SCHEDULES_FEATURE: &str = "host.schedules";

const MINUTE_MS: u64 = 60_000;
const HOUR_MS: u64 = 60 * MINUTE_MS;
const DAY_MS: u64 = 24 * HOUR_MS;

/// A schedule's interval (§16.7).
pub const EVERY_MS: RangeInclusive<u64> = HOUR_MS..=30 * DAY_MS;
/// A schedule's length, and longer than its interval.
pub const LENGTH_MS: RangeInclusive<u64> = DAY_MS..=90 * DAY_MS;
/// How long one run may take.
pub const RUN_MS: RangeInclusive<u64> = MINUTE_MS..=DAY_MS;
/// How far ahead of the host's now a schedule may start.
pub const MAX_START_AHEAD_MS: u64 = 30 * DAY_MS;
/// How far in the past a `first_at` still counts as the host's now.
pub const START_LATE_MS: u64 = MINUTE_MS;
/// The schedules a host keeps, the ended ones among them.
pub const MAX_SCHEDULES: usize = 20;
/// The runs a host keeps of one schedule.
pub const MAX_SCHEDULE_RUNS: usize = 50;
/// What a schedule shows of its text, and a run of its answer.
pub const MAX_EXCERPT_BYTES: usize = 256;
/// A folder's label: a host cuts a longer one at a character ([`cut`]).
pub const MAX_CWD_LABEL_BYTES: usize = 1024;

/// The first `most` bytes of `text`, cut at a character.
pub fn cut(text: &str, most: usize) -> &str {
    let mut end = text.len().min(most);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The first 256 bytes of a text or an answer, cut at a character.
pub fn excerpt(text: &str) -> &str {
    cut(text, MAX_EXCERPT_BYTES)
}

/// Whether a schedule may have `text`: what a task without context or
/// screenshot may ([`crate::session::host_work::WorkTask::valid`]).
pub fn schedule_text_ok(text: &str) -> bool {
    !text.trim().is_empty()
        && text.len() <= MAX_TASK_TEXT_BYTES
        && !framing::has_control(text)
        && framing::checked_len(text, None, &[]) <= MAX_PROMPT_BYTES
}

/// When the runs of a schedule are due: every `every_ms` from its start,
/// for `length_ms`. The start is `first_at`, or the host's now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Timing {
    pub every_ms: u64,
    pub length_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_at: Option<u64>,
}

impl Timing {
    /// The interval and the length within their limits. `first_at` is held
    /// to the host's clock there ([`Timing::start`]).
    pub fn valid(&self) -> bool {
        EVERY_MS.contains(&self.every_ms)
            && LENGTH_MS.contains(&self.length_ms)
            && self.length_ms > self.every_ms
            && self.first_at.is_none_or(|at| at <= MAX_SAFE_INTEGER)
    }

    /// The schedule's start at the host's `now`: `first_at` when it is at
    /// most 30 days ahead, `now` without one or with one at most 60 seconds
    /// in the past; none for another.
    pub fn start(&self, now: u64) -> Option<u64> {
        match self.first_at {
            None => Some(now),
            Some(at) if at > now => (at - now <= MAX_START_AHEAD_MS).then_some(at),
            Some(at) => (now - at <= START_LATE_MS).then_some(now),
        }
    }

    pub(super) fn read(value: &Value) -> Result<Timing, &'static str> {
        let timing = object(value, &["every_ms", "length_ms"], &["first_at"])
            .and_then(|o| {
                Ok(Timing {
                    every_ms: number(o, "every_ms")?,
                    length_ms: number(o, "length_ms")?,
                    first_at: match o.get("first_at") {
                        None => None,
                        Some(_) => Some(number(o, "first_at")?),
                    },
                })
            })
            .map_err(|_| "timing")?;
        timing.valid().then_some(timing).ok_or("timing")
    }
}

/// A live session: `{session_id, process_gen}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LiveSession {
    pub session_id: String,
    pub process_gen: String,
}

impl LiveSession {
    pub fn valid(&self) -> bool {
        is_session_id(&self.session_id) && is_uuid_v4(&self.process_gen)
    }

    pub(super) fn read(value: &Value) -> Result<LiveSession, &'static str> {
        let session = object(value, &["session_id", "process_gen"], &[])
            .and_then(|o| {
                Ok(LiveSession {
                    session_id: text(o, "session_id")?.to_owned(),
                    process_gen: text(o, "process_gen")?.to_owned(),
                })
            })
            .map_err(|_| "session")?;
        session.valid().then_some(session).ok_or("session")
    }
}

/// What a `schedule_act` does (§16.1, §16.4), each to a schedule in one
/// state: a host refuses it to any other (`invalid_request`, §16.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScheduleAct {
    /// An active one.
    Pause,
    /// A paused one.
    Resume,
    /// Moves the end by the schedule's length, with
    /// [`ScheduleFields::may_renew`].
    Renew,
    /// Stops the question whether to renew it, and only that, while
    /// [`ScheduleFields::asks_renewal`].
    LetEnd,
    /// One that hasn't ended.
    End,
}

impl ScheduleAct {
    pub const ALL: [ScheduleAct; 5] = [
        ScheduleAct::Pause,
        ScheduleAct::Resume,
        ScheduleAct::Renew,
        ScheduleAct::LetEnd,
        ScheduleAct::End,
    ];

    /// The wire name.
    pub const fn as_str(self) -> &'static str {
        match self {
            ScheduleAct::Pause => "pause",
            ScheduleAct::Resume => "resume",
            ScheduleAct::Renew => "renew",
            ScheduleAct::LetEnd => "let_end",
            ScheduleAct::End => "end",
        }
    }

    pub fn parse(name: &str) -> Option<ScheduleAct> {
        Self::ALL.into_iter().find(|a| a.as_str() == name)
    }
}

/// Why a schedule is paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PauseReason {
    /// `by owner`: a person paused it.
    ByOwner,
    /// `sender removed`: its sender isn't a member device holding `control`
    /// any more (§16.1).
    SenderRemoved,
}

impl PauseReason {
    pub const ALL: [PauseReason; 2] = [PauseReason::ByOwner, PauseReason::SenderRemoved];

    /// The contract text.
    pub const fn as_text(self) -> &'static str {
        match self {
            PauseReason::ByOwner => "by owner",
            PauseReason::SenderRemoved => "sender removed",
        }
    }

    pub fn parse(text: &str) -> Option<PauseReason> {
        Self::ALL.into_iter().find(|r| r.as_text() == text)
    }
}

/// What ended a schedule (§16.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EndedBy {
    /// `time`: its end came.
    Time,
    /// `member:<device_id>`: that member device.
    Member(String),
}

impl EndedBy {
    /// The contract text.
    pub fn to_text(&self) -> String {
        match self {
            EndedBy::Time => TIME.to_owned(),
            EndedBy::Member(device_id) => format!("{MEMBER}{device_id}"),
        }
    }

    pub fn parse(text: &str) -> Option<EndedBy> {
        match text.strip_prefix(MEMBER) {
            Some(device_id) => Some(EndedBy::Member(device_id.to_owned())),
            None => (text == TIME).then_some(EndedBy::Time),
        }
        .filter(EndedBy::valid)
    }

    fn valid(&self) -> bool {
        match self {
            EndedBy::Time => true,
            EndedBy::Member(device_id) => id_ok(device_id),
        }
    }
}

/// A schedule's state.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ScheduleState {
    Active,
    Paused(PauseReason),
    /// For good: when the host ended it (ms), and what did.
    Ended {
        at: u64,
        by: EndedBy,
    },
}

impl ScheduleState {
    /// The wire name, without a pause's reason or what ended it.
    pub const fn as_str(&self) -> &'static str {
        match self {
            ScheduleState::Active => "active",
            ScheduleState::Paused(_) => "paused",
            ScheduleState::Ended { .. } => "ended",
        }
    }

    /// `state`, with `reason` beside `paused` alone and `ended` beside
    /// `ended` alone.
    fn read(o: &Fields) -> Result<ScheduleState, &'static str> {
        let reason = match o.get("reason") {
            None => None,
            Some(reason) => Some(
                reason
                    .as_str()
                    .and_then(PauseReason::parse)
                    .ok_or("reason")?,
            ),
        };
        let ended = match o.get("ended") {
            None => None,
            Some(ended) => Some(
                object(ended, &["at", "by"], &[])
                    .and_then(|o| {
                        let by = EndedBy::parse(text(o, "by")?).ok_or("by")?;
                        let at = number(o, "at")?;
                        Ok(ScheduleState::Ended { at, by })
                    })
                    .map_err(|_| "ended")?,
            ),
        };
        match (text(o, "state")?, reason, ended) {
            ("active", None, None) => Ok(ScheduleState::Active),
            ("paused", Some(reason), None) => Ok(ScheduleState::Paused(reason)),
            ("ended", None, Some(ended)) => Ok(ended),
            ("active" | "ended", Some(_), _) | ("paused", None, _) => Err("reason"),
            ("active" | "paused" | "ended", ..) => Err("ended"),
            _ => Err("state"),
        }
    }
}

/// Why a due run waits or was missed (§16.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RunReason {
    /// `no agent running`: no live session matches the schedule.
    NoAgentRunning,
    /// `agent not ready`.
    AgentNotReady,
    /// `agent working`, also while another item waits for the agent.
    AgentWorking,
    /// `host not ready`: the host was off, starts nothing yet, or is at a
    /// limit.
    HostNotReady,
    /// `run not over`, of a missed run only: an earlier run of the schedule
    /// wasn't over.
    RunNotOver,
    /// `by owner`, of a missed run only: it waited when a person paused the
    /// schedule, ended it or started it anew.
    ByOwner,
}

impl RunReason {
    pub const ALL: [RunReason; 6] = [
        RunReason::NoAgentRunning,
        RunReason::AgentNotReady,
        RunReason::AgentWorking,
        RunReason::HostNotReady,
        RunReason::RunNotOver,
        RunReason::ByOwner,
    ];

    /// The contract text.
    pub const fn as_text(self) -> &'static str {
        match self {
            RunReason::NoAgentRunning => "no agent running",
            RunReason::AgentNotReady => "agent not ready",
            RunReason::AgentWorking => "agent working",
            RunReason::HostNotReady => "host not ready",
            RunReason::RunNotOver => "run not over",
            RunReason::ByOwner => "by owner",
        }
    }

    pub fn parse(text: &str) -> Option<RunReason> {
        Self::ALL.into_iter().find(|r| r.as_text() == text)
    }

    /// Whether a run may wait for it.
    pub const fn waits(self) -> bool {
        !matches!(self, RunReason::RunNotOver | RunReason::ByOwner)
    }
}

/// A due run that has no task: it waits, or it was missed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unmade {
    pub due_at: u64,
    pub reason: RunReason,
}

impl Unmade {
    fn to_json(self) -> Value {
        json!({"due_at": self.due_at, "reason": self.reason.as_text()})
    }

    fn read(value: &Value) -> Result<Unmade, &'static str> {
        let o = object(value, &["due_at", "reason"], &[])?;
        Ok(Unmade {
            due_at: number(o, "due_at")?,
            reason: RunReason::parse(text(o, "reason")?).ok_or("reason")?,
        })
    }
}

/// A run of a schedule: the task the host made, its status as its receipt
/// says it, and the first bytes of its answer. Only [`Run::new`] and the
/// readers make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    task_id: String,
    due_at: u64,
    status: Status,
    reason: Option<Reason>,
    at: u64,
    answer: Option<String>,
}

impl Run {
    /// The run `task_id` (a UUID v4), due at `due_at`, `status` with
    /// `reason` since the host's `at`. `answer` is the whole text of a
    /// Completed run's answer: the run keeps its first 256 bytes, and none
    /// of an empty one.
    pub fn new(
        task_id: &str,
        due_at: u64,
        status: Status,
        reason: Option<Reason>,
        at: u64,
        answer: Option<&str>,
    ) -> Result<Run, &'static str> {
        let run = Run {
            task_id: task_id.to_owned(),
            due_at,
            status,
            reason,
            at,
            answer: answer
                .map(excerpt)
                .filter(|text| !text.is_empty())
                .map(str::to_owned),
        };
        run.check()?;
        Ok(run)
    }

    fn check(&self) -> Result<(), &'static str> {
        if !is_uuid_v4(&self.task_id) {
            return Err("task_id");
        }
        if self.due_at > MAX_SAFE_INTEGER {
            return Err("due_at");
        }
        // A receipt's status with its reason; its counter isn't here.
        super::check_state(Some(Kind::Task), self.status, self.reason.as_ref(), 1, true)?;
        if self.at > MAX_SAFE_INTEGER {
            return Err("at");
        }
        match &self.answer {
            Some(answer)
                if self.status != Status::Completed
                    || answer.is_empty()
                    || answer.len() > MAX_EXCERPT_BYTES
                    || framing::has_control(answer) =>
            {
                Err("answer")
            }
            _ => Ok(()),
        }
    }

    pub fn task_id(&self) -> &str {
        &self.task_id
    }
    pub fn due_at(&self) -> u64 {
        self.due_at
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn reason(&self) -> Option<&Reason> {
        self.reason.as_ref()
    }
    /// The host's clock at its latest change, ms.
    pub fn at(&self) -> u64 {
        self.at
    }
    /// The first 256 bytes of its answer, none of an empty one; the whole
    /// one is `reply_query`'s.
    pub fn answer(&self) -> Option<&str> {
        self.answer.as_deref()
    }

    /// Whether it is over (§16.3): finished, or Paused with its turn over.
    pub fn over(&self) -> bool {
        self.status.finished(Kind::Task)
            || self.reason.as_ref().and_then(Reason::turn_over) == Some(true)
    }

    pub fn to_json(&self) -> Value {
        let mut o = json!({
            "task_id": self.task_id,
            "due_at": self.due_at,
            "status": self.status.as_str(),
            "at": self.at,
        });
        if let Some(reason) = &self.reason {
            o["reason"] = json!(reason.as_text());
        }
        if let Some(answer) = &self.answer {
            o["answer"] = json!(answer);
        }
        o
    }

    pub fn read(value: &Value) -> Result<Run, &'static str> {
        let o = object(
            value,
            &["task_id", "due_at", "status", "at"],
            &["reason", "answer"],
        )?;
        let (status, reason) = super::read_status(o)?;
        let run = Run {
            task_id: text(o, "task_id")?.to_owned(),
            due_at: number(o, "due_at")?,
            status,
            reason,
            at: number(o, "at")?,
            answer: match o.get("answer") {
                None => None,
                Some(_) => Some(text(o, "answer")?.to_owned()),
            },
        };
        run.check()?;
        Ok(run)
    }
}

/// The agent a schedule is for (§16.1): the provider and the folder's label
/// as the session it was made for had them, and the live session a run would
/// go to now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleAgent {
    pub provider: String,
    pub cwd_label: String,
    pub session: Option<LiveSession>,
}

/// A schedule's fields (§16.6), which [`Schedule::new`] checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleFields {
    pub schedule_id: String,
    /// 1 at first; one more with each accepted `schedule_put` or
    /// `schedule_act`, also a put that changes nothing, and when the host
    /// itself pauses or ends it. Nothing else raises it: any other field can
    /// change under the same `rev`.
    pub rev: u64,
    /// The member device the runs are sent by: its `device_id`.
    pub sender: String,
    pub agent: ScheduleAgent,
    /// The first 256 bytes of its text ([`excerpt`]).
    pub text: String,
    pub every_ms: u64,
    pub length_ms: u64,
    pub run_ms: u64,
    pub starts_at: u64,
    pub ends_at: u64,
    pub state: ScheduleState,
    /// It asks to be renewed.
    pub asks_renewal: bool,
    /// `renew` is allowed: also after `let_end`, until its end.
    pub may_renew: bool,
    /// When its next run is due; none when none is.
    pub next_at: Option<u64>,
    /// The due run that waits for its agent.
    pub waits: Option<Unmade>,
    pub done: u64,
    pub failed: u64,
    pub missed: u64,
    /// How many runs in a row, the latest first, are over and not Completed,
    /// without those a person stopped.
    pub failures: u64,
    /// The latest run made.
    pub last: Option<Run>,
    /// The latest run missed.
    pub last_missed: Option<Unmade>,
}

/// One schedule of a host, as `schedule_list` lists it. Only
/// [`Schedule::new`] and [`Schedule::read`] make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule(ScheduleFields);

impl std::ops::Deref for Schedule {
    type Target = ScheduleFields;
    fn deref(&self) -> &ScheduleFields {
        &self.0
    }
}

impl Schedule {
    pub fn new(fields: ScheduleFields) -> Result<Schedule, &'static str> {
        let schedule = Schedule(fields);
        schedule.check()?;
        Ok(schedule)
    }

    fn check(&self) -> Result<(), &'static str> {
        let active = self.state == ScheduleState::Active;
        let rules = [
            ("schedule_id", is_uuid_v4(&self.schedule_id)),
            ("rev", self.rev >= 1),
            ("sender", id_ok(&self.sender)),
            (
                "agent",
                is_opaque_id(&self.agent.provider)
                    && self.agent.cwd_label.len() <= MAX_CWD_LABEL_BYTES
                    && self.agent.session.as_ref().is_none_or(LiveSession::valid),
            ),
            (
                "text",
                !self.text.is_empty()
                    && self.text.len() <= MAX_EXCERPT_BYTES
                    && !framing::has_control(&self.text),
            ),
            ("every_ms", EVERY_MS.contains(&self.every_ms)),
            (
                "length_ms",
                LENGTH_MS.contains(&self.length_ms) && self.length_ms > self.every_ms,
            ),
            ("run_ms", RUN_MS.contains(&self.run_ms)),
            ("ends_at", self.ends_at > self.starts_at),
            (
                "ended",
                match &self.state {
                    ScheduleState::Ended { at, by } => *at <= MAX_SAFE_INTEGER && by.valid(),
                    _ => true,
                },
            ),
            (
                "may_renew",
                !self.may_renew || !matches!(self.state, ScheduleState::Ended { .. }),
            ),
            ("asks_renewal", !self.asks_renewal || self.may_renew),
            ("next_at", self.next_at.is_none() || active),
            (
                "waits",
                self.waits.is_none_or(|run| active && run.reason.waits()),
            ),
        ];
        if let Some((name, _)) = rules.into_iter().find(|(_, ok)| !ok) {
            return Err(name);
        }
        let numbers = [
            ("rev", self.rev),
            ("starts_at", self.starts_at),
            ("ends_at", self.ends_at),
            ("next_at", self.next_at.unwrap_or_default()),
            ("waits", self.waits.map_or(0, |run| run.due_at)),
            ("done", self.done),
            ("failed", self.failed),
            ("missed", self.missed),
            ("failures", self.failures),
            ("last_missed", self.last_missed.map_or(0, |run| run.due_at)),
        ];
        match numbers.into_iter().find(|(_, n)| *n > MAX_SAFE_INTEGER) {
            Some((name, _)) => Err(name),
            None => Ok(()),
        }
    }

    pub fn to_json(&self) -> Value {
        let mut agent = json!({
            "provider": self.agent.provider,
            "cwd_label": self.agent.cwd_label,
        });
        if let Some(session) = &self.agent.session {
            agent["session"] = json!(session);
        }
        let mut o = json!({
            "schedule_id": self.schedule_id,
            "rev": self.rev,
            "sender": format!("{MEMBER}{}", self.sender),
            "agent": agent,
            "text": self.text,
            "every_ms": self.every_ms,
            "length_ms": self.length_ms,
            "run_ms": self.run_ms,
            "starts_at": self.starts_at,
            "ends_at": self.ends_at,
            "state": self.state.as_str(),
            "asks_renewal": self.asks_renewal,
            "may_renew": self.may_renew,
            "done": self.done,
            "failed": self.failed,
            "missed": self.missed,
            "failures": self.failures,
        });
        match &self.state {
            ScheduleState::Active => {}
            ScheduleState::Paused(reason) => o["reason"] = json!(reason.as_text()),
            ScheduleState::Ended { at, by } => {
                o["ended"] = json!({"at": at, "by": by.to_text()});
            }
        }
        if let Some(at) = self.next_at {
            o["next_at"] = json!(at);
        }
        if let Some(run) = self.waits {
            o["waits"] = run.to_json();
        }
        if let Some(run) = &self.last {
            o["last"] = run.to_json();
        }
        if let Some(run) = self.last_missed {
            o["last_missed"] = run.to_json();
        }
        o
    }

    /// Reads a `schedule` object: exactly its members, no `null`, each
    /// within its rule.
    pub fn read(value: &Value) -> Result<Schedule, &'static str> {
        let o = object(
            value,
            &[
                "schedule_id",
                "rev",
                "sender",
                "agent",
                "text",
                "every_ms",
                "length_ms",
                "run_ms",
                "starts_at",
                "ends_at",
                "state",
                "asks_renewal",
                "may_renew",
                "done",
                "failed",
                "missed",
                "failures",
            ],
            &["reason", "ended", "next_at", "waits", "last", "last_missed"],
        )?;
        let flag = |key: &'static str| o[key].as_bool().ok_or(key);
        let unmade = |key: &'static str| match o.get(key) {
            None => Ok(None),
            Some(run) => Unmade::read(run).map(Some).map_err(|_| key),
        };
        let agent = object(&o["agent"], &["provider", "cwd_label"], &["session"])
            .and_then(|a| {
                Ok(ScheduleAgent {
                    provider: text(a, "provider")?.to_owned(),
                    cwd_label: text(a, "cwd_label")?.to_owned(),
                    session: match a.get("session") {
                        None => None,
                        Some(session) => Some(LiveSession::read(session)?),
                    },
                })
            })
            .map_err(|_| "agent")?;
        Schedule::new(ScheduleFields {
            schedule_id: text(o, "schedule_id")?.to_owned(),
            rev: number(o, "rev")?,
            sender: text(o, "sender")?
                .strip_prefix(MEMBER)
                .ok_or("sender")?
                .to_owned(),
            agent,
            text: text(o, "text")?.to_owned(),
            every_ms: number(o, "every_ms")?,
            length_ms: number(o, "length_ms")?,
            run_ms: number(o, "run_ms")?,
            starts_at: number(o, "starts_at")?,
            ends_at: number(o, "ends_at")?,
            state: ScheduleState::read(o)?,
            asks_renewal: flag("asks_renewal")?,
            may_renew: flag("may_renew")?,
            next_at: match o.get("next_at") {
                None => None,
                Some(_) => Some(number(o, "next_at")?),
            },
            waits: unmade("waits")?,
            done: number(o, "done")?,
            failed: number(o, "failed")?,
            missed: number(o, "missed")?,
            failures: number(o, "failures")?,
            last: match o.get("last") {
                None => None,
                Some(run) => Some(Run::read(run).map_err(|_| "last")?),
            },
            last_missed: unmade("last_missed")?,
        })
    }
}

const MEMBER: &str = "member:";
const TIME: &str = "time";

impl Serialize for Schedule {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for Schedule {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Schedule, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Schedule::read(&value).map_err(serde::de::Error::custom)
    }
}

/// What `{"kind":"schedule", …}` holds: the schedule, and for a
/// `schedule_get` its whole text and its last runs, newest first. Only
/// [`ScheduleAnswer::new`], [`ScheduleAnswer::whole`] and the readers make
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleAnswer {
    schedule: Schedule,
    whole: Option<(String, Vec<Run>)>,
}

impl ScheduleAnswer {
    /// The answer to a `schedule_put` or a `schedule_act`.
    pub fn new(schedule: Schedule) -> ScheduleAnswer {
        ScheduleAnswer {
            schedule,
            whole: None,
        }
    }

    /// The answer to a `schedule_get`: `text` the whole text the schedule
    /// shows the start of, and at most 50 runs, each once.
    pub fn whole(
        schedule: Schedule,
        text: &str,
        runs: Vec<Run>,
    ) -> Result<ScheduleAnswer, &'static str> {
        if !schedule_text_ok(text) || excerpt(text) != schedule.text {
            return Err("text");
        }
        let once = runs
            .iter()
            .enumerate()
            .all(|(i, run)| !runs[..i].iter().any(|r| r.task_id == run.task_id));
        if runs.len() > MAX_SCHEDULE_RUNS || !once {
            return Err("runs");
        }
        Ok(ScheduleAnswer {
            schedule,
            whole: Some((text.to_owned(), runs)),
        })
    }

    pub fn schedule(&self) -> &Schedule {
        &self.schedule
    }
    /// The whole text, in the answer to a `schedule_get`.
    pub fn text(&self) -> Option<&str> {
        self.whole.as_ref().map(|(text, _)| text.as_str())
    }
    /// The last runs, newest first, in the answer to a `schedule_get`.
    pub fn runs(&self) -> Option<&[Run]> {
        self.whole.as_ref().map(|(_, runs)| runs.as_slice())
    }

    /// The answer as a result's members but its `kind`.
    pub(super) fn to_json(&self) -> Value {
        let mut o = json!({"schedule": self.schedule.to_json()});
        if let Some((text, runs)) = &self.whole {
            o["text"] = json!(text);
            o["runs"] = runs.iter().map(Run::to_json).collect();
        }
        o
    }

    pub(super) fn read(value: &Value) -> Result<ScheduleAnswer, &'static str> {
        let o = object(value, &["schedule"], &["text", "runs"])?;
        let schedule = Schedule::read(&o["schedule"])?;
        match (o.get("text"), o.get("runs")) {
            (None, None) => Ok(ScheduleAnswer::new(schedule)),
            (Some(_), Some(runs)) => ScheduleAnswer::whole(
                schedule,
                text(o, "text")?,
                runs.as_array()
                    .filter(|runs| runs.len() <= MAX_SCHEDULE_RUNS)
                    .ok_or("runs")?
                    .iter()
                    .map(Run::read)
                    .collect::<Result<_, _>>()?,
            ),
            _ => Err("members"),
        }
    }
}

impl Serialize for ScheduleAnswer {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json().serialize(serializer)
    }
}

impl<'de> serde::Deserialize<'de> for ScheduleAnswer {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ScheduleAnswer, D::Error> {
        let value = Value::deserialize(deserializer)?;
        ScheduleAnswer::read(&value).map_err(serde::de::Error::custom)
    }
}

/// Reads the `schedules` of a `{"kind":"schedules"}` result: at most 20,
/// each once.
pub(super) fn read_list(value: &Value) -> Result<Vec<Schedule>, &'static str> {
    let list = value
        .as_array()
        .filter(|list| list.len() <= MAX_SCHEDULES)
        .ok_or("schedules")?
        .iter()
        .map(Schedule::read)
        .collect::<Result<Vec<Schedule>, _>>()?;
    list_ok(&list).then_some(list).ok_or("schedules")
}

/// Whether a host may answer with `list`: at most 20 schedules, each once.
pub fn list_ok(list: &[Schedule]) -> bool {
    list.len() <= MAX_SCHEDULES
        && list
            .iter()
            .enumerate()
            .all(|(i, s)| !list[..i].iter().any(|t| t.schedule_id == s.schedule_id))
}

/// The unsolicited `schedule_changed {schedule}` (§16.5): after a
/// `schedule_list`, the host sends that channel one for every later change
/// of a schedule: its new state, whatever its `rev` ([`ScheduleFields::rev`]).
/// None says that one is gone. A `session` message of exactly `v` 1, `op`, a
/// fresh UUID v4 `id` and the schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleChanged {
    pub id: String,
    pub schedule: Schedule,
}

impl ScheduleChanged {
    pub fn from_data(value: &Value) -> Result<ScheduleChanged, &'static str> {
        let o = object(value, &["v", "op", "id", "schedule"], &[])
            .map_err(|_| "invalid schedule_changed")?;
        let id = text(o, "id").map_err(|_| "invalid schedule_changed")?;
        if o["v"] != 1 || o["op"] != "schedule_changed" || !is_uuid_v4(id) {
            return Err("invalid schedule_changed");
        }
        Ok(ScheduleChanged {
            id: id.to_owned(),
            schedule: Schedule::read(&o["schedule"])?,
        })
    }

    /// The `session` message.
    pub fn to_json(&self) -> Value {
        json!({"type": "session", "data": {
            "v": 1,
            "op": "schedule_changed",
            "id": self.id,
            "schedule": self.schedule.to_json(),
        }})
    }
}
