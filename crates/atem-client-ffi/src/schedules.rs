//! Schedules (designs/messages-and-tasks.md §16) over
//! `atem_client::session::items`: a task that a host makes again in each
//! interval, until the schedule's end.
//!
//! - `ClientConnection::send_schedule_list`, `send_schedule_get`,
//!   `send_schedule_put` and `send_schedule_act` send the four requests;
//!   their answers arrive as the items' do, read by
//!   [`crate::items::item_result_read`] (`ItemResult::Schedules`,
//!   `ItemResult::Schedule`);
//! - after an answered `schedule_list` each `schedule_changed` arrives as a
//!   `session` `Family` event, read by [`schedule_changed_read`];
//!   [`schedule_read`] reads one schedule an app kept;
//! - [`schedule_text_ok`] and [`schedule_limits`]: what a new schedule may
//!   hold.
//!
//! Refusals are as in [`crate::items`]. Vectors:
//! `designs/protocol/fixtures/host-work/schedules-v1.json`.

use atem_client::channel::Principal;
use atem_client::session::host_work::MAX_TASK_TEXT_BYTES;
use atem_client::session::items as core;

use crate::encoding::strict;
use crate::error::{AtemError, Result};
use crate::items::{ItemReason, ItemStatus, reason_info, session_data, status_info};

io_record! {
    /// When the runs of a schedule are due: every `every_ms` from its start,
    /// for `length_ms`.
    pub struct ScheduleTiming {
        /// The interval.
        pub every_ms: u64,
        /// How long the schedule lasts: longer than `every_ms`.
        pub length_ms: u64,
        /// When it starts: at most 30 days ahead on the host's clock. None:
        /// the host's now.
        pub first_at: Option<u64>,
    }
}

impl From<ScheduleTiming> for core::Timing {
    fn from(timing: ScheduleTiming) -> Self {
        core::Timing {
            every_ms: timing.every_ms,
            length_ms: timing.length_ms,
            first_at: timing.first_at,
        }
    }
}

io_record! {
    /// A live session: the one a new schedule is made for, and the one a run
    /// would go to now.
    pub struct ScheduleSession {
        pub session_id: String,
        pub process_gen: String,
    }
}

impl From<ScheduleSession> for core::LiveSession {
    fn from(session: ScheduleSession) -> Self {
        core::LiveSession {
            session_id: session.session_id,
            process_gen: session.process_gen,
        }
    }
}

io_unit_enum! {
    /// What a `send_schedule_act` does (§16.1, §16.4), each to a schedule in
    /// one state: a host refuses it to any other, `invalid_request`.
    pub enum ScheduleAct {
        /// An active one.
        Pause,
        /// A paused one.
        Resume,
        /// Moves the end by the schedule's length, while
        /// `ScheduleInfo.may_renew`.
        Renew,
        /// Stops the question whether to renew it, and only that: it runs
        /// until its end. While `ScheduleInfo.asks_renewal`.
        LetEnd,
        /// Ends it now, for good: one that hasn't ended.
        End,
    }
}

impl From<ScheduleAct> for core::ScheduleAct {
    fn from(act: ScheduleAct) -> Self {
        match act {
            ScheduleAct::Pause => core::ScheduleAct::Pause,
            ScheduleAct::Resume => core::ScheduleAct::Resume,
            ScheduleAct::Renew => core::ScheduleAct::Renew,
            ScheduleAct::LetEnd => core::ScheduleAct::LetEnd,
            ScheduleAct::End => core::ScheduleAct::End,
        }
    }
}

unit_enum! {
    /// Why a schedule is paused.
    pub enum SchedulePauseReason {
        /// A person paused it.
        ByOwner,
        /// Its sender isn't a member device holding `control` any more.
        SenderRemoved,
    }
}

data_enum! {
    /// What ended a schedule (§16.4).
    pub enum ScheduleEndedBy {
        /// Its end came.
        Time,
        /// That member device.
        Member { device_id: String },
    }
}

data_enum! {
    /// A schedule's state.
    pub enum ScheduleState {
        Active,
        Paused { reason: SchedulePauseReason },
        /// For good: when the host ended it (its clock, ms), and what did.
        Ended { at: u64, by: ScheduleEndedBy },
    }
}

unit_enum! {
    /// Why a due run waits or was missed (§16.6).
    pub enum ScheduleRunReason {
        /// No live session matches the schedule.
        NoAgentRunning,
        AgentNotReady,
        /// The agent works, or another item waits for it.
        AgentWorking,
        /// The host was off, starts nothing yet, or is at a limit.
        HostNotReady,
        /// Of a missed run only: an earlier run of the schedule wasn't over.
        RunNotOver,
        /// Of a missed run only: it waited when a person paused the schedule,
        /// ended it or started it anew.
        ByOwner,
    }
}

record! {
    /// A due run that has no task: it waits, or it was missed.
    pub struct ScheduleDueRun {
        pub due_at: u64,
        pub reason: ScheduleRunReason,
    }
}

record! {
    /// A run of a schedule: the task the host made.
    pub struct ScheduleRun {
        pub task_id: String,
        pub due_at: u64,
        pub status: ItemStatus,
        pub reason: Option<ItemReason>,
        /// The host's clock at its latest change, ms.
        pub at: u64,
        /// The first 256 bytes of a Completed run's answer, cut at a
        /// character, none of an empty one; the whole one is a
        /// `reply_query`'s, by `task_id`.
        pub answer: Option<String>,
    }
}

record! {
    /// The agent a schedule is for (§16.1).
    pub struct ScheduleAgent {
        pub provider: String,
        /// The label of its folder, its first 1,024 bytes cut at a character.
        pub cwd_label: String,
        /// The live session a run would go to now; none when no agent runs.
        pub session: Option<ScheduleSession>,
    }
}

record! {
    /// One schedule of a host (§16.6).
    pub struct ScheduleInfo {
        pub schedule_id: String,
        /// What a put or an act names. It rises with each one the host
        /// accepts, and when the host itself pauses or ends the schedule.
        /// Nothing else raises it: any other field can change under the same
        /// `rev`, so it doesn't say whether a schedule is newer than the one
        /// an app has ([`schedule_changed_read`]).
        pub rev: u64,
        /// The member device the runs are sent by, as a principal:
        /// `member:<device_id>`.
        pub sender: String,
        pub agent: ScheduleAgent,
        /// The first 256 bytes of its text, cut at a character; the whole one
        /// is a `send_schedule_get`'s.
        pub text: String,
        pub every_ms: u64,
        pub length_ms: u64,
        /// How long one run may take.
        pub run_ms: u64,
        pub starts_at: u64,
        pub ends_at: u64,
        pub state: ScheduleState,
        /// It asks to be renewed: offer `Renew` and `LetEnd`.
        pub asks_renewal: bool,
        /// `Renew` is allowed: also after `LetEnd`, until its end.
        pub may_renew: bool,
        /// When its next run is due; none when none is.
        pub next_at: Option<u64>,
        /// The due run that waits for its agent.
        pub waits: Option<ScheduleDueRun>,
        pub done: u64,
        pub failed: u64,
        pub missed: u64,
        /// How many runs in a row, the latest first, are over and not
        /// Completed, without those a person stopped.
        pub failures: u64,
        /// The latest run made.
        pub last: Option<ScheduleRun>,
        /// The latest run missed.
        pub last_missed: Option<ScheduleDueRun>,
    }
}

record! {
    /// What only the answer to a `send_schedule_get` holds.
    pub struct ScheduleDetail {
        /// The whole text.
        pub text: String,
        /// The last runs, at most 50, newest first.
        pub runs: Vec<ScheduleRun>,
    }
}

record! {
    /// A `schedule_changed`: the schedule as it is now.
    pub struct ScheduleChangedMessage {
        pub id: String,
        pub schedule: ScheduleInfo,
    }
}

record! {
    /// What a schedule may hold (`schedule_limits`).
    pub struct ScheduleLimits {
        pub every_min_ms: u64,
        pub every_max_ms: u64,
        pub length_min_ms: u64,
        pub length_max_ms: u64,
        pub run_min_ms: u64,
        pub run_max_ms: u64,
        /// How far ahead of the host's now it may start.
        pub start_ahead_max_ms: u64,
        /// The bytes of its text.
        pub text_bytes: u32,
        /// The schedules of one host, the ended ones it keeps among them.
        pub schedules: u32,
    }
}

fn due_run(run: &core::Unmade) -> ScheduleDueRun {
    ScheduleDueRun {
        due_at: run.due_at,
        reason: match run.reason {
            core::RunReason::NoAgentRunning => ScheduleRunReason::NoAgentRunning,
            core::RunReason::AgentNotReady => ScheduleRunReason::AgentNotReady,
            core::RunReason::AgentWorking => ScheduleRunReason::AgentWorking,
            core::RunReason::HostNotReady => ScheduleRunReason::HostNotReady,
            core::RunReason::RunNotOver => ScheduleRunReason::RunNotOver,
            core::RunReason::ByOwner => ScheduleRunReason::ByOwner,
        },
    }
}

fn run_info(run: &core::Run) -> ScheduleRun {
    ScheduleRun {
        task_id: run.task_id().to_owned(),
        due_at: run.due_at(),
        status: status_info(run.status()),
        reason: run.reason().map(reason_info),
        at: run.at(),
        answer: run.answer().map(str::to_owned),
    }
}

pub(crate) fn schedule_info(schedule: &core::Schedule) -> ScheduleInfo {
    let core::ScheduleFields {
        schedule_id,
        rev,
        sender,
        agent,
        text,
        every_ms,
        length_ms,
        run_ms,
        starts_at,
        ends_at,
        state,
        asks_renewal,
        may_renew,
        next_at,
        waits,
        done,
        failed,
        missed,
        failures,
        last,
        last_missed,
    } = &**schedule;
    let sender = Principal::Native {
        device_id: sender.clone(),
    };
    ScheduleInfo {
        schedule_id: schedule_id.clone(),
        rev: *rev,
        sender: sender.name(),
        agent: ScheduleAgent {
            provider: agent.provider.clone(),
            cwd_label: agent.cwd_label.clone(),
            session: agent.session.as_ref().map(|session| ScheduleSession {
                session_id: session.session_id.clone(),
                process_gen: session.process_gen.clone(),
            }),
        },
        text: text.clone(),
        every_ms: *every_ms,
        length_ms: *length_ms,
        run_ms: *run_ms,
        starts_at: *starts_at,
        ends_at: *ends_at,
        state: match state {
            core::ScheduleState::Active => ScheduleState::Active,
            core::ScheduleState::Paused(reason) => ScheduleState::Paused {
                reason: match reason {
                    core::PauseReason::ByOwner => SchedulePauseReason::ByOwner,
                    core::PauseReason::SenderRemoved => SchedulePauseReason::SenderRemoved,
                },
            },
            core::ScheduleState::Ended { at, by } => ScheduleState::Ended {
                at: *at,
                by: match by {
                    core::EndedBy::Time => ScheduleEndedBy::Time,
                    core::EndedBy::Member(device_id) => ScheduleEndedBy::Member {
                        device_id: device_id.clone(),
                    },
                },
            },
        },
        asks_renewal: *asks_renewal,
        may_renew: *may_renew,
        next_at: *next_at,
        waits: waits.as_ref().map(due_run),
        done: *done,
        failed: *failed,
        missed: *missed,
        failures: *failures,
        last: last.as_ref().map(run_info),
        last_missed: last_missed.as_ref().map(due_run),
    }
}

pub(crate) fn detail_info(answer: &core::ScheduleAnswer) -> Option<ScheduleDetail> {
    Some(ScheduleDetail {
        text: answer.text()?.to_owned(),
        runs: answer.runs()?.iter().map(run_info).collect(),
    })
}

/// Reads a `schedule` object (§16.6), as a list, an answer and a
/// `schedule_changed` carry it: exactly its members, no `null`, each within
/// its rule.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn schedule_read(schedule_json: String) -> Result<ScheduleInfo> {
    let schedule = core::Schedule::read(&strict(&schedule_json)?).map_err(AtemError::malformed)?;
    Ok(schedule_info(&schedule))
}

/// Reads a `schedule_changed` from the message a `ClientEvent::Family`
/// carries: one schedule as it is now. A host sends them, with no request, to
/// a channel it answered a `schedule_list` on, for every later change of a
/// schedule, its runs' included; the connection reads none before that. Take
/// each as the schedule's new state, whatever its `rev`: most changes leave
/// that as it was. None says that a schedule is gone: drop one that a request
/// is answered `forbidden` for.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn schedule_changed_read(message_json: String) -> Result<ScheduleChangedMessage> {
    let data = session_data(&message_json)?;
    let changed = core::ScheduleChanged::from_data(&data).map_err(AtemError::malformed)?;
    Ok(ScheduleChangedMessage {
        id: changed.id,
        schedule: schedule_info(&changed.schedule),
    })
}

/// Whether a schedule may have `text`: at most `schedule_limits`'
/// `text_bytes`, not blank, and no control character but a newline and a tab.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn schedule_text_ok(text: String) -> bool {
    core::schedule_text_ok(&text)
}

/// The limits of a schedule (§16.7), for the form that makes one.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn schedule_limits() -> ScheduleLimits {
    ScheduleLimits {
        every_min_ms: *core::EVERY_MS.start(),
        every_max_ms: *core::EVERY_MS.end(),
        length_min_ms: *core::LENGTH_MS.start(),
        length_max_ms: *core::LENGTH_MS.end(),
        run_min_ms: *core::RUN_MS.start(),
        run_max_ms: *core::RUN_MS.end(),
        start_ahead_max_ms: core::MAX_START_AHEAD_MS,
        text_bytes: MAX_TASK_TEXT_BYTES as u32,
        schedules: core::MAX_SCHEDULES as u32,
    }
}
